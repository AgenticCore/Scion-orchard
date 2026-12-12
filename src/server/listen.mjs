// The server: the ONE file that listens for calls of clients.
//
// It speaks the wire format (wire.mjs) and nothing else. Who asks is said by the signatures
// inside a call; the connection proves nothing. Every call is answered by the one table
// (table.mjs), one call at a time: the stores have one writer, so two calls never race
// inside the server, and what two clients send at the same moment lands one after the other.
//
// Where it listens: on this machine only (127.0.0.1) it may speak plain HTTP. On any
// other address it must be given a certificate and its key, and it then speaks HTTPS only;
// without them it does not start. The rule is held even where the server is used on one machine only.
//
// Limits, each with a clear refusal, never a hang:
//   - a call larger than MAX_CALL_BYTES is refused (TOO_BIG) and its bytes are not kept;
//   - more than `maxWaiting` calls waiting for their turn: the next one is refused (OVERLOAD);
//   - a client that does not finish sending its call within `callTimeoutMs` is cut off;
//   - a connection that sends nothing for `idleMs` is closed.
//
// The layering test lets only this file and client-worker.mjs import a network module.

import http from 'node:http';
import https from 'node:https';
import { OrchardError, fail } from '../base/errors.mjs';
import { setCompany } from '../truth/company.mjs';
import { answer } from './table.mjs';
import { DEFAULT_LIMITS } from './limits.mjs';
import { WIRE_FORMAT, WIRE_PATH, WIRE_TYPE, decodeCall, encodeAnswer, encodeRefusal } from './wire.mjs';

export const LOCAL_HOST = '127.0.0.1';
const LOCAL = new Set(['127.0.0.1', '::1', 'localhost']);
export { DEFAULT_LIMITS };

// stores: the open stores this server answers for (each opened for writing).
// opts: { host, port, tls: { cert, key } (PEM), clock, limits, onFault(err) }
// Returns a promise of { host, port, url, secure, stats(), close() }.
export function startServer(stores, opts = {}) {
  const list = Array.isArray(stores) ? stores : [stores];
  if (!list.length) fail('USAGE', 'a server is started for at least one store');
  const byId = new Map(list.map((s) => [s.id, s]));
  for (const s of list) if (s.readOnly) fail('READ_ONLY', 'a server needs its store open for writing: every read is written into the access log');
  // The stores of one server are one company; the first is the home store (truth/company.mjs).
  setCompany(list);
  const host = opts.host || LOCAL_HOST;
  const secure = Boolean(opts.tls && opts.tls.cert && opts.tls.key);
  if (!LOCAL.has(host) && !secure) fail('NOT_ALLOWED', `the server may listen on ${host} only with an encrypted connection: give it a certificate and its key (orchard server cert). Without them it listens on ${LOCAL_HOST} only`);
  const clock = opts.clock || Date.now;
  const limits = { ...DEFAULT_LIMITS, ...(opts.limits || {}) };
  const stats = { calls: 0, refused: 0, overload: 0, tooBig: 0, faults: 0, waiting: 0, started: clock() };

  const run = (bytes) => {
    const now = clock();
    try {
      const call = decodeCall(bytes);
      if (call.op === 'hello') return encodeAnswer({ format: WIRE_FORMAT, stores: [...byId.keys()], time: now });
      const store = call.store ? byId.get(call.store) : null;
      // A store this server does not serve is told as "unknown", whoever asks.
      if (!store) fail('UNKNOWN', 'this server serves no store with that id');
      return encodeAnswer(answer(store, call.op, call.arg, now));
    } catch (err) {
      stats.refused += 1;
      if (!(err instanceof OrchardError)) {
        stats.faults += 1;
        if (typeof opts.onFault === 'function') opts.onFault(err);
      }
      return encodeRefusal(err);
    }
  };

  const handler = (req, res) => {
    const end = (status, body) => {
      res.writeHead(status, { 'Content-Type': WIRE_TYPE, 'Content-Length': body.length, 'Cache-Control': 'no-store', Connection: 'close' });
      res.end(body);
    };
    const drop = (status) => {
      req.resume();
      res.writeHead(status, { 'Content-Length': 0, Connection: 'close' });
      res.end();
    };
    // Only the one path, only POST, only our content type; never a call from a web page.
    if (req.method !== 'POST' || req.url !== WIRE_PATH) return drop(404);
    if (req.headers['content-type'] !== WIRE_TYPE) return drop(415);
    if (req.headers.origin !== undefined || Object.keys(req.headers).some((h) => h.startsWith('sec-fetch-'))) return drop(403);
    const declared = Number(req.headers['content-length']);
    if (Number.isFinite(declared) && declared > limits.maxCallBytes) {
      stats.tooBig += 1;
      req.resume();
      return end(200, encodeRefusal(new OrchardError('TOO_BIG', `a call is at most ${limits.maxCallBytes} bytes; send less in one call`)));
    }
    if (stats.waiting >= limits.maxWaiting) {
      stats.overload += 1;
      req.resume();
      return end(200, encodeRefusal(new OrchardError('OVERLOAD', `${stats.waiting} calls wait for their turn already; the server took nothing of this one. Try again in a moment`)));
    }
    stats.waiting += 1;
    let counted = true;
    const leave = () => {
      if (counted) stats.waiting -= 1;
      counted = false;
    };
    const chunks = [];
    let size = 0;
    let tooBig = false;
    const timer = setTimeout(() => {
      leave();
      req.destroy();
    }, limits.callTimeoutMs);
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limits.maxCallBytes) {
        tooBig = true;
        chunks.length = 0;
      } else if (!tooBig) chunks.push(chunk);
    });
    req.on('error', () => {
      clearTimeout(timer);
      leave();
    });
    req.on('close', () => {
      clearTimeout(timer);
      leave();
    });
    req.on('end', () => {
      clearTimeout(timer);
      leave();
      if (tooBig) {
        stats.tooBig += 1;
        return end(200, encodeRefusal(new OrchardError('TOO_BIG', `a call is at most ${limits.maxCallBytes} bytes; send less in one call`)));
      }
      stats.calls += 1;
      let out;
      try {
        out = run(Buffer.concat(chunks));
      } catch (err) {
        stats.faults += 1;
        if (typeof opts.onFault === 'function') opts.onFault(err);
        out = encodeRefusal(err);
      }
      return end(200, out);
    });
    return undefined;
  };

  const server = secure ? https.createServer({ cert: opts.tls.cert, key: opts.tls.key, minVersion: 'TLSv1.2' }, handler) : http.createServer(handler);
  server.headersTimeout = limits.idleMs;
  // headersTimeout starts only with the first byte of a request. A connection that sends
  // nothing at all is closed by the socket's own idle limit (no listener: Node destroys it).
  server.setTimeout(limits.idleMs);
  server.requestTimeout = limits.callTimeoutMs;
  server.keepAliveTimeout = 1000;
  server.maxConnections = limits.maxWaiting * 2;
  return new Promise((resolve, reject) => {
    server.once('error', (err) => reject(new OrchardError('BUSY', `the server cannot listen on ${host}:${opts.port || 0} (${err.code || err.message}); give another port`)));
    server.listen(opts.port || 0, host, () => {
      const { port } = server.address();
      const shown = host.includes(':') ? `[${host}]` : host;
      resolve({
        host,
        port,
        secure,
        url: `${secure ? 'https' : 'http'}://${shown}:${port}`,
        stats: () => ({ ...stats, stores: [...byId.keys()] }),
        close: () =>
          new Promise((done) => {
            server.close(() => done());
            server.closeAllConnections();
          }),
      });
    });
  });
}
