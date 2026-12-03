import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

export const LOCAL = '127.0.0.1';
export const CLIENT_ORIGIN = 'http://127.0.0.1:5173';
export const STEWARD_ORIGIN = 'http://127.0.0.1:8790';
export const COORDINATOR_ORIGIN = 'http://127.0.0.1:8787';
export const DEPLOYMENT = 'introducer-local';

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}
export function demand(condition, message, status = 400) {
  if (!condition) throw new HttpError(status, message);
}
export function fields(value, required, optional = []) {
  demand(value && typeof value === 'object' && !Array.isArray(value) &&
    required.every(key => Object.hasOwn(value, key)) &&
    Object.keys(value).every(key => required.includes(key) || optional.includes(key)), 'Invalid request fields');
  return value;
}
export function validated(fn) {
  try { return fn(); } catch (error) { throw new HttpError(400, error.message); }
}
export async function readJson(req, maxBytes = 24 * 1024) {
  demand(/^application\/json(?:\s*;|$)/iu.test(req.headers['content-type'] ?? ''), 'Expected application/json', 415);
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > maxBytes) {
      req.destroy();
      throw new HttpError(413, 'Request is too large');
    }
    chunks.push(chunk);
  }
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)));
  } catch {
    throw new HttpError(400, 'Invalid JSON');
  }
}
export function send(res, value, status = 200) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(value));
}
export function etagForJson(body) {
  const hash = createHash('sha256').update(body).digest('hex').slice(0, 32);
  return '"' + hash + '"';
}
export function ifNoneMatchMatches(header, etag) {
  if (typeof header !== 'string' || !header.trim()) return false;
  return header.split(',').some(part => {
    const token = part.trim();
    if (!token) return false;
    if (token === '*') return true;
    return (token.startsWith('W/') ? token.slice(2) : token) === etag;
  });
}
export function sendConditional(req, res, value, status = 200) {
  const body = JSON.stringify(value);
  const etag = etagForJson(body);
  if (status === 200 && ifNoneMatchMatches(req.headers['if-none-match'], etag)) {
    res.writeHead(304, { ETag: etag });
    res.end();
    return;
  }
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', ETag: etag });
  res.end(body);
}
export function sendFile(res, file, type) {
  const data = readFileSync(file);
  res.writeHead(200, { 'Content-Type': type, 'Content-Length': data.length });
  res.end(data);
}
export async function listen(port, handler) {
  const server = createServer(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    try {
      demand(req.headers.host === LOCAL + ':' + server.address().port, 'Use the loopback origin', 403);
      const path = new URL(req.url, 'http://local.invalid').pathname;
      await handler(req, res, path);
    } catch (error) {
      if (error instanceof HttpError) return send(res, { error: error.message }, error.status);
      console.error(error.message);
      send(res, { error: 'Internal service error' }, 500);
    }
  });
  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, LOCAL, resolve);
  });
  return { server, url: 'http://' + LOCAL + ':' + server.address().port };
}
export function cors(req, res, { origins, methods, headers = ['Content-Type'], exposeHeaders = [] }) {
  res.setHeader('Vary', 'Origin');
  const { origin } = req.headers;
  if (origin !== undefined) {
    demand(origins.includes(origin), 'Origin is not allowed', 403);
    res.setHeader('Access-Control-Allow-Origin', origin);
    if (exposeHeaders.length) res.setHeader('Access-Control-Expose-Headers', exposeHeaders.join(', '));
  }
  if (req.method !== 'OPTIONS') {
    demand(methods.includes(req.method), 'Method is not allowed', 405);
    return false;
  }
  demand(origin && methods.includes(req.headers['access-control-request-method']), 'Invalid CORS preflight', 403);
  res.writeHead(204, {
    'Access-Control-Allow-Methods': methods.join(', '),
    'Access-Control-Allow-Headers': headers.join(', '),
    'Access-Control-Max-Age': '600',
  });
  res.end();
  return true;
}
export function openDb(path, schema) {
  const db = new DatabaseSync(path);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
  db.exec(schema);
  return db;
}
export function transaction(db, callback) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = callback();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}
export function announce(service, { url, server, db }, cleanup) {
  console.log(service + ' ready at ' + url);
  const close = () => server.close(async () => {
    db?.close();
    await cleanup?.();
  });
  process.once('SIGINT', close);
  process.once('SIGTERM', close);
}
