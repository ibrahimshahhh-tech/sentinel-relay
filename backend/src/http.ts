// Minimal HTTP router with strict body limits and uniform error handling.
import type { IncomingMessage, ServerResponse } from 'node:http';
import { HttpError, log } from './util.ts';

export interface Req {
  method: string;
  path: string;
  query: URLSearchParams;
  params: Record<string, string>;
  headers: IncomingMessage['headers'];
  ip: string;
  body: any;
  raw: IncomingMessage;
  res: ServerResponse;
}
export type Handler = (req: Req) => Promise<unknown> | unknown;
interface Route { method: string; re: RegExp; keys: string[]; h: Handler; rawBody: boolean }

export const RAW = Symbol('raw-response'); // handler wrote the response itself

export class Router {
  private routes: Route[] = [];
  add(method: string, pattern: string, h: Handler, opts: { rawBody?: boolean } = {}): void {
    const keys: string[] = [];
    const re = new RegExp('^' + pattern.replace(/:([a-zA-Z]+)/g, (_m, k) => { keys.push(k); return '([^/]+)'; }) + '$');
    this.routes.push({ method, re, keys, h, rawBody: !!opts.rawBody });
  }
  get(p: string, h: Handler) { this.add('GET', p, h); }
  post(p: string, h: Handler, o?: { rawBody?: boolean }) { this.add('POST', p, h, o); }
  put(p: string, h: Handler) { this.add('PUT', p, h); }
  del(p: string, h: Handler) { this.add('DELETE', p, h); }

  async handle(raw: IncomingMessage, res: ServerResponse, maxJson = 256 * 1024): Promise<boolean> {
    const url = new URL(raw.url ?? '/', 'http://x');
    const method = raw.method ?? 'GET';
    let pathMatched = false;
    for (const r of this.routes) {
      const m = r.re.exec(url.pathname);
      if (!m) continue;
      pathMatched = true;
      if (r.method !== method) continue;
      const params: Record<string, string> = {};
      try {
        r.keys.forEach((k, i) => (params[k] = decodeURIComponent(m[i + 1])));
      } catch {
        send(res, 400, { error: 'bad_path' });
        return true;
      }
      const req: Req = {
        method, path: url.pathname, query: url.searchParams, params, headers: raw.headers,
        ip: (raw.socket.remoteAddress ?? '').replace(/^::ffff:/, ''), body: undefined, raw, res,
      };
      try {
        if (!r.rawBody && (method === 'POST' || method === 'PUT' || method === 'DELETE')) {
          req.body = await readJson(raw, maxJson);
        }
        const out = await r.h(req);
        if (out !== RAW) send(res, 200, out ?? { ok: true });
      } catch (e) {
        if (e instanceof HttpError) {
          send(res, e.status, { error: e.code });
        } else {
          // Internal detail stays in the server log; clients get a generic code.
          log('http_error', { path: url.pathname, err: (e as Error).message?.slice(0, 200) });
          send(res, 500, { error: 'internal' });
        }
      }
      return true;
    }
    if (pathMatched) {
      send(res, 405, { error: 'method_not_allowed' });
      return true;
    }
    return false;
  }
}

export function send(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  if (res.headersSent) return;
  const s = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...headers,
  });
  res.end(s);
}

export function readBody(raw: IncomingMessage, max: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const len = Number(raw.headers['content-length'] ?? 0);
    if (len > max) {
      raw.resume();
      return reject(new HttpError(413, 'too_large'));
    }
    const chunks: Buffer[] = [];
    let n = 0;
    raw.on('data', (c: Buffer) => {
      n += c.length;
      if (n > max) {
        reject(new HttpError(413, 'too_large'));
        raw.destroy();
        return;
      }
      chunks.push(c);
    });
    raw.on('end', () => resolve(Buffer.concat(chunks)));
    raw.on('error', () => reject(new HttpError(400, 'bad_body')));
  });
}

async function readJson(raw: IncomingMessage, max: number): Promise<any> {
  const buf = await readBody(raw, max);
  if (buf.length === 0) return {};
  const ct = String(raw.headers['content-type'] ?? '');
  if (!ct.startsWith('application/json')) throw new HttpError(415, 'json_required');
  try {
    const v = JSON.parse(buf.toString('utf8'));
    if (v === null || typeof v !== 'object' || Array.isArray(v)) throw new Error('not object');
    return v;
  } catch {
    throw new HttpError(400, 'bad_json');
  }
}
