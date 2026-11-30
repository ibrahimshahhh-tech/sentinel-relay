// Sentinel relay entry point.
//   Device plane : HTTPS + WSS on the LAN (default :8443), private CA, pinned by clients.
//   Admin plane  : HTTP on 127.0.0.1 only (default :8470), command dashboard + simulator control.
import https from 'node:https';
import http from 'node:http';
import { readFileSync, existsSync, mkdirSync, writeFileSync, createReadStream, statSync } from 'node:fs';
import { join, resolve, extname, normalize, sep } from 'node:path';
import { networkInterfaces } from 'node:os';
import { timingSafeEqual } from 'node:crypto';
import { WebSocketServer, type WebSocket } from 'ws';
import { openDb, one, run } from './db.ts';
import { type Ctx, sweep, adminEvent } from './core.ts';
import { deviceRoutes, authToken, sendMessage, pendingEnvelopes, ackEnvelopes, escalationTick, type Dev } from './device-api.ts';
import { adminRoutes, caFingerprint, demoState } from './admin-api.ts';
import { seedDemo } from './demo-seed.ts';
import { send, readBody } from './http.ts';
import { now, randomToken, sha256hex, RateLimiter, HttpError, log, sha256 } from './util.ts';

const ROOT = resolve(new URL('..', import.meta.url).pathname);
const REPO = resolve(ROOT, '..');
const DATA = resolve(process.env.SENTINEL_DATA ?? join(ROOT, 'data'));
const PUBLIC_HTTP = process.env.SENTINEL_PUBLIC_HTTP === '1';
const DISABLE_ADMIN = process.env.SENTINEL_DISABLE_ADMIN === '1' || PUBLIC_HTTP;
const PORT = Number(process.env.PORT ?? process.env.SENTINEL_PORT ?? 8443);
const ADMIN_PORT = Number(process.env.SENTINEL_ADMIN_PORT ?? 8470);
const QUIET = process.env.SENTINEL_QUIET === '1';

function lanHost(): string {
  if (process.env.SENTINEL_LAN_HOST) return process.env.SENTINEL_LAN_HOST;
  for (const list of Object.values(networkInterfaces())) {
    for (const i of list ?? []) if (i.family === 'IPv4' && !i.internal) return i.address;
  }
  return '127.0.0.1';
}

mkdirSync(DATA, { recursive: true, mode: 0o700 });
const pki = join(DATA, 'pki');
if (!PUBLIC_HTTP && !existsSync(join(pki, 'server.pem'))) {
  console.error(`No certificates in ${pki}. Run: npm run pki`);
  process.exit(1);
}
// Shared secret between this server and the local simulator process. Generated on
// first start, readable only by the owner, never leaves this machine.
const demoSecretPath = join(DATA, 'demo.secret');
if (!existsSync(demoSecretPath)) writeFileSync(demoSecretPath, randomToken(32), { mode: 0o600 });

const ctx: Ctx = {
  db: openDb(join(DATA, 'relay.db')),
  dataDir: DATA,
  limiter: new RateLimiter(),
  sockets: new Map(),
  adminStreams: new Set(),
  simControl: new Set(),
  startedAt: now(),
  demoSecret: readFileSync(demoSecretPath, 'utf8').trim(),
};

const info = () => ({ lanUrl: `https://${lanHost()}:${PORT}`, caSha256: caFingerprint(DATA), port: PORT });

// ---- Map tiles ---------------------------------------------------------------------
// Clients fetch map tiles from the relay, never from a third party, so a map viewport
// is not disclosed outside the organisation. The relay fills its cache from the
// upstream tile service on demand; cached areas keep working offline.
// OpenStreetMap standard tiles (256 px). Clients darken them with a raster style.
// Attribution shown in the map: (c) OpenStreetMap contributors.
const TILE_UPSTREAM = 'https://tile.openstreetmap.org';
const tileDir = join(DATA, 'tiles');
const tileInflight = new Map<string, Promise<Buffer | null>>();
async function tile(z: number, x: number, y: number): Promise<Buffer | null> {
  const p = join(tileDir, String(z), String(x), `${y}.png`);
  if (existsSync(p)) return readFileSync(p);
  const key = `${z}/${x}/${y}`;
  let job = tileInflight.get(key);
  if (!job) {
    job = (async () => {
      try {
        const r = await fetch(`${TILE_UPSTREAM}/${z}/${x}/${y}.png`, { signal: AbortSignal.timeout(8000), headers: { 'user-agent': 'sentinel-relay-demo/0.1 (local demonstration, cached)' } });
        if (!r.ok) return null;
        const b = Buffer.from(await r.arrayBuffer());
        if (b.length < 8 || b.readUInt32BE(0) !== 0x89504e47) return null;
        mkdirSync(join(tileDir, String(z), String(x)), { recursive: true });
        writeFileSync(p, b);
        return b;
      } catch {
        return null;
      } finally {
        tileInflight.delete(key);
      }
    })();
    tileInflight.set(key, job);
  }
  return job;
}
async function serveTile(url: URL, res: http.ServerResponse): Promise<void> {
  const m = /^\/tiles\/(\d{1,2})\/(\d{1,7})\/(\d{1,7})\.png$/.exec(url.pathname);
  if (!m) return send(res, 404, { error: 'not_found' });
  const [z, x, y] = [Number(m[1]), Number(m[2]), Number(m[3])];
  if (z > 19 || x >= 2 ** z || y >= 2 ** z) return send(res, 404, { error: 'not_found' });
  const b = await tile(z, x, y);
  if (!b) return send(res, 404, { error: 'tile_unavailable' });
  res.writeHead(200, { 'content-type': 'image/png', 'cache-control': 'private, max-age=86400', 'content-length': String(b.length) });
  res.end(b);
}

// ---- Device plane ------------------------------------------------------------------
const devRouter = deviceRoutes(ctx);
const caPem = !PUBLIC_HTTP && existsSync(join(pki, 'ca.pem')) ? readFileSync(join(pki, 'ca.pem')) : null;
const deviceHandler = async (req: http.IncomingMessage, res: http.ServerResponse) => {
  res.setHeader('strict-transport-security', 'max-age=31536000');
  try {
    const url = new URL(req.url ?? '/', 'http://x');
    if (req.method === 'GET' && url.pathname === '/health') {
      return send(res, 200, { ok: true, mode: PUBLIC_HTTP ? 'public' : 'lan' });
    }
    if (req.method === 'GET' && url.pathname === '/ca.pem' && caPem) {
      // Public by design: the app accepts it only if its SHA-256 matches the enrolment QR.
      res.writeHead(200, { 'content-type': 'application/x-pem-file', 'cache-control': 'no-store' });
      return void res.end(caPem);
    }
    if (req.method === 'GET' && url.pathname.startsWith('/tiles/')) {
      const a = String(req.headers.authorization ?? '');
      authToken(ctx, a.startsWith('Bearer ') ? a.slice(7) : null, req.socket.remoteAddress ?? '');
      return void (await serveTile(url, res));
    }
    if (!(await devRouter.handle(req, res))) send(res, 404, { error: 'not_found' });
  } catch (e) {
    if (e instanceof HttpError) send(res, e.status, { error: e.code });
    else send(res, 500, { error: 'internal' });
  }
};
const deviceServer = PUBLIC_HTTP
  ? http.createServer(deviceHandler)
  : https.createServer(
    { key: readFileSync(join(pki, 'server.key')), cert: readFileSync(join(pki, 'server.pem')), minVersion: 'TLSv1.3' },
    deviceHandler,
  );
deviceServer.headersTimeout = 15_000;
deviceServer.requestTimeout = 120_000;

const wss = new WebSocketServer({ noServer: true, maxPayload: 160 * 1024 });
deviceServer.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url ?? '/', 'http://x');
  if (url.pathname !== '/v1/stream') return void socket.destroy();
  const ip = (req.socket.remoteAddress ?? '').replace(/^::ffff:/, '');
  if (!ctx.limiter.check(`ws:${ip}`, 120, 60_000)) return void socket.destroy();
  wss.handleUpgrade(req, socket, head, (ws) => onDeviceSocket(ws, ip));
});

function onDeviceSocket(ws: WebSocket, ip: string): void {
  let dev: Dev | null = null;
  let expiry: NodeJS.Timeout | null = null;
  // The token travels in the first frame, not the URL, so it never lands in a log line.
  const authTimer = setTimeout(() => { if (!dev) ws.close(4000, 'auth_timeout'); }, 5000);
  ws.on('message', (data) => {
    let m: any;
    try { m = JSON.parse(data.toString('utf8')); } catch { return void ws.close(4002, 'bad_frame'); }
    if (!m || typeof m !== 'object') return void ws.close(4002, 'bad_frame');
    try {
      if (!dev) {
        if (m.t !== 'auth') return void ws.close(4000, 'auth_required');
        dev = authToken(ctx, m.token, ip);
        clearTimeout(authTimer);
        let set = ctx.sockets.get(dev.id);
        if (!set) ctx.sockets.set(dev.id, (set = new Set()));
        (ws as any).sentinelTokenHash = dev.tokenHash;
        set.add(ws);
        // The socket cannot outlive the session it was opened with.
        expiry = setTimeout(() => ws.close(4001, 'session_expired'), Math.max(1000, dev.expiresAt - now()));
        run(ctx.db, 'UPDATE devices SET last_seen=? WHERE id=?', now(), dev.id);
        ws.send(JSON.stringify({ t: 'ready', pid: dev.pid, expiresAt: dev.expiresAt }));
        for (const e of pendingEnvelopes(ctx, dev.id, 500)) ws.send(JSON.stringify(e));
        adminEvent(ctx, dev.orgId, 'presence', { pid: dev.pid, online: true });
        return;
      }
      // Re-check the session on every frame: revocation takes effect immediately.
      const live = one<any>(ctx.db, 'SELECT s.revoked_at AS s, d.revoked_at AS d FROM sessions s JOIN devices d ON d.id=s.device_id WHERE s.token_hash=?', dev.tokenHash);
      if (!live || live.s || live.d) return void ws.close(4003, 'revoked');
      if (m.t === 'ack') {
        ackEnvelopes(ctx, dev.id, m.ids);
      } else if (m.t === 'send') {
        try {
          const r = sendMessage(ctx, dev, m);
          ws.send(JSON.stringify({ t: 'sent', id: r.id, ts: r.ts }));
        } catch (e) {
          ws.send(JSON.stringify({ t: 'send_error', id: typeof m.id === 'string' ? m.id.slice(0, 64) : null, error: e instanceof HttpError ? e.code : 'internal' }));
        }
      } else if (m.t === 'ping') {
        ws.send('{"t":"pong"}');
      }
    } catch (e) {
      ws.close(4000, e instanceof HttpError ? e.code : 'error');
    }
  });
  ws.on('close', () => {
    clearTimeout(authTimer);
    if (expiry) clearTimeout(expiry);
    if (dev) {
      const set = ctx.sockets.get(dev.id);
      set?.delete(ws);
      if (set && set.size === 0) {
        ctx.sockets.delete(dev.id);
        run(ctx.db, 'UPDATE devices SET last_seen=? WHERE id=?', now(), dev.id);
        adminEvent(ctx, dev.orgId, 'presence', { pid: dev.pid, online: false });
      }
    }
  });
  ws.on('error', () => { /* closed by peer */ });
}

// ---- Admin plane (loopback only) -----------------------------------------------------
const admRouter = adminRoutes(ctx, info, REPO);
const DASH = join(REPO, 'dashboard');
const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.json': 'application/json', '.woff2': 'font/woff2', '.ico': 'image/x-icon',
};
const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; " +
  "worker-src 'self' blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

function simAuthed(req: http.IncomingMessage): boolean {
  const got = sha256(String(req.headers['x-demo-secret'] ?? ''));
  return timingSafeEqual(got, sha256(ctx.demoSecret));
}

const adminServer = http.createServer(async (req, res) => {
  try {
    // DNS-rebinding guard: only loopback host names are served.
    const host = String(req.headers.host ?? '');
    if (!/^(127\.0\.0\.1|localhost)(:\d+)?$/.test(host)) return send(res, 421, { error: 'bad_host' });
    const url = new URL(req.url ?? '/', 'http://x');
    res.setHeader('content-security-policy', CSP);
    res.setHeader('x-frame-options', 'DENY');
    res.setHeader('referrer-policy', 'no-referrer');
    if (url.pathname.startsWith('/admin/api/')) {
      if (!(await admRouter.handle(req, res))) send(res, 404, { error: 'not_found' });
      return;
    }
    if (url.pathname.startsWith('/sim/api/')) {
      if (!simAuthed(req)) return send(res, 401, { error: 'unauthenticated' });
      const body = req.method === 'POST' ? JSON.parse((await readBody(req, 512 * 1024)).toString('utf8') || '{}') : {};
      if (url.pathname === '/sim/api/seed') return send(res, 200, seedDemo(ctx, info()));
      if (url.pathname === '/sim/api/state') {
        Object.assign(demoState, body);
        for (const o of ctx.db.prepare('SELECT id FROM orgs').all() as { id: string }[]) adminEvent(ctx, o.id, 'demo', demoState);
        return send(res, 200, { ok: true });
      }
      return send(res, 404, { error: 'not_found' });
    }
    if (url.pathname.startsWith('/tiles/')) {
      // Tiles on the admin plane need a dashboard session cookie.
      const sid = /(?:^|;\s*)sentinel_sid=([^;]+)/.exec(String(req.headers.cookie ?? ''))?.[1];
      const ok = sid && one(ctx.db, 'SELECT 1 FROM admin_sessions WHERE id_hash=? AND expires_at>?', sha256hex(sid), now());
      if (!ok) return send(res, 401, { error: 'unauthenticated' });
      return void (await serveTile(url, res));
    }
    if (req.method !== 'GET') return send(res, 405, { error: 'method_not_allowed' });
    let rel = url.pathname === '/' ? '/index.html' : url.pathname;
    const file = normalize(join(DASH, rel));
    if (!file.startsWith(DASH + sep) || !existsSync(file) || !statSync(file).isFile()) {
      // Single-page app: unknown paths without an extension fall back to the shell.
      if (extname(rel) === '' && existsSync(join(DASH, 'index.html'))) rel = '/index.html';
      else return send(res, 404, { error: 'not_found' });
    }
    const f = normalize(join(DASH, rel));
    res.writeHead(200, { 'content-type': MIME[extname(f)] ?? 'application/octet-stream', 'cache-control': 'no-cache', 'x-content-type-options': 'nosniff' });
    createReadStream(f).pipe(res);
  } catch (e) {
    if (e instanceof HttpError) send(res, e.status, { error: e.code });
    else { log('admin_error', { err: (e as Error).message?.slice(0, 200) }); send(res, 500, { error: 'internal' }); }
  }
});

const simWss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });
adminServer.on('upgrade', (req, socket, head) => {
  const url = new URL(req.url ?? '/', 'http://x');
  if (url.pathname !== '/sim/control' || !simAuthed(req)) return void socket.destroy();
  simWss.handleUpgrade(req, socket, head, (ws) => {
    ctx.simControl.add(ws);
    ws.on('close', () => ctx.simControl.delete(ws));
    ws.on('error', () => ctx.simControl.delete(ws));
  });
});

// ---- First-run setup code --------------------------------------------------------------
if (!one(ctx.db, 'SELECT 1 FROM admins LIMIT 1')) {
  const code = process.env.SENTINEL_SETUP_CODE ?? randomToken(9);
  run(ctx.db, 'INSERT OR REPLACE INTO meta (k,v) VALUES ("setup_code_hash",?)', sha256hex(code));
  if (!process.env.SENTINEL_SETUP_CODE) {
    writeFileSync(join(DATA, 'setup-code.txt'), code + '\n', { mode: 0o600 });
    console.log(`\n  First run. Open http://127.0.0.1:${ADMIN_PORT} and use this one-time setup code:\n\n      ${code}\n`);
  }
}

setInterval(() => sweep(ctx), 60_000).unref();
setInterval(() => escalationTick(ctx), 2000).unref();

deviceServer.listen(PORT, '0.0.0.0', () => {
  if (!QUIET) log('device_plane_listening', { url: PUBLIC_HTTP ? `http://0.0.0.0:${PORT}` : info().lanUrl, publicHttp: PUBLIC_HTTP, ca: caPem ? info().caSha256.slice(0, 16) : 'system-tls' });
});
if (!DISABLE_ADMIN) {
  adminServer.listen(ADMIN_PORT, '127.0.0.1', () => { if (!QUIET) log('admin_plane_listening', { url: `http://127.0.0.1:${ADMIN_PORT}` }); });
}

for (const sig of ['SIGINT', 'SIGTERM'] as const) {
  process.on(sig, () => {
    deviceServer.close();
    adminServer.close();
    for (const set of ctx.sockets.values()) for (const ws of set) ws.terminate();
    ctx.db.close();
    process.exit(0);
  });
}
