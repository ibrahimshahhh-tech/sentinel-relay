// Test harness: boots an isolated relay (own data directory, own ports) and exposes
// an admin helper plus client enrolment. Nothing here touches the live demo data.
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, cpSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { SentinelClient } from '../src/sdk/client.ts';

const ROOT = resolve(new URL('..', import.meta.url).pathname);

export interface Harness {
  baseUrl: string; adminUrl: string; caPem: Buffer; dataDir: string; proc: ChildProcess;
  admin: Admin; stop: () => Promise<void>;
  person: (callsign: string, role?: string, name?: string) => Promise<string>;
  token: (pid: string) => Promise<string>;
  enrol: (pid: string) => Promise<SentinelClient>;
  client: (callsign: string, role?: string) => Promise<SentinelClient>;
}

export class Admin {
  cookie = '';
  csrf = '';
  base: string;
  constructor(base: string) { this.base = base; }
  async call(method: string, path: string, body?: unknown, extra: Record<string, string> = {}): Promise<{ status: number; body: any; headers: Headers }> {
    const r = await fetch(this.base + path, {
      method,
      headers: { ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...(this.cookie ? { cookie: this.cookie } : {}), ...(this.csrf ? { 'x-csrf': this.csrf } : {}), ...extra },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    let j: any = null;
    try { j = await r.json(); } catch { /* empty */ }
    return { status: r.status, body: j, headers: r.headers };
  }
  async ok(method: string, path: string, body?: unknown): Promise<any> {
    const r = await this.call(method, path, body);
    if (r.status >= 300) throw new Error(`${method} ${path} -> ${r.status} ${JSON.stringify(r.body)}`);
    return r.body;
  }
  async login(username: string, password: string): Promise<number> {
    const r = await this.call('POST', '/admin/api/login', { username, password });
    if (r.status === 200) {
      this.cookie = (r.headers.get('set-cookie') ?? '').split(';')[0];
      this.csrf = r.body.csrf;
    }
    return r.status;
  }
}

let portBase = 20000 + Math.floor(Math.random() * 20000);

export async function startRelay(): Promise<Harness> {
  const dataDir = mkdtempSync(join(tmpdir(), 'sentinel-test-'));
  cpSync(join(ROOT, 'data', 'pki'), join(dataDir, 'pki'), { recursive: true });
  const port = portBase++;
  const adminPort = portBase++;
  const proc = spawn(process.execPath, [join(ROOT, 'src', 'server.ts')], {
    env: { ...process.env, SENTINEL_DATA: dataDir, SENTINEL_PORT: String(port), SENTINEL_ADMIN_PORT: String(adminPort), SENTINEL_SETUP_CODE: 'test-setup-code', SENTINEL_LAN_HOST: '127.0.0.1', SENTINEL_QUIET: '1' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let errOut = '';
  proc.stderr!.on('data', (c) => { errOut += c; });
  const adminUrl = `http://127.0.0.1:${adminPort}`;
  const baseUrl = `https://127.0.0.1:${port}`;
  for (let i = 0; ; i++) {
    try { if ((await fetch(adminUrl + '/admin/api/state')).ok) break; } catch { /* not up yet */ }
    if (i > 100 || proc.exitCode !== null) throw new Error('relay did not start: ' + errOut);
    await new Promise((r) => setTimeout(r, 50));
  }
  const admin = new Admin(adminUrl);
  await admin.ok('POST', '/admin/api/bootstrap', { setupCode: 'test-setup-code', orgName: 'Test Org', username: 'owner', password: 'correct horse battery staple' });
  await admin.login('owner', 'correct horse battery staple');
  const caPem = readFileSync(join(dataDir, 'pki', 'ca.pem'));
  const h: Harness = {
    baseUrl, adminUrl, caPem, dataDir, proc, admin,
    stop: async () => { proc.kill('SIGTERM'); await new Promise((r) => proc.once('exit', r)); rmSync(dataDir, { recursive: true, force: true }); },
    person: async (callsign, role = 'member', name = callsign) => (await admin.ok('POST', '/admin/api/personnel', { name, callsign, role })).pid,
    token: async (pid) => (await admin.ok('POST', `/admin/api/personnel/${pid}/enrol-token`, {})).token,
    enrol: async (pid) => { const c = await SentinelClient.enrol({ baseUrl, caPem, token: await h.token(pid), device: TEST_DEVICE }); await c.connect(); return c; },
    client: async (callsign, role) => h.enrol(await h.person(callsign, role)),
  };
  return h;
}

export const TEST_DEVICE = { model: 'Node test client', os: 'node', platform: 'android' };
export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
export function waitFor<T>(emitter: any, event: string, pred: (v: T) => boolean = () => true, ms = 5000): Promise<T> {
  return new Promise((resolve, reject) => {
    const to = setTimeout(() => { emitter.off(event, on); reject(new Error(`timeout waiting for ${event}`)); }, ms);
    const on = (v: T) => { if (pred(v)) { clearTimeout(to); emitter.off(event, on); resolve(v); } };
    emitter.on(event, on);
  });
}
export async function befriend(a: SentinelClient, b: SentinelClient): Promise<void> {
  await a.post('/v1/contacts/request', { pid: b.pid });
  await b.post('/v1/contacts/respond', { pid: a.pid, action: 'accept' });
}
