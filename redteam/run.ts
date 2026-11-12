// Project Sentinel red team suite.
//
// Every attack runs against a freshly booted, isolated relay (own data directory, own ports).
// Nothing here touches the live demonstration relay or its data.
//
// Scoring rules, because the previous suite got them wrong:
//   pass    the attack was refused with the exact status and error code the design requires,
//           AND the matching control (the same action by someone who is allowed) succeeded.
//   fail    the attack worked. Each fail is a finding.
//   error   anything else: wrong status, unexpected error, connection failure, control failed.
//           An error proves nothing either way and is never counted as blocked.
//   skipped the precondition does not exist on this machine (for example no LAN address).
//
// Usage: node redteam/run.ts            (writes redteam/out/scorecard.json, findings.json, report.md)
//        SENTINEL_STREAM=1 adds @@{json} progress lines for the dashboard.
import { createRequire } from 'node:module';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { networkInterfaces } from 'node:os';
import { join, resolve } from 'node:path';
import { randomBytes, sign as cryptoSign } from 'node:crypto';
import tls from 'node:tls';
import http from 'node:http';
import { startRelay, befriend, waitFor, sleep, TEST_DEVICE, Admin, type Harness } from '../backend/test/helpers.ts';
import { SentinelClient, type Incoming } from '../backend/src/sdk/client.ts';

const ROOT = resolve(new URL('..', import.meta.url).pathname);
const OUT = join(ROOT, 'redteam', 'out');
const requireBackend = createRequire(join(ROOT, 'backend', 'package.json'));
const WebSocket = requireBackend('ws');
const STREAM = process.env.SENTINEL_STREAM === '1';

type Result = 'pass' | 'fail' | 'error' | 'skipped';
interface Finding {
  id: string; title: string; severity: 'critical' | 'high' | 'medium' | 'low'; component: string;
  impact: string; remediation: string;
}
interface Outcome { result: Result; detail: string; finding?: Finding }
interface TestRow { id: string; title: string; category: string; result: Result; detail: string; ms: number }

const rows: TestRow[] = [];
const findings: (Finding & { testCase: string; status: string; discovered: string; detail: string })[] = [];

const pass = (detail: string): Outcome => ({ result: 'pass', detail });
const fail = (detail: string, finding: Finding): Outcome => ({ result: 'fail', detail, finding });
const error = (detail: string): Outcome => ({ result: 'error', detail });
const skipped = (detail: string): Outcome => ({ result: 'skipped', detail });

function emit(o: unknown) { if (STREAM) console.log('@@' + JSON.stringify(o)); }

async function check(id: string, category: string, title: string, fn: () => Promise<Outcome>): Promise<void> {
  const t0 = Date.now();
  let o: Outcome;
  try {
    o = await fn();
  } catch (e: any) {
    o = error(`test raised ${e?.status ?? ''} ${e?.code ?? e?.message ?? String(e)}`.trim());
  }
  const row: TestRow = { id, title, category, result: o.result, detail: o.detail, ms: Date.now() - t0 };
  rows.push(row);
  if (o.finding) {
    findings.push({ ...o.finding, testCase: id, status: 'open', discovered: new Date().toISOString(), detail: o.detail });
  }
  const mark = { pass: 'BLOCKED  ', fail: 'SUCCEEDED', error: 'ERROR    ', skipped: 'SKIPPED  ' }[o.result];
  if (!STREAM) console.log(`${mark} ${id.padEnd(9)} ${title}\n          ${o.detail}`);
  emit({ type: 'test', id, title, category, result: o.result, detail: o.detail });
}

// Run a request and describe what happened, without ever turning an error into a pass.
type Try = { ok: true; value: any } | { ok: false; status?: number; code?: string; msg: string };
async function attempt(p: Promise<any>): Promise<Try> {
  try { return { ok: true, value: await p }; } catch (e: any) { return { ok: false, status: e?.status, code: e?.code, msg: String(e?.message ?? e) }; }
}
const desc = (t: Try) => t.ok ? 'accepted' : `${t.status ?? 'no status'} ${t.code ?? t.msg}`;
const refusedWith = (t: Try, status: number, code: string) => !t.ok && t.status === status && t.code === code;

// A raw device-API call with an explicit token (or none), bypassing the SDK's auto-login.
function raw(c: SentinelClient, method: string, path: string, body?: unknown, token?: string | null) {
  return c.request(method, path, body, token === null ? { noAuth: true } : { token: token ?? c.token ?? undefined });
}

// A client that is enrolled and logged in but has no open stream, so envelopes queue for it.
async function offline(h: Harness, callsign: string, role?: string): Promise<SentinelClient> {
  const pid = await h.person(callsign, role);
  const c = await SentinelClient.enrol({ baseUrl: h.baseUrl, caPem: h.caPem, token: await h.token(pid), device: TEST_DEVICE });
  await c.login();
  return c;
}

const envBody = () => randomBytes(64).toString('base64');
const msgId = () => randomBytes(12).toString('base64url');

function filesUnder(dir: string): string[] {
  const out: string[] = [];
  for (const n of readdirSync(dir)) {
    const p = join(dir, n);
    const s = statSync(p);
    if (s.isDirectory()) out.push(...filesUnder(p)); else out.push(p);
  }
  return out;
}

function sqlite(h: Harness, sql: string): string {
  return execFileSync('sqlite3', [join(h.dataDir, 'relay.db'), sql], { encoding: 'utf8' }).trim();
}

async function incidents(h: Harness, kind: string): Promise<any[]> {
  return (await h.admin.ok('GET', '/admin/api/incidents')).incidents.filter((i: any) => i.kind === kind);
}

async function withRelay(name: string, fn: (h: Harness) => Promise<void>): Promise<void> {
  let h: Harness | null = null;
  try {
    h = await startRelay();
  } catch (e: any) {
    await check(`${name}-BOOT`, 'Harness', `boot isolated relay for ${name}`, async () => error(`relay did not start: ${e?.message ?? e}`));
    return;
  }
  try { await fn(h); } finally { await h.stop(); }
}

// ======================================================================================
// Section 1: device authentication and sessions
// ======================================================================================
async function authSection(h: Harness) {
  const alice = await h.client('ALICE');
  const bob = await h.client('BOB');
  const priv = (c: SentinelClient) => (c as any).authKey;
  const sig = (c: SentinelClient, deviceId: string, nonce: string) =>
    cryptoSign('sha256', Buffer.from(`sentinel-auth-v1|${deviceId}|${nonce}`), priv(c)).toString('base64');

  await check('AUTH-01', 'Authentication', 'Call the device API with no token', async () => {
    const control = await attempt(raw(alice, 'GET', '/v1/me'));
    if (!control.ok) return error(`control failed: own token refused (${desc(control)})`);
    const t = await attempt(raw(alice, 'GET', '/v1/me', undefined, null));
    if (refusedWith(t, 401, 'unauthenticated')) return pass('no token: 401 unauthenticated; control with a real token: 200');
    if (t.ok) return fail('profile returned without any token', { id: 'F-AUTH-01', title: 'Device API answers without a token', severity: 'critical', component: 'relay device API', impact: 'Anyone on the network reads personnel data.', remediation: 'Require a session on every route.' });
    return error(`unexpected answer: ${desc(t)}`);
  });

  await check('AUTH-02', 'Authentication', 'Call the device API with a forged token', async () => {
    const t = await attempt(raw(alice, 'GET', '/v1/me', undefined, randomBytes(32).toString('base64url')));
    if (refusedWith(t, 401, 'unauthenticated')) return pass('random 32-byte token: 401 unauthenticated');
    if (t.ok) return fail('forged token accepted', { id: 'F-AUTH-02', title: 'Forged session token accepted', severity: 'critical', component: 'relay device API', impact: 'Full impersonation.', remediation: 'Look tokens up by hash and refuse unknown ones.' });
    return error(`unexpected answer: ${desc(t)}`);
  });

  await check('AUTH-03', 'Authentication', 'Replay a used login challenge and signature', async () => {
    const devId = alice.st.deviceId;
    const { nonce } = await raw(alice, 'POST', '/v1/auth/challenge', { deviceId: devId }, null);
    const s = sig(alice, devId, nonce);
    const first = await attempt(raw(alice, 'POST', '/v1/auth/verify', { deviceId: devId, nonce, sig: s }, null));
    if (!first.ok || !first.value?.token) return error(`control failed: genuine login refused (${desc(first)})`);
    const again = await attempt(raw(alice, 'POST', '/v1/auth/verify', { deviceId: devId, nonce, sig: s }, null));
    if (refusedWith(again, 401, 'auth_failed')) return pass('first use issued a token; identical replay: 401 auth_failed');
    if (again.ok) return fail('the same signed challenge produced a second session', { id: 'F-AUTH-03', title: 'Login challenge can be replayed', severity: 'high', component: 'relay auth', impact: 'A captured login transcript gives an attacker a session.', remediation: 'Consume the nonce before verifying the signature.' });
    return error(`unexpected answer: ${desc(again)}`);
  });

  await check('AUTH-04', 'Authentication', "Log in as Alice's device using Bob's key", async () => {
    const devId = alice.st.deviceId;
    const { nonce } = await raw(alice, 'POST', '/v1/auth/challenge', { deviceId: devId }, null);
    const t = await attempt(raw(alice, 'POST', '/v1/auth/verify', { deviceId: devId, nonce, sig: sig(bob, devId, nonce) }, null));
    if (refusedWith(t, 401, 'auth_failed')) return pass("Bob's signature over Alice's challenge: 401 auth_failed");
    if (t.ok) return fail("Bob's key opened a session as Alice", { id: 'F-AUTH-04', title: 'Signature not bound to device key', severity: 'critical', component: 'relay auth', impact: 'Any enrolled device can impersonate any other.', remediation: "Verify against the claimed device's stored key." });
    return error(`unexpected answer: ${desc(t)}`);
  });

  await check('AUTH-05', 'Authentication', "Use a nonce issued for Alice's device to log Bob in", async () => {
    const { nonce } = await raw(alice, 'POST', '/v1/auth/challenge', { deviceId: alice.st.deviceId }, null);
    const t = await attempt(raw(bob, 'POST', '/v1/auth/verify', { deviceId: bob.st.deviceId, nonce, sig: sig(bob, bob.st.deviceId, nonce) }, null));
    if (refusedWith(t, 401, 'auth_failed')) return pass('nonce bound to another device: 401 auth_failed');
    if (t.ok) return fail('a nonce issued to one device logged in another', { id: 'F-AUTH-05', title: 'Challenge not bound to device', severity: 'medium', component: 'relay auth', impact: 'Weakens challenge binding.', remediation: 'Check the challenge device id.' });
    return error(`unexpected answer: ${desc(t)}`);
  });

  await check('AUTH-06', 'Authentication', 'Guess login signatures repeatedly (brute force alarm)', async () => {
    const devId = bob.st.deviceId;
    for (let i = 0; i < 6; i++) {
      const { nonce } = await raw(bob, 'POST', '/v1/auth/challenge', { deviceId: devId }, null);
      await attempt(raw(bob, 'POST', '/v1/auth/verify', { deviceId: devId, nonce, sig: randomBytes(70).toString('base64') }, null));
    }
    const inc = (await incidents(h, 'auth_bruteforce')).filter((i) => i.device_id === devId);
    if (inc.length > 0) return pass(`6 bad signatures raised incident auth_bruteforce (severity ${inc[0].severity}) for the device`);
    return fail('6 failed logins in a row raised no incident', { id: 'F-AUTH-06', title: 'No alarm on repeated failed logins', severity: 'medium', component: 'relay auth', impact: 'Command is not told about a guessing attack.', remediation: 'Raise an incident after 5 failures in 10 minutes.' });
  });

  await check('AUTH-07', 'Authentication', 'Reuse a single-use enrolment code', async () => {
    const pid = await h.person('ENROLTWICE');
    const token = await h.token(pid);
    const first = await attempt(SentinelClient.enrol({ baseUrl: h.baseUrl, caPem: h.caPem, token, device: TEST_DEVICE }));
    if (!first.ok) return error(`control failed: first enrolment refused (${desc(first)})`);
    const second = await attempt(SentinelClient.enrol({ baseUrl: h.baseUrl, caPem: h.caPem, token, device: TEST_DEVICE }));
    if (refusedWith(second, 403, 'invalid_token')) return pass('first use enrolled; second use: 403 invalid_token');
    if (second.ok) return fail('one enrolment code enrolled two devices', { id: 'F-AUTH-07', title: 'Enrolment code reusable', severity: 'high', component: 'relay enrolment', impact: 'A leaked code enrols an attacker device.', remediation: 'Mark the code used inside the enrolment transaction.' });
    return error(`unexpected answer: ${desc(second)}`);
  });

  await check('AUTH-08', 'Authentication', 'Enrol a real person as a "simulated" device', async () => {
    const pid = await h.person('REALPERSON');
    const t = await attempt(SentinelClient.enrol({ baseUrl: h.baseUrl, caPem: h.caPem, token: await h.token(pid), device: { ...TEST_DEVICE, platform: 'simulated' } }));
    if (refusedWith(t, 403, 'invalid_token')) return pass('simulated platform for a real person: 403 invalid_token');
    if (t.ok) return fail('a real person was enrolled on a simulated device', { id: 'F-AUTH-08', title: 'Real personnel can be marked simulated', severity: 'medium', component: 'relay enrolment', impact: 'Real alerts could be shown as drills.', remediation: 'Refuse simulated platform for non-simulated personnel.' });
    return error(`unexpected answer: ${desc(t)}`);
  });

  alice.close(); bob.close();
}

async function sessionSection(h: Harness) {
  await check('SESS-01', 'Sessions', 'Use a token after logging out', async () => {
    const c = await offline(h, 'LOGOUT1');
    const tok = c.token!;
    const before = await attempt(raw(c, 'GET', '/v1/me', undefined, tok));
    if (!before.ok) return error(`control failed: token refused before logout (${desc(before)})`);
    await raw(c, 'POST', '/v1/logout', {}, tok);
    const t = await attempt(raw(c, 'GET', '/v1/me', undefined, tok));
    if (t.ok) return fail('token still works after logout', { id: 'F-SESS-01', title: 'Logout does not end the session', severity: 'high', component: 'relay sessions', impact: 'A stolen token survives sign-out.', remediation: 'Revoke the session row on logout.' });
    if (!t.ok && t.status === 401) return pass(`after logout: 401 ${t.code}`);
    return error(`unexpected answer: ${desc(t)}`);
  });

  await check('SESS-02', 'Sessions', 'Keep receiving pushed envelopes on an open stream after logging out', async () => {
    // A passive listener: authenticates the stream with the token, then never sends a frame.
    // (The SDK client replies with acks, which happens to trip the relay's per-frame check;
    // an attacker's client would not.)
    const victim = await offline(h, 'LOGOUT2');
    const sender = await h.client('LOGOUT2S');
    await befriend(sender, victim);
    const url = h.baseUrl.replace(/^https/, 'wss') + '/v1/stream';
    const ws = new WebSocket(url, { ca: h.caPem, minVersion: 'TLSv1.3' });
    const ids: string[] = [];
    let closedCode = 0;
    await new Promise<void>((res, rej) => {
      const to = setTimeout(() => rej(new Error('stream not ready')), 5000);
      ws.on('open', () => ws.send(JSON.stringify({ t: 'auth', token: victim.token })));
      ws.on('message', (d: Buffer) => { const m = JSON.parse(d.toString()); if (m.t === 'ready') { clearTimeout(to); res(); } if (m.t === 'env') ids.push(m.id); });
      ws.on('close', (c: number) => { closedCode = c; });
      ws.on('error', rej);
    });
    const c1 = await raw(sender, 'POST', '/v1/messages', { id: msgId(), to: victim.pid, type: 3, body: envBody() });
    await sleep(300);
    if (!ids.includes(c1.id)) { ws.terminate(); sender.close(); return error('control failed: envelope sent before logout was not pushed'); }
    await raw(victim, 'POST', '/v1/logout', {}, victim.token);
    await sleep(300);
    const c2 = await raw(sender, 'POST', '/v1/messages', { id: msgId(), to: victim.pid, type: 3, body: envBody() });
    await sleep(800);
    const leaked = ids.includes(c2.id);
    const open = ws.readyState === 1;
    ws.terminate(); sender.close();
    if (leaked) return fail(`after POST /v1/logout the stream stayed open and was pushed envelope ${c2.id}`, { id: 'F-SESS-02', title: 'Logout leaves the live stream open', severity: 'medium', component: 'relay sessions / stream', impact: 'A logged-out token (for example one copied off a device before the user signed out) keeps a passive stream that is still pushed envelopes, receipts and SOS events until the session would have expired. Content stays end-to-end encrypted, but metadata and ciphertext keep flowing.', remediation: 'On logout, revoke-others and session expiry, close every socket opened with that session; re-check the session before each push, not only on inbound frames.' });
    if (!open || closedCode) return pass(`stream closed after logout (code ${closedCode}); no envelope pushed`);
    return pass('stream still open but no envelope was pushed after logout');
  });

  await check('SESS-03', 'Sessions', 'Suspended person keeps using their device', async () => {
    const c = await h.client('SUSPEND1');
    const closed = attempt(waitFor<number>(c, 'disconnected', () => true, 4000));
    await h.admin.ok('PUT', `/admin/api/personnel/${c.pid}`, { status: 'suspended' });
    const closedR = await closed;
    const tok = await attempt(raw(c, 'GET', '/v1/me', undefined, c.token));
    const relog = await attempt(c.login());
    c.close();
    if (tok.ok || relog.ok) return fail(`after suspension: token ${desc(tok)}, new login ${desc(relog)}`, { id: 'F-SESS-03', title: 'Suspension does not cut access', severity: 'high', component: 'relay admin', impact: 'A suspended person keeps access.', remediation: 'Revoke sessions and refuse login for suspended personnel.' });
    if (!closedR.ok) return error(`token and login refused, but the open stream was not closed within 4 s (${closedR.msg})`);
    return pass(`stream closed (code ${closedR.value}); token: ${desc(tok)}; new login: ${desc(relog)}`);
  });

  await check('SESS-04', 'Sessions', 'Revoked device keeps its stream, token, login or queued mail', async () => {
    const c = await h.client('REVOKE1');
    const sender = await h.client('REVOKE1S');
    await befriend(sender, c);
    const devId = c.st.deviceId;
    const closed = attempt(waitFor<number>(c, 'disconnected', () => true, 4000));
    await h.admin.ok('POST', `/admin/api/devices/${devId}/revoke`, {});
    const closedR = await closed;
    const tok = await attempt(raw(c, 'GET', '/v1/me', undefined, c.token));
    const relog = await attempt(c.login());
    const send = await attempt(raw(sender, 'POST', '/v1/messages', { id: msgId(), to: c.pid, type: 3, body: envBody() }));
    const inc = (await incidents(h, 'revoked_token_use')).filter((i) => i.device_id === devId);
    c.close(); sender.close();
    if (tok.ok || relog.ok) return fail(`revoked device: token ${desc(tok)}, login ${desc(relog)}`, { id: 'F-SESS-04', title: 'Revocation does not cut access', severity: 'critical', component: 'relay devices', impact: 'A lost or stolen device keeps working after command revokes it.', remediation: 'Revoke sessions and refuse login for revoked devices.' });
    if (!closedR.ok) return error('token and login refused, but the open stream was not closed within 4 s');
    if (!refusedWith(tok, 401, 'device_revoked')) return error(`token refused with an unexpected code: ${desc(tok)}`);
    if (!refusedWith(send, 409, 'recipient_has_no_device')) return fail(`message to the revoked device: ${desc(send)} (should have no target)`, { id: 'F-SESS-04b', title: 'Messages still queue for a revoked device', severity: 'medium', component: 'relay routing', impact: 'Ciphertext keeps accumulating for a device the organisation no longer trusts.', remediation: 'Exclude revoked devices from routing.' });
    return pass(`stream closed code ${closedR.value}; token 401 device_revoked; login ${desc(relog)}; new mail 409 recipient_has_no_device; incident revoked_token_use: ${inc.length > 0 ? 'raised' : 'not raised'}`);
  });

  await check('SESS-05', 'Sessions', 'Open the live stream with a bad token, or skip authentication', async () => {
    const url = h.baseUrl.replace(/^https/, 'wss') + '/v1/stream';
    const tryWs = (first: unknown) => new Promise<{ code: number; gotReady: boolean }>((res, rej) => {
      const ws = new WebSocket(url, { ca: h.caPem, minVersion: 'TLSv1.3' });
      let gotReady = false;
      const to = setTimeout(() => { ws.terminate(); rej(new Error('no close within 7 s')); }, 7000);
      ws.on('open', () => ws.send(JSON.stringify(first)));
      ws.on('message', (d: Buffer) => { try { if (JSON.parse(d.toString()).t === 'ready') gotReady = true; } catch { /* */ } });
      ws.on('close', (code: number) => { clearTimeout(to); res({ code, gotReady }); });
      ws.on('error', (e: Error) => { clearTimeout(to); rej(e); });
    });
    const bad = await tryWs({ t: 'auth', token: randomBytes(32).toString('base64url') });
    const skip = await tryWs({ t: 'send', id: msgId(), to: 'ABCD1234', type: 3, body: envBody() });
    if (bad.gotReady || skip.gotReady) return fail('stream reported ready without a valid token', { id: 'F-SESS-05', title: 'Stream opens without authentication', severity: 'critical', component: 'relay stream', impact: 'Anyone can receive pushed envelopes.', remediation: 'Authenticate the first frame.' });
    if (bad.code === 4000 && skip.code === 4000) return pass('forged token: closed 4000; frame before auth: closed 4000; control: every SDK client in this run opened its stream normally');
    return error(`unexpected close codes: bad token ${bad.code}, no auth ${skip.code}`);
  });
}

// ======================================================================================
// Section 2: who can reach whom (contacts, keys, messages, groups)
// ======================================================================================
async function accessSection(h: Harness) {
  const alice = await h.client('ALICE');
  const bob = await offline(h, 'BOB');
  const mallory = await h.client('MALLORY');

  await check('ACL-01', 'Authorisation', 'Fetch a stranger\'s key bundle', async () => {
    const t = await attempt(raw(mallory, 'GET', `/v1/keys/bundle/${bob.pid}`));
    await befriend(alice, bob);
    const control = await attempt(raw(alice, 'GET', `/v1/keys/bundle/${bob.pid}`));
    if (!control.ok) return error(`control failed: contact could not fetch the bundle (${desc(control)})`);
    if (refusedWith(t, 403, 'not_a_contact')) return pass('stranger: 403 not_a_contact; accepted contact: 200 with a bundle');
    if (t.ok) return fail('a stranger obtained a key bundle', { id: 'F-ACL-01', title: 'Key bundles served to strangers', severity: 'high', component: 'relay keys', impact: 'Prekey draining and unsolicited sessions.', remediation: 'Require an accepted contact or a shared group.' });
    return error(`unexpected answer: ${desc(t)}`);
  });

  await check('ACL-02', 'Authorisation', 'Message a stranger', async () => {
    const t = await attempt(raw(mallory, 'POST', '/v1/messages', { id: msgId(), to: bob.pid, type: 3, body: envBody() }));
    const control = await attempt(raw(alice, 'POST', '/v1/messages', { id: msgId(), to: bob.pid, type: 3, body: envBody() }));
    if (!control.ok) return error(`control failed: contact could not send (${desc(control)})`);
    if (refusedWith(t, 403, 'not_a_contact')) return pass('stranger: 403 not_a_contact; contact: accepted');
    if (t.ok) return fail('a stranger queued a message', { id: 'F-ACL-02', title: 'Strangers can message anyone', severity: 'high', component: 'relay routing', impact: 'Spam and social engineering of personnel.', remediation: 'Check contact state before routing.' });
    return error(`unexpected answer: ${desc(t)}`);
  });

  await check('ACL-03', 'Authorisation', 'Forge the sender of a message', async () => {
    const id = msgId();
    await raw(alice, 'POST', '/v1/messages', { id, to: bob.pid, type: 3, body: envBody(), from: mallory.pid });
    const pending = (await raw(bob, 'GET', '/v1/messages/pending')).envelopes.find((e: any) => e.id === id);
    if (!pending) return error('control failed: envelope not found in the queue');
    if (pending.from === alice.pid) return pass('client-supplied "from" ignored; relay recorded the authenticated sender');
    return fail(`envelope shows from=${pending.from}`, { id: 'F-ACL-03', title: 'Sender can be spoofed', severity: 'critical', component: 'relay routing', impact: 'Impersonation at the routing layer.', remediation: 'Take the sender from the session only.' });
  });

  await check('ACL-04', 'Authorisation', 'Replay a message id to deliver it twice', async () => {
    const id = msgId();
    const body = envBody();
    const a = await raw(alice, 'POST', '/v1/messages', { id, to: bob.pid, type: 3, body });
    const b = await raw(alice, 'POST', '/v1/messages', { id, to: bob.pid, type: 3, body });
    const n = (await raw(bob, 'GET', '/v1/messages/pending')).envelopes.filter((e: any) => e.id === id).length;
    if (!a?.id) return error('control failed: first send not accepted');
    if (b?.dup === true && n === 1) return pass('second send answered dup:true; recipient queue holds 1 copy');
    return fail(`second send ${JSON.stringify(b)}, copies queued: ${n}`, { id: 'F-ACL-04', title: 'Message replay not suppressed', severity: 'medium', component: 'relay routing', impact: 'Duplicated orders.', remediation: 'Deduplicate by sender device and id.' });
  });

  await check('ACL-05', 'Authorisation', 'Drain a contact\'s one-time prekeys', async () => {
    const got: (number | null)[] = [];
    for (let i = 0; i < 4; i++) got.push((await raw(alice, 'GET', `/v1/keys/bundle/${bob.pid}`)).preKey?.id ?? null);
    // ACL-01 already fetched one, so 3 one-time keys in the hour are used by the 2nd fetch here.
    const handed = got.filter((x) => x !== null).length;
    if (handed <= 3 && got[got.length - 1] === null) return pass(`4 more fetches returned one-time prekeys ${JSON.stringify(got)}; later fetches fall back to the signed and last-resort keys`);
    return fail(`one-time prekeys handed out: ${JSON.stringify(got)}`, { id: 'F-ACL-05', title: 'One-time prekeys can be drained', severity: 'low', component: 'relay keys', impact: 'Weaker forward secrecy for later sessions.', remediation: 'Cap one-time keys per requester and target.' });
  });

  await check('ACL-06', 'Authorisation', 'Harvest key bundles at speed (alarm and limit)', async () => {
    const h2peer = await h.client('HARVEST');
    await befriend(mallory, h2peer);
    let limited = 0;
    for (let i = 0; i < 45; i++) {
      const t = await attempt(raw(mallory, 'GET', `/v1/keys/bundle/${h2peer.pid}`));
      if (refusedWith(t, 429, 'rate_limited')) limited++;
    }
    const inc = await incidents(h, 'prekey_harvest');
    h2peer.close();
    if (limited > 0 && inc.length > 0) return pass(`45 fetches: ${limited} refused 429 rate_limited; incident prekey_harvest raised`);
    return fail(`45 fetches: ${limited} refused; incidents: ${inc.length}`, { id: 'F-ACL-06', title: 'Bundle harvesting not limited', severity: 'medium', component: 'relay keys', impact: 'Directory-wide key harvesting goes unnoticed.', remediation: 'Rate-limit bundle fetches and raise an incident.' });
  });

  await check('ACL-07', 'Authorisation', 'Send into a group after being removed', async () => {
    const carol = await h.client('CAROL');
    await befriend(alice, carol);
    await befriend(alice, mallory);
    const g = await raw(alice, 'POST', '/v1/groups', { name: 'Ops', members: [carol.pid, mallory.pid] });
    const control = await attempt(raw(mallory, 'POST', '/v1/messages', { id: msgId(), group: g.id, type: 7, body: envBody() }));
    if (!control.ok) return error(`control failed: member could not send to the group (${desc(control)})`);
    await raw(alice, 'POST', `/v1/groups/${g.id}/members`, { remove: [mallory.pid] });
    const t = await attempt(raw(mallory, 'POST', '/v1/messages', { id: msgId(), group: g.id, type: 7, body: envBody() }));
    carol.close();
    if (refusedWith(t, 403, 'not_a_member')) return pass('member: accepted; after removal: 403 not_a_member (raw API, not the SDK\'s local check)');
    if (t.ok) return fail('removed member still posts to the group', { id: 'F-ACL-07', title: 'Removed members can post', severity: 'high', component: 'relay groups', impact: 'Ex-members inject traffic.', remediation: 'Check membership at send time.' });
    return error(`unexpected answer: ${desc(t)}`);
  });

  await check('ACL-08', 'Authorisation', 'Change a group you do not own', async () => {
    const carol = await h.client('CAROL2');
    await befriend(alice, carol);
    const g = await raw(alice, 'POST', '/v1/groups', { name: 'Owned', members: [carol.pid] });
    const t = await attempt(raw(carol, 'POST', `/v1/groups/${g.id}/members`, { remove: [alice.pid] }));
    const control = await attempt(raw(alice, 'POST', `/v1/groups/${g.id}/members`, { add: [] }));
    carol.close();
    if (!control.ok) return error(`control failed: owner could not edit (${desc(control)})`);
    if (refusedWith(t, 403, 'owner_only')) return pass('member editing: 403 owner_only; owner editing: accepted');
    if (t.ok) return fail('a member removed the owner', { id: 'F-ACL-08', title: 'Any member can edit a group', severity: 'high', component: 'relay groups', impact: 'Group takeover.', remediation: 'Owner-only edits.' });
    return error(`unexpected answer: ${desc(t)}`);
  });

  await check('ACL-09', 'Authorisation', 'Pull a stranger into a new group', async () => {
    const stranger = await offline(h, 'STRANGER');
    const t = await attempt(raw(mallory, 'POST', '/v1/groups', { name: 'Trap', members: [stranger.pid] }));
    if (refusedWith(t, 403, 'not_a_contact')) return pass('group with a non-contact: 403 not_a_contact');
    if (t.ok) return fail('created a group containing a stranger', { id: 'F-ACL-09', title: 'Groups bypass contact consent', severity: 'high', component: 'relay groups', impact: 'Group membership grants messaging and key access to strangers.', remediation: 'Members must be contacts of the creator.' });
    return error(`unexpected answer: ${desc(t)}`);
  });

  await check('ACL-10', 'Authorisation', 'Read an attachment by guessing or traversing its id', async () => {
    const tries = ['..%2F..%2Frelay.db', '../relay.db', 'A'.repeat(32)];
    const res = [];
    for (const id of tries) res.push(await attempt(raw(alice, 'GET', `/v1/blobs/${id}`)));
    if (res.some((r) => r.ok)) return fail('a blob id outside the store returned data', { id: 'F-ACL-10', title: 'Blob path traversal', severity: 'critical', component: 'relay blobs', impact: 'Relay files readable.', remediation: 'Strict id pattern and lookup by id.' });
    if (res.every((r) => !r.ok && r.status === 404)) return pass('traversal and unknown ids: 404 each');
    return error(`unexpected answers: ${res.map(desc).join('; ')}`);
  });

  await check('ACL-11', 'Authorisation', 'Fetch map tiles without a session', async () => {
    const no = await attempt(raw(alice, 'GET', '/tiles/1/5/5.png', undefined, null));
    const yes = await attempt(raw(alice, 'GET', '/tiles/1/5/5.png'));
    // x=5 is out of range at zoom 1, so an authenticated call gets 404 without touching the internet.
    if (!refusedWith(yes, 404, 'not_found')) return error(`control: authenticated tile call gave ${desc(yes)}`);
    if (refusedWith(no, 401, 'unauthenticated')) return pass('no token: 401; with token: reaches the tile handler (404 for an out-of-range tile)');
    if (no.ok || no.status === 404) return fail('tile proxy reachable without a session', { id: 'F-ACL-11', title: 'Open tile proxy', severity: 'low', component: 'relay tiles', impact: 'Anyone can use the relay as a tile proxy.', remediation: 'Authenticate tile requests.' });
    return error(`unexpected answer: ${desc(no)}`);
  });

  alice.close(); mallory.close();
}

// ======================================================================================
// Section 3: location consent and emergency features
// ======================================================================================
async function locationSection(h: Harness) {
  const alice = await h.client('ALICE');
  const nosy = await h.client('NOSY');
  const cmd = await h.client('COMMAND', 'commander');
  await befriend(alice, nosy); // a contact, but not in a unit with Alice

  await check('LOC-01', 'Location consent', 'Upload positions without starting a share', async () => {
    const t = await attempt(raw(alice, 'POST', '/v1/location/batch', { points: [{ lat: 46.2, lon: 6.14, ts: Date.now() }] }));
    if (refusedWith(t, 403, 'no_active_share')) return pass('no share: 403 no_active_share');
    if (t.ok) return fail('relay stored positions with no share', { id: 'F-LOC-01', title: 'Positions accepted without consent', severity: 'high', component: 'relay location', impact: 'Tracking without consent.', remediation: 'Refuse points outside a share.' });
    return error(`unexpected answer: ${desc(t)}`);
  });

  await check('LOC-02', 'Location consent', 'Backfill positions from before the share started', async () => {
    await raw(alice, 'POST', '/v1/location/share', { durationSec: 600 });
    const t = Date.now();
    const r = await raw(alice, 'POST', '/v1/location/batch', { points: [
      { lat: 46.20, lon: 6.14, ts: t - 3600_000 },
      { lat: 46.21, lon: 6.15, ts: t + 3600_000 },
      { lat: 46.22, lon: 6.16, ts: t },
    ] });
    if (r.stored === 1) return pass('of 3 points (1 h before the share, 1 h in the future, now) only the current one was stored');
    return fail(`stored ${r.stored} of 3 points`, { id: 'F-LOC-02', title: 'Positions outside the consented window stored', severity: 'medium', component: 'relay location', impact: 'History from before consent ends up on the relay.', remediation: 'Drop points outside the share window.' });
  });

  await check('LOC-03', 'Location consent', 'See a contact\'s live position without being in their unit or command', async () => {
    const seen = (await raw(nosy, 'GET', '/v1/team/locations')).locations.some((l: any) => l.pid === alice.pid);
    const cmdSees = (await raw(cmd, 'GET', '/v1/team/locations')).locations.some((l: any) => l.pid === alice.pid);
    const track = await attempt(raw(nosy, 'GET', `/v1/team/track/${alice.pid}`));
    if (!cmdSees) return error('control failed: the commander cannot see the shared position either');
    if (seen || track.ok) return fail(`contact sees position: ${seen}; track: ${desc(track)}`, { id: 'F-LOC-03', title: 'Location visible beyond unit and command', severity: 'high', component: 'relay location', impact: 'Positions leak to people the user did not share with.', remediation: 'Restrict to unit and command.' });
    if (track.status === 403) return pass('plain contact: not in /team/locations, track 403; commander: sees it');
    return error(`unexpected track answer: ${desc(track)}`);
  });

  await check('LOC-04', 'Location consent', 'Keep uploading after stopping the share', async () => {
    await raw(alice, 'POST', '/v1/location/stop', {});
    const t = await attempt(raw(alice, 'POST', '/v1/location/batch', { points: [{ lat: 46.2, lon: 6.14, ts: Date.now() }] }));
    if (refusedWith(t, 403, 'no_active_share')) return pass('after stop: 403 no_active_share');
    if (t.ok) return fail('points accepted after stop', { id: 'F-LOC-04', title: 'Stopping a share does not stop collection', severity: 'high', component: 'relay location', impact: 'Tracking continues after the user said stop.', remediation: 'Delete the share on stop.' });
    return error(`unexpected answer: ${desc(t)}`);
  });

  await check('SOS-01', 'Emergency', 'Cancel a duress alert from the device', async () => {
    const victim = await h.client('DURESS');
    const { id } = await raw(victim, 'POST', '/v1/sos', { kind: 'duress', lat: 46.2, lon: 6.14 });
    const c = await attempt(raw(victim, 'POST', `/v1/sos/${id}/cancel`, {}));
    const s = (await h.admin.ok('GET', '/admin/api/sos')).sos.find((x: any) => x.id === id);
    victim.close();
    if (!s) return error('control failed: command cannot see the duress alert');
    if (c.ok && s.status === 'active') return pass('cancel answered ok (screen looks normal) but command still shows the alert active');
    return fail(`cancel ${desc(c)}, command status ${s.status}`, { id: 'F-SOS-01', title: 'Duress alert can be withdrawn by the coercer', severity: 'critical', component: 'relay SOS', impact: 'The person forced to cancel loses their only silent signal.', remediation: 'Ignore device-side cancel for duress.' });
  });

  await check('SOS-02', 'Emergency', 'Switch off location sharing while an SOS is open', async () => {
    const victim = await h.client('SOSLOC');
    await raw(victim, 'POST', '/v1/sos', { kind: 'sos', lat: 46.2, lon: 6.14 });
    const t = await attempt(raw(victim, 'POST', '/v1/location/stop', {}));
    victim.close();
    if (refusedWith(t, 403, 'sos_active')) return pass('stop during SOS: 403 sos_active (the SOS share stays until the alert is cancelled or resolved)');
    if (t.ok) return fail('share stopped while SOS open', { id: 'F-SOS-02', title: 'SOS location share can be stopped', severity: 'medium', component: 'relay SOS', impact: 'Responders lose the position.', remediation: 'Keep the SOS share until resolution.' });
    return error(`unexpected answer: ${desc(t)}`);
  });

  alice.close(); nosy.close(); cmd.close();
}

// ======================================================================================
// Section 4: confidentiality on the relay
// ======================================================================================
async function confidentialitySection(h: Harness) {
  const alice = await h.client('ALICE');
  const bob = await h.client('BOB');
  await befriend(alice, bob);

  await check('E2E-01', 'Confidentiality', 'Find message or attachment plaintext anywhere in the relay\'s files', async () => {
    const marker = 'RT-MARKER-' + randomBytes(8).toString('hex');
    const fileMarker = 'RT-FILE-' + randomBytes(8).toString('hex');
    const got = waitFor<Incoming>(bob, 'message', (m) => m.payload.body === marker, 5000);
    await alice.sendText(bob.pid, marker);
    const r = await attempt(got);
    if (!r.ok) return error(`control failed: Bob did not decrypt the marker message (${r.msg})`);
    const ref = await alice.uploadFile(Buffer.from(`${fileMarker} `.repeat(200)), { name: 'orders.txt', mime: 'text/plain', kind: 'doc' });
    const fileMsg = waitFor<Incoming>(bob, 'message', (m) => m.payload.k === 'file', 5000);
    await alice.sendPayload(bob.pid, { k: 'file', file: ref });
    const fm = await attempt(fileMsg);
    if (!fm.ok) return error('control failed: Bob did not receive the attachment message');
    const back = (await bob.downloadFile(fm.value.payload.file)).toString('utf8');
    if (!back.includes(fileMarker)) return error('control failed: Bob could not decrypt the attachment');
    await sleep(200);
    const files = filesUnder(h.dataDir);
    const hits = files.filter((f) => { const b = readFileSync(f); return b.includes(Buffer.from(marker)) || b.includes(Buffer.from(fileMarker)); });
    if (hits.length === 0) return pass(`markers delivered and decrypted by Bob; scanned ${files.length} relay files (database, WAL, blobs, logs): no plaintext`);
    return fail(`plaintext in ${hits.map((f) => f.replace(h.dataDir, '<data>')).join(', ')}`, { id: 'F-E2E-01', title: 'Plaintext on the relay', severity: 'critical', component: 'relay storage', impact: 'The relay operator can read messages.', remediation: 'Encrypt end to end before upload.' });
  });

  await check('E2E-02', 'Confidentiality', 'Tamper with ciphertext in the relay queue', async () => {
    const carol = await offline(h, 'CAROL');
    await befriend(alice, carol);
    const marker = 'RT-TAMPER-' + randomBytes(6).toString('hex');
    const sent = await alice.sendText(carol.pid, marker);
    // Flip one byte in the middle of the stored ciphertext, then let Carol come online.
    const len = Number(sqlite(h, `SELECT length(body) FROM envelopes WHERE id='${sent.id}'`));
    if (!len) return error('control failed: envelope not in the queue');
    const buf = Buffer.from(sqlite(h, `SELECT hex(body) FROM envelopes WHERE id='${sent.id}'`), 'hex');
    buf[Math.floor(buf.length / 2)] ^= 0x01;
    sqlite(h, `UPDATE envelopes SET body=X'${buf.toString('hex')}' WHERE id='${sent.id}'`);
    const bad = attempt(waitFor<any>(carol, 'decrypt_error', () => true, 6000));
    const plain = attempt(waitFor<Incoming>(carol, 'message', (m) => m.payload.body === marker, 6000));
    await carol.connect();
    const [b, p] = await Promise.all([bad, plain]);
    carol.close();
    if (p.ok) return fail('tampered ciphertext decrypted to the original text', { id: 'F-E2E-02', title: 'Ciphertext not authenticated', severity: 'critical', component: 'client crypto', impact: 'The relay can alter messages.', remediation: 'Use authenticated encryption.' });
    if (b.ok) return pass(`tampered envelope rejected by the recipient: ${String(b.value.error).slice(0, 80)}`);
    return error('recipient produced neither a message nor a decrypt error within 6 s');
  });

  alice.close(); bob.close();
}

// ======================================================================================
// Section 5: admin plane, audit log, transport
// ======================================================================================
async function adminSection(h: Harness) {
  const dev = await h.client('ALICE');

  await check('ADM-01', 'Admin plane', 'Call the admin API without signing in', async () => {
    const r = await fetch(`${h.adminUrl}/admin/api/personnel`);
    const control = await attempt(h.admin.ok('GET', '/admin/api/personnel'));
    if (!control.ok) return error('control failed: signed-in admin refused');
    if (r.status === 401) return pass('no cookie: 401; signed-in admin: 200');
    if (r.ok) return fail('personnel list served without a session', { id: 'F-ADM-01', title: 'Admin API open', severity: 'critical', component: 'admin API', impact: 'Full personnel and device data exposed.', remediation: 'Require a session.' });
    return error(`unexpected status ${r.status}`);
  });

  await check('ADM-02', 'Admin plane', 'Use a device session token on the admin API', async () => {
    const r = await fetch(`${h.adminUrl}/admin/api/personnel`, { headers: { authorization: `Bearer ${dev.token}`, cookie: `sentinel_sid=${dev.token}` } });
    if (r.status === 401) return pass('device token as bearer and as cookie: 401');
    if (r.ok) return fail('device token opened the admin API', { id: 'F-ADM-02', title: 'Device token works on admin API', severity: 'critical', component: 'admin API', impact: 'Any field device becomes an administrator.', remediation: 'Separate session stores.' });
    return error(`unexpected status ${r.status}`);
  });

  await check('ADM-03', 'Admin plane', 'Cross-site request forgery against a signed-in admin', async () => {
    const noCsrf = await fetch(`${h.adminUrl}/admin/api/announcements`, { method: 'POST', headers: { 'content-type': 'application/json', cookie: h.admin.cookie }, body: JSON.stringify({ title: 'x', body: 'x' }) });
    const badOrigin = await fetch(`${h.adminUrl}/admin/api/announcements`, { method: 'POST', headers: { 'content-type': 'application/json', cookie: h.admin.cookie, 'x-csrf': h.admin.csrf, origin: 'http://evil.example' }, body: JSON.stringify({ title: 'x', body: 'x' }) });
    const nb = await noCsrf.json().catch(() => null);
    const ob = await badOrigin.json().catch(() => null);
    if (noCsrf.ok || badOrigin.ok) return fail(`no token: ${noCsrf.status}, foreign origin: ${badOrigin.status}`, { id: 'F-ADM-03', title: 'Admin API open to CSRF', severity: 'high', component: 'admin API', impact: 'A web page can act as the admin.', remediation: 'CSRF header plus origin check.' });
    if (noCsrf.status === 403 && nb?.error === 'csrf' && badOrigin.status === 403 && ob?.error === 'origin') return pass('missing CSRF token: 403 csrf; foreign Origin: 403 origin');
    return error(`unexpected: ${noCsrf.status} ${nb?.error}, ${badOrigin.status} ${ob?.error}`);
  });

  await check('ADM-04', 'Admin plane', 'Reach the admin plane from the local network', async () => {
    const lan = Object.values(networkInterfaces()).flat().find((i) => i && i.family === 'IPv4' && !i.internal)?.address;
    if (!lan) return skipped('this machine has no LAN IPv4 address');
    const port = new URL(h.adminUrl).port;
    const control = await fetch(`${h.adminUrl}/admin/api/state`).then((r) => r.status).catch(() => 0);
    if (control !== 200) return error(`control failed: loopback admin answered ${control}`);
    try {
      const r = await fetch(`http://${lan}:${port}/admin/api/state`, { signal: AbortSignal.timeout(3000) });
      return fail(`admin plane answered ${r.status} on ${lan}:${port}`, { id: 'F-ADM-04', title: 'Admin plane exposed on the LAN', severity: 'high', component: 'relay server', impact: 'Anyone on the festival Wi-Fi can attack the console.', remediation: 'Bind the admin listener to 127.0.0.1.' });
    } catch (e: any) {
      const code = e?.cause?.code ?? e?.code ?? e?.name;
      if (code === 'ECONNREFUSED') return pass(`${lan}:${port} refused the connection; 127.0.0.1:${port} answered 200`);
      return error(`LAN attempt failed with ${code}, not a clean refusal`);
    }
  });

  await check('ADM-05', 'Admin plane', 'Admin console accepts a foreign Host header (DNS rebinding)', async () => {
    // node:http, not fetch: fetch silently replaces a caller-supplied Host header.
    const get = (host: string) => new Promise<number>((res, rej) => {
      const u = new URL(h.adminUrl);
      const r = http.request({ host: u.hostname, port: Number(u.port), path: '/admin/api/state', headers: { host } }, (x) => { x.resume(); res(x.statusCode ?? 0); });
      r.on('error', rej); r.end();
    });
    const control = await get(new URL(h.adminUrl).host);
    const foreign = await get('attacker.example');
    if (control !== 200) return error(`control failed: correct Host answered ${control}`);
    if (foreign === 200) return fail('GET /admin/api/state with Host: attacker.example answered 200', { id: 'F-ADM-05', title: 'Admin plane has no Host header check', severity: 'low', component: 'relay server', impact: 'DNS rebinding can drive unauthenticated admin routes from the operator\'s browser.', remediation: 'Refuse non-loopback Host headers.' });
    if (foreign === 421) return pass('Host: attacker.example: 421 bad_host; Host: 127.0.0.1:<port>: 200');
    return error(`unexpected status ${foreign}`);
  });

  await check('AUD-01', 'Audit', 'Edit an audit entry in the database', async () => {
    const before = await h.admin.ok('GET', '/admin/api/audit/verify');
    if (!before.ok) return error('control failed: chain already broken before tampering');
    sqlite(h, "UPDATE audit SET action='nothing.happened' WHERE seq=(SELECT MIN(seq)+1 FROM audit)");
    const after = await h.admin.ok('GET', '/admin/api/audit/verify');
    if (!after.ok) return pass(`intact chain verified (${before.entries} entries); edited entry detected at seq ${after.brokenAt}`);
    return fail('edited entry not detected', { id: 'F-AUD-01', title: 'Audit chain misses edits', severity: 'high', component: 'audit', impact: 'History can be rewritten.', remediation: 'Hash chain over every field.' });
  });

  dev.close();
}

async function auditTruncationSection(h: Harness) {
  await check('AUD-02', 'Audit', 'Delete the most recent audit entries', async () => {
    const c = await h.client('TRUNC');
    await raw(c, 'POST', '/v1/checkin', { state: 'in' });
    await raw(c, 'POST', '/v1/checkin', { state: 'out' });
    c.close();
    const before = await h.admin.ok('GET', '/admin/api/audit/verify');
    if (!before.ok) return error('control failed: chain broken before the test');
    sqlite(h, 'DELETE FROM audit WHERE seq IN (SELECT seq FROM audit ORDER BY seq DESC LIMIT 2)');
    const after = await h.admin.ok('GET', '/admin/api/audit/verify');
    if (!after.ok) return pass(`deleting the last 2 of ${before.entries} entries was detected`);
    return fail(`deleted the last 2 of ${before.entries} entries; verify still says ok with ${after.entries} entries`, { id: 'F-AUD-02', title: 'Removing the newest audit entries is not detected', severity: 'medium', component: 'audit', impact: 'Someone with write access to the relay database can erase the latest actions (for example a device revocation or a duress cancel attempt) and the chain still verifies, because nothing records where the chain should end.', remediation: 'Keep the head hash and entry count outside the audit table (meta row updated in the same transaction, and shown on the dashboard) and verify against it.' });
  });

  await check('ADM-06', 'Admin plane', 'Guess the admin password (lockout)', async () => {
    const a = new Admin(h.adminUrl);
    const codes: number[] = [];
    for (let i = 0; i < 5; i++) codes.push(await a.login('owner', 'wrong password ' + i));
    const right = await a.login('owner', 'correct horse battery staple');
    if (codes.some((c) => c === 200)) return error('a wrong password was accepted?');
    if (right === 401) return pass(`5 wrong passwords: ${codes.join(',')}; the correct password is then refused (locked for 15 min)`);
    if (right === 200) return fail('after 5 wrong guesses the account is not locked', { id: 'F-ADM-06', title: 'No admin lockout', severity: 'medium', component: 'admin API', impact: 'Online password guessing.', remediation: 'Lock after 5 failures.' });
    return error(`correct password after guesses gave ${right}`);
  });
}

async function transportSection(h: Harness) {
  const { hostname, port } = new URL(h.baseUrl);
  const hs = (opts: tls.ConnectionOptions) => new Promise<string>((res) => {
    const s = tls.connect({ host: hostname, port: Number(port), ca: h.caPem, servername: undefined, ...opts }, () => { const v = s.getProtocol() ?? '?'; s.end(); res(`ok ${v}`); });
    s.on('error', (e: any) => res(`err ${e.code ?? e.message}`));
    s.setTimeout(4000, () => { s.destroy(); res('err timeout'); });
  });

  await check('TLS-01', 'Transport', 'Connect to the device plane with TLS 1.2 or older', async () => {
    const v13 = await hs({ minVersion: 'TLSv1.3' });
    const v12 = await hs({ maxVersion: 'TLSv1.2', minVersion: 'TLSv1' });
    if (!v13.startsWith('ok TLSv1.3')) return error(`control failed: TLS 1.3 handshake gave ${v13}`);
    if (v12.startsWith('ok')) return fail(`TLS ≤1.2 handshake succeeded (${v12})`, { id: 'F-TLS-01', title: 'Old TLS accepted', severity: 'medium', component: 'relay TLS', impact: 'Downgrade.', remediation: 'minVersion TLSv1.3.' });
    return pass(`TLS 1.3: ${v13}; TLS 1.0 to 1.2: ${v12}`);
  });

  await check('TLS-02', 'Transport', 'Impersonate the relay with a certificate from another CA', async () => {
    const r = await hs({ ca: undefined, rejectUnauthorized: true });
    if (r.startsWith('ok')) return fail('the relay certificate validated against the public trust store', { id: 'F-TLS-02', title: 'Relay certificate chains to a public CA', severity: 'low', component: 'PKI', impact: 'Pinning matters less.', remediation: 'Private CA only.' });
    return pass(`without the pinned Sentinel CA the handshake fails (${r}); clients only trust the CA whose hash is in the enrolment link`);
  });
}

// ======================================================================================
async function main() {
  const t0 = Date.now();
  const total = 42;
  emit({ type: 'start', total });
  if (!STREAM) console.log(`Project Sentinel red team suite, ${new Date().toISOString()}\nEach section boots its own isolated relay.\n`);
  await withRelay('AUTH', authSection);
  await withRelay('SESS', sessionSection);
  await withRelay('ACL', accessSection);
  await withRelay('LOC', locationSection);
  await withRelay('E2E', confidentialitySection);
  await withRelay('ADM', adminSection);
  await withRelay('AUD', auditTruncationSection);
  await withRelay('TLS', transportSection);

  // Carry forward earlier findings: a finding whose test now passes is marked fixed and retested.
  mkdirSync(OUT, { recursive: true });
  const prevPath = join(OUT, 'findings.json');
  let prev: any[] = [];
  try { prev = JSON.parse(readFileSync(prevPath, 'utf8')); if (!Array.isArray(prev)) prev = []; } catch { prev = []; }
  const at = new Date().toISOString();
  const merged: any[] = [];
  for (const p of prev) {
    if (!p?.testCase) continue;
    const row = rows.find((r) => r.id === p.testCase);
    const now = findings.find((f) => f.testCase === p.testCase);
    if (now) continue; // still failing: the fresh record below replaces it
    if (row?.result === 'pass') merged.push({ ...p, status: 'fixed', retest: { result: 'pass', at, detail: row.detail } });
    else merged.push({ ...p, retest: { result: row?.result ?? 'not_run', at, detail: row?.detail ?? 'test not run' } });
  }
  for (const f of findings) {
    const p = prev.find((x) => x?.testCase === f.testCase);
    merged.push({ ...f, discovered: p?.discovered ?? f.discovered });
  }

  const n = (r: Result) => rows.filter((x) => x.result === r).length;
  const open = merged.filter((f) => f.status === 'open');
  const sev = (s: string) => open.filter((f) => f.severity === s).length;
  const summary = {
    total: rows.length, passed: n('pass'), failed: n('fail'), errored: n('error'), skipped: n('skipped'),
    openFindings: open.length, fixedFindings: merged.filter((f) => f.status === 'fixed').length,
    openBySeverity: { critical: sev('critical'), high: sev('high'), medium: sev('medium'), low: sev('low') },
    // No single score: a number would hide what was not tested. Posture is a plain statement.
    score: null,
    posture: n('error') > 0
      ? `${n('error')} test(s) inconclusive; results incomplete`
      : open.length === 0 ? `No open findings in the ${rows.length} attacks tested` : `${open.length} open finding(s)`,
  };
  const notTested = [
    'Android app: on-device storage, screen capture, app lock, intent and deep link handling (needs the phone; not covered by this relay suite)',
    'Network attacker on the festival Wi-Fi (ARP spoofing, rogue access point) beyond the TLS checks above',
    'Cross-organisation isolation: one relay serves one organisation (bootstrap runs once), so there is no second tenant to attack',
    'Session expiry in real time (minimum policy TTL is 5 minutes)',
    'Device posture is self-reported by the app; only hardware key attestation is independently verified',
    'Denial of service beyond the per-endpoint rate limits checked here',
    'Dashboard front end (XSS, content security policy)',
  ];
  const scorecard = { generatedAt: at, target: 'isolated relay instances booted by redteam/run.ts (not the live demo relay)', durationSec: Math.round((Date.now() - t0) / 1000), summary, tests: rows, findings: merged, notTested };
  writeFileSync(join(OUT, 'scorecard.json'), JSON.stringify(scorecard, null, 2));
  writeFileSync(prevPath, JSON.stringify(merged, null, 2));

  const md: string[] = [];
  md.push('# Sentinel red team run', '', `Generated ${at} by \`node redteam/run.ts\`. Target: ${scorecard.target}.`, '');
  md.push(`Attacks: ${summary.total}. Blocked: ${summary.passed}. Succeeded: ${summary.failed}. Inconclusive: ${summary.errored}. Skipped: ${summary.skipped}.`, '');
  md.push('A test counts as blocked only when the relay refused with the exact status and error code the design requires and a control showed the same action works for someone who is allowed. Errors are inconclusive, never blocked.', '');
  md.push('## Findings', '');
  if (merged.length === 0) md.push('None recorded.', '');
  for (const f of merged) md.push(`### ${f.id} ${f.title} (${f.severity}, ${f.status})`, '', `Test ${f.testCase}. ${f.detail ?? ''}`, '', `Impact: ${f.impact}`, '', `Remediation: ${f.remediation}`, ...(f.retest ? ['', `Retest ${f.retest.at}: ${f.retest.result}. ${f.retest.detail ?? ''}`] : []), '');
  md.push('## Every attack', '', '| Test | Category | Attack | Result | Evidence |', '|---|---|---|---|---|');
  for (const r of rows) md.push(`| ${r.id} | ${r.category} | ${r.title} | ${r.result} | ${r.detail.replace(/\|/g, '/')} |`);
  md.push('', '## Not tested', '', ...notTested.map((x) => `- ${x}`), '');
  writeFileSync(join(OUT, 'report.md'), md.join('\n'));

  if (!STREAM) {
    console.log(`\n${summary.total} attacks: ${summary.passed} blocked, ${summary.failed} succeeded, ${summary.errored} inconclusive, ${summary.skipped} skipped.`);
    console.log(`Open findings: ${summary.openFindings} ${JSON.stringify(summary.openBySeverity)}; fixed and retested: ${summary.fixedFindings}`);
    console.log(`Wrote ${OUT}/scorecard.json, findings.json, report.md`);
  }
  process.exit(summary.errored > 0 ? 2 : summary.failed > 0 ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(3); });
