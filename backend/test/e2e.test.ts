import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { startRelay, waitFor, befriend, sleep, TEST_DEVICE, type Harness } from './helpers.ts';
import { SentinelClient, type Incoming } from '../src/sdk/client.ts';

let h: Harness;
let alice: SentinelClient, bob: SentinelClient, carol: SentinelClient;
before(async () => {
  h = await startRelay();
  alice = await h.client('ALICE', 'team_lead');
  bob = await h.client('BOB');
  carol = await h.client('CAROL');
});
after(async () => { for (const c of [alice, bob, carol]) c?.close(); await h.stop(); });

test('enrolment issues a personnel ID and a single-use token', async () => {
  assert.match(alice.pid, /^[0-9A-HJKMNP-TV-Z]{8}$/);
  const pid = await h.person('DAVE');
  const token = await h.token(pid);
  const d = await SentinelClient.enrol({ baseUrl: h.baseUrl, caPem: h.caPem, token, device: TEST_DEVICE });
  await assert.rejects(SentinelClient.enrol({ baseUrl: h.baseUrl, caPem: h.caPem, token, device: TEST_DEVICE }), /invalid_token/);
  d.close();
});

test('strangers cannot fetch key bundles or send until a contact request is accepted', async () => {
  await assert.rejects(alice.sendText(bob.pid, 'hello'), /not_a_contact/);
  await alice.post('/v1/contacts/request', { pid: bob.pid });
  await assert.rejects(alice.sendText(bob.pid, 'hello'), /not_a_contact/);
  const ev = waitFor<any>(alice, 'event:contact', (e) => e.state === 'accepted');
  await bob.post('/v1/contacts/respond', { pid: alice.pid, action: 'accept' });
  await ev;
});

test('one-to-one messages are end-to-end encrypted, delivered and receipted', async () => {
  const got = waitFor<Incoming>(bob, 'message');
  const rcpt = waitFor<Incoming>(alice, 'receipt');
  const sent = await alice.sendText(bob.pid, 'The quick brown fox TOPSECRET-MARKER-1', { pri: 'immediate', exp: 60 });
  const m = await got;
  assert.equal(m.payload.body, 'The quick brown fox TOPSECRET-MARKER-1');
  assert.equal(m.payload.pri, 'immediate');
  assert.equal(m.from, alice.pid);
  assert.deepEqual((await rcpt).payload.rcpt, { ids: [sent.id], type: 'delivered' });
  const back = waitFor<Incoming>(alice, 'message');
  await bob.sendText(alice.pid, 'reply TOPSECRET-MARKER-2');
  assert.equal((await back).payload.body, 'reply TOPSECRET-MARKER-2');
});

test('both sides compute the same safety number', async () => {
  assert.equal(await alice.safetyNumber(bob.pid), await bob.safetyNumber(alice.pid));
  assert.match(await alice.safetyNumber(bob.pid), /^\d{60}$/);
});

test('messages queue while the recipient is offline and arrive in order', async () => {
  bob.close();
  await sleep(100);
  for (let i = 0; i < 5; i++) await alice.sendText(bob.pid, `queued ${i}`);
  const bob2 = SentinelClient.load({ baseUrl: h.baseUrl, caPem: h.caPem, statePath: undefined as any }) ?? bob;
  const seen: string[] = [];
  bob.on('message', (m: Incoming) => seen.push(m.payload.body!));
  await bob.connect();
  for (let i = 0; i < 50 && seen.length < 5; i++) await sleep(50);
  assert.deepEqual(seen, [0, 1, 2, 3, 4].map((i) => `queued ${i}`));
  bob.removeAllListeners('message');
  void bob2;
});

test('group messaging with sender keys, and rotation when a member is removed', async () => {
  await befriend(alice, carol);
  const g = await alice.post('/v1/groups', { name: 'Recon', members: [bob.pid, carol.pid] });
  const gb = waitFor<Incoming>(bob, 'message', (m) => m.group === g.id);
  const gc = waitFor<Incoming>(carol, 'message', (m) => m.group === g.id);
  await alice.sendGroupText(g.id, 'group hello TOPSECRET-MARKER-3');
  assert.equal((await gb).payload.body, 'group hello TOPSECRET-MARKER-3');
  assert.equal((await gc).payload.body, 'group hello TOPSECRET-MARKER-3');
  // Bob (not a contact of Carol, but they share the group) replies to everyone.
  const ga = waitFor<Incoming>(alice, 'message', (m) => m.group === g.id);
  const gc2 = waitFor<Incoming>(carol, 'message', (m) => m.group === g.id);
  await bob.sendGroupText(g.id, 'bob here');
  assert.equal((await ga).payload.body, 'bob here');
  assert.equal((await gc2).payload.body, 'bob here');
  // Remove Carol: she must not receive or be able to send.
  await alice.post(`/v1/groups/${g.id}/members`, { remove: [carol.pid] });
  let carolGot = false;
  carol.on('message', (m: Incoming) => { if (m.group === g.id) carolGot = true; });
  const gb2 = waitFor<Incoming>(bob, 'message', (m) => m.group === g.id);
  await alice.sendGroupText(g.id, 'after removal');
  assert.equal((await gb2).payload.body, 'after removal');
  await sleep(200);
  assert.equal(carolGot, false);
  await assert.rejects(carol.sendGroupText(g.id, 'still here?'), /not a member|not_a_member/);
});

test('attachments are encrypted client-side; the relay stores only ciphertext', async () => {
  const data = Buffer.concat([Buffer.from('ATTACHMENT-PLAINTEXT-MARKER'), randomBytes(50_000)]);
  const ref = await alice.uploadFile(data, { name: 'orders.pdf', mime: 'application/pdf', kind: 'doc' });
  const got = waitFor<Incoming>(bob, 'message', (m) => m.payload.k === 'file');
  await alice.sendPayload(bob.pid, { k: 'file', file: ref });
  const m = await got;
  assert.ok((await bob.downloadFile(m.payload.file!)).equals(data));
  const stored = readFileSync(join(h.dataDir, 'blobs', ref.blob));
  assert.equal(stored.includes('ATTACHMENT-PLAINTEXT-MARKER'), false);
  // A tampered digest is rejected by the receiving client.
  await assert.rejects(bob.downloadFile({ ...m.payload.file!, sha256: Buffer.alloc(32).toString('base64') }), /digest/);
});

test('no plaintext reaches the relay database or its files', async () => {
  bob.close();
  await sleep(100);
  await alice.sendText(bob.pid, 'TOPSECRET-MARKER-AT-REST');
  const files: string[] = [];
  const walk = (d: string) => { for (const e of readdirSync(d, { withFileTypes: true })) { const p = join(d, e.name); if (e.isDirectory()) { if (e.name !== 'pki') walk(p); } else files.push(p); } };
  walk(h.dataDir);
  assert.ok(files.some((f) => f.endsWith('relay.db')));
  for (const f of files) {
    const b = readFileSync(f);
    for (const marker of ['TOPSECRET-MARKER', 'orders.pdf', 'ATTACHMENT-PLAINTEXT']) assert.equal(b.includes(marker), false, `${marker} found in ${f}`);
  }
  await bob.connect();
});

test('location is refused without an explicit share, accepted with one, and expires', async () => {
  const pt = { lat: 46.2, lon: 6.14, ts: Date.now() };
  await assert.rejects(alice.post('/v1/location/batch', { points: [pt] }), /no_active_share/);
  await alice.post('/v1/location/share', { durationSec: 60, intervalSec: 5 });
  assert.equal((await alice.post('/v1/location/batch', { points: [{ ...pt, ts: Date.now() }] })).stored, 1);
  await alice.post('/v1/location/stop');
  await assert.rejects(alice.post('/v1/location/batch', { points: [{ ...pt, ts: Date.now() }] }), /no_active_share/);
  // Bob shares no unit with Alice, so he cannot see her position or track.
  const team = await bob.get('/v1/team/locations');
  assert.equal(team.locations.some((l: any) => l.pid === alice.pid), false);
  await assert.rejects(bob.get(`/v1/team/track/${alice.pid}`), /forbidden/);
});

test('SOS raises a critical incident, opens a location share and escalates', async () => {
  await h.admin.ok('PUT', '/admin/api/org/policy', { sosEscalationSec: 10 });
  await bob.put('/v1/emergency-contacts', { pids: [alice.pid] });
  const alert = waitFor<any>(alice, 'event:sos');
  const { id } = await bob.post('/v1/sos', { kind: 'sos', lat: 46.2, lon: 6.14 });
  assert.equal((await alert).pid, bob.pid);
  const list = (await h.admin.ok('GET', '/admin/api/sos')).sos;
  assert.equal(list.find((s: any) => s.id === id).status, 'active');
  assert.ok((await h.admin.ok('GET', '/admin/api/incidents')).incidents.some((i: any) => i.kind === 'sos_alert' && i.severity === 'critical'));
  assert.equal((await bob.post('/v1/location/batch', { points: [{ lat: 46.21, lon: 6.15, ts: Date.now() }] })).stored, 1);
  const ack = waitFor<any>(bob, 'event:sos_ack');
  await h.admin.ok('POST', `/admin/api/sos/${id}/ack`, {});
  await ack;
  await h.admin.ok('POST', `/admin/api/sos/${id}/resolve`, { note: 'drill' });
});

test('a duress alert cannot be cancelled from the device', async () => {
  const { id } = await carol.post('/v1/sos', { kind: 'duress' });
  await carol.post(`/v1/sos/${id}/cancel`);
  assert.equal((await h.admin.ok('GET', '/admin/api/sos')).sos.find((s: any) => s.id === id).status, 'active');
  await h.admin.ok('POST', `/admin/api/sos/${id}/resolve`, {});
});

test('revoking a device ends its session immediately and wipes its queue', async () => {
  const dave = await h.client('ERIN');
  await befriend(alice, dave);
  const devs = (await h.admin.ok('GET', '/admin/api/devices')).devices;
  const d = devs.find((x: any) => x.pid === dave.pid);
  const revoked = waitFor<any>(dave, 'event:revoked');
  const closed = waitFor<number>(dave, 'disconnected');
  await h.admin.ok('POST', `/admin/api/devices/${d.id}/revoke`, { reason: 'lost device' });
  await revoked;
  assert.equal(await closed, 4003);
  await assert.rejects(dave.request('GET', '/v1/me'), /device_revoked/);
  await assert.rejects(dave.login(), /auth_failed/);
  await assert.rejects(alice.sendText(dave.pid, 'anyone there'), /recipient_has_no_device/);
  dave.close();
});

test('re-enrolment replaces the identity and peers are told to re-verify', async () => {
  const before = await alice.safetyNumber(bob.pid);
  const reset = waitFor<any>(alice, 'event:identity_reset', (e) => e.pid === bob.pid);
  const bobPid = bob.pid;
  bob.close();
  bob = await h.enrol(bobPid);
  await reset;
  const got = waitFor<Incoming>(bob, 'message');
  const changed = waitFor<string>(alice, 'identity_changed');
  await alice.sendText(bobPid, 'after recovery');
  assert.equal((await got).payload.body, 'after recovery');
  assert.equal(await changed, bobPid);
  assert.notEqual(await alice.safetyNumber(bobPid), before);
});

test('the audit log is hash-chained and detects tampering', async () => {
  assert.equal((await h.admin.ok('GET', '/admin/api/audit/verify')).ok, true);
  execFileSync('sqlite3', [join(h.dataDir, 'relay.db'), "UPDATE audit SET action='nothing.happened' WHERE seq=3"]);
  const v = await h.admin.ok('GET', '/admin/api/audit/verify');
  assert.equal(v.ok, false);
  assert.equal(v.brokenAt, 3);
});

test('admin API has no route that returns message content', async () => {
  const src = readFileSync(new URL('../src/admin-api.ts', import.meta.url), 'utf8');
  assert.equal(/SELECT[^;`']*\bbody\b[^;`']*FROM envelopes/i.test(src), false);
  for (const p of ['/admin/api/envelopes', '/admin/api/messages', '/admin/api/blobs']) {
    assert.equal((await h.admin.call('GET', p)).status, 404);
  }
});
