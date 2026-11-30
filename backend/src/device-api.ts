// Device-facing API (served over TLS on the LAN listener).
// Authentication is a challenge signed by a device-held P-256 key (hardware-backed on
// Android). Sessions are short-lived bearer tokens stored only as SHA-256 hashes.
import { createPublicKey, verify as cryptoVerify, type KeyObject } from 'node:crypto';
import { createWriteStream, createReadStream, existsSync, mkdirSync, unlinkSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { PublicKey, KEMPublicKey } from '@signalapp/libsignal-client';
import { Router, type Req, RAW } from './http.ts';
import { one, all, run, tx } from './db.ts';
import {
  type Ctx, audit, incident, adminEvent, pushDevice, pushPid, activeDevices, accessLog, revokeDevice,
  canCommunicate, contactState, policyFor, isCommander, closeSessionSockets,
} from './core.ts';
import {
  now, b64, sha256hex, randomToken, randomId, newPid, HttpError, bad, forbidden, notFound, str, optStr, int, num,
  b64field, oneOf, normPid, log,
} from './util.ts';
import { verifyAttestation } from './attestation.ts';
import { evaluateGeofences } from './geo.ts';
import { evaluatePosture } from './posture.ts';

export interface Dev {
  id: string; pid: string; orgId: string; role: string; name: string; callsign: string; simulated: boolean;
  tokenHash: string; expiresAt: number;
}

function importAuthPub(spki: Buffer): KeyObject {
  let k: KeyObject;
  try {
    k = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  } catch {
    throw bad('invalid_field', 'authPub');
  }
  const d = k.asymmetricKeyDetails;
  if (k.asymmetricKeyType !== 'ec' || d?.namedCurve !== 'prime256v1') throw bad('invalid_field', 'authPub');
  return k;
}

function verifySig(pub: KeyObject, msg: string, sig: Buffer): boolean {
  try {
    return cryptoVerify('sha256', Buffer.from(msg, 'utf8'), pub, sig);
  } catch {
    return false;
  }
}

export function authToken(ctx: Ctx, token: unknown, ip: string): Dev {
  if (typeof token !== 'string' || token.length < 20 || token.length > 100) throw new HttpError(401, 'unauthenticated');
  const h = sha256hex(token);
  const r = one<any>(ctx.db,
    `SELECT s.token_hash, s.expires_at, s.revoked_at AS s_rev, d.id, d.pid, d.revoked_at AS d_rev,
            p.org_id, p.role, p.name, p.callsign, p.status, p.simulated
     FROM sessions s JOIN devices d ON d.id=s.device_id JOIN personnel p ON p.pid=d.pid WHERE s.token_hash=?`, h);
  if (!r) throw new HttpError(401, 'unauthenticated');
  if (r.s_rev || r.d_rev || r.expires_at < now() || r.status !== 'active') {
    if (r.s_rev || r.d_rev) {
      incident(ctx, r.org_id, 'revoked_token_use', 'medium', r.pid, r.id, { ip }, { dedupeMs: 600_000 });
    }
    throw new HttpError(401, r.d_rev ? 'device_revoked' : 'session_expired');
  }
  return {
    id: r.id, pid: r.pid, orgId: r.org_id, role: r.role, name: r.name, callsign: r.callsign,
    simulated: !!r.simulated, tokenHash: h, expiresAt: r.expires_at,
  };
}

function auth(ctx: Ctx, req: Req): Dev {
  const a = String(req.headers.authorization ?? '');
  if (!a.startsWith('Bearer ')) throw new HttpError(401, 'unauthenticated');
  const dev = authToken(ctx, a.slice(7), req.ip);
  if (!ctx.limiter.check(`api:${dev.id}`, 1200, 60_000)) throw new HttpError(429, 'rate_limited');
  return dev;
}

function parseSignedKey(v: any, name: string, identity: PublicKey, kem: boolean) {
  if (!v || typeof v !== 'object') throw bad('invalid_field', name);
  const id = int(v.id, `${name}.id`, 1, 0xffffff);
  const pub = b64field(v.pub, `${name}.pub`, kem ? 2000 : 33, kem ? 1000 : 33);
  const sig = b64field(v.sig, `${name}.sig`, 64, 64);
  try {
    if (kem) KEMPublicKey.deserialize(pub); else PublicKey.deserialize(pub);
  } catch {
    throw bad('invalid_field', `${name}.pub`);
  }
  if (!identity.verify(pub, sig)) throw bad('bad_prekey_signature', name);
  return { id, pub, sig };
}

function parsePreKeys(v: any, max: number): { id: number; pub: Buffer }[] {
  if (!Array.isArray(v) || v.length > max) throw bad('invalid_field', 'preKeys');
  return v.map((k) => {
    const id = int(k?.id, 'preKeys.id', 1, 0xffffff);
    const pub = b64field(k?.pub, 'preKeys.pub', 33, 33);
    try { PublicKey.deserialize(pub); } catch { throw bad('invalid_field', 'preKeys.pub'); }
    return { id, pub };
  });
}

export interface SendIn { id: unknown; to?: unknown; group?: unknown; type: unknown; body: unknown }

export function sendMessage(ctx: Ctx, dev: Dev, m: SendIn): { id: string; ts: number; dup?: boolean } {
  const id = str(m.id, 'id', 64, 8);
  if (!/^[A-Za-z0-9_-]+$/.test(id)) throw bad('invalid_field', 'id');
  const type = int(m.type, 'type', 2, 7);
  const body = b64field(m.body, 'body', 96 * 1024);
  if (!ctx.limiter.check(`send:${dev.id}`, 300, 60_000)) {
    incident(ctx, dev.orgId, 'message_flood', 'medium', dev.pid, dev.id, { limit: '300/min' }, { dedupeMs: 600_000 });
    throw new HttpError(429, 'rate_limited');
  }
  const ts = now();
  const ttl = policyFor(ctx, dev.orgId).envelopeTtlSec * 1000;
  // Idempotency and replay guard: a message id is accepted once per sending device.
  if (one(ctx.db, 'SELECT 1 FROM seen_msgs WHERE from_device=? AND id=?', dev.id, id)) return { id, ts, dup: true };
  let targets: { device: string; pid: string }[] = [];
  let groupId: string | null = null;
  if (m.group !== undefined && m.group !== null) {
    groupId = str(m.group, 'group', 64);
    if (type !== 7) throw bad('group_requires_sender_key');
    const g = one<{ kind: string }>(ctx.db, 'SELECT kind FROM groups WHERE id=? AND org_id=?', groupId, dev.orgId);
    const me = one<{ role: string }>(ctx.db, 'SELECT role FROM group_members WHERE group_id=? AND pid=?', groupId, dev.pid);
    if (!g || !me) throw forbidden('not_a_member');
    if (g.kind === 'channel' && me.role === 'member') throw forbidden('read_only_channel');
    targets = all<{ device: string; pid: string }>(ctx.db,
      `SELECT d.id AS device, d.pid FROM group_members gm JOIN devices d ON d.pid=gm.pid
       JOIN personnel p ON p.pid=gm.pid
       WHERE gm.group_id=? AND gm.pid<>? AND d.revoked_at IS NULL AND p.status='active'`, groupId, dev.pid);
  } else {
    const to = normPid(m.to);
    if (!to) throw bad('invalid_field', 'to');
    if (type !== 2 && type !== 3) throw bad('invalid_field', 'type');
    const peer = one<{ org_id: string; status: string }>(ctx.db, 'SELECT org_id, status FROM personnel WHERE pid=?', to);
    if (!peer || peer.org_id !== dev.orgId || !canCommunicate(ctx, dev.pid, to)) throw forbidden('not_a_contact');
    targets = activeDevices(ctx, to).map((d) => ({ device: d, pid: to }));
    if (targets.length === 0) throw new HttpError(409, 'recipient_has_no_device');
  }
  tx(ctx.db, () => {
    run(ctx.db, 'INSERT INTO seen_msgs (from_device,id,ts) VALUES (?,?,?)', dev.id, id, ts);
    for (const t of targets) {
      run(ctx.db, 'INSERT OR IGNORE INTO envelopes (id,to_device,from_pid,group_id,type,body,ts,expires_at) VALUES (?,?,?,?,?,?,?,?)',
        id, t.device, dev.pid, groupId, type, body, ts, ts + ttl);
    }
  });
  const wire = { t: 'env', id, from: dev.pid, group: groupId, type, body: b64(body), ts };
  for (const t of targets) pushDevice(ctx, t.device, wire);
  return { id, ts };
}

export function pendingEnvelopes(ctx: Ctx, deviceId: string, limit = 200) {
  return all<any>(ctx.db, 'SELECT id, from_pid, group_id, type, body, ts FROM envelopes WHERE to_device=? ORDER BY ts ASC, rowid ASC LIMIT ?',
    deviceId, limit).map((e) => ({ t: 'env', id: e.id, from: e.from_pid, group: e.group_id, type: e.type, body: b64(e.body), ts: e.ts }));
}

export function ackEnvelopes(ctx: Ctx, deviceId: string, ids: unknown): number {
  if (!Array.isArray(ids) || ids.length > 500) throw bad('invalid_field', 'ids');
  let n = 0;
  for (const id of ids) {
    if (typeof id !== 'string' || id.length > 64) continue;
    n += Number(run(ctx.db, 'DELETE FROM envelopes WHERE to_device=? AND id=?', deviceId, id).changes);
  }
  return n;
}

function groupView(ctx: Ctx, id: string) {
  const g = one<any>(ctx.db, 'SELECT id, name, kind, managed, epoch, created_by, created_at FROM groups WHERE id=?', id);
  if (!g) return null;
  g.members = all(ctx.db,
    `SELECT gm.pid, gm.role, p.name, p.callsign, p.simulated FROM group_members gm JOIN personnel p ON p.pid=gm.pid
     WHERE gm.group_id=? ORDER BY p.callsign`, id);
  return g;
}

export function bumpGroup(ctx: Ctx, groupId: string, extraNotify: string[] = []): void {
  run(ctx.db, 'UPDATE groups SET epoch=epoch+1 WHERE id=?', groupId);
  const members = all<{ pid: string }>(ctx.db, 'SELECT pid FROM group_members WHERE group_id=?', groupId).map((m) => m.pid);
  for (const pid of new Set([...members, ...extraNotify])) pushPid(ctx, pid, { t: 'event', kind: 'group_changed', id: groupId });
}

export function visiblePids(ctx: Ctx, dev: Dev): Set<string> {
  if (isCommander(dev.role)) {
    return new Set(all<{ pid: string }>(ctx.db, 'SELECT pid FROM personnel WHERE org_id=?', dev.orgId).map((r) => r.pid));
  }
  const rows = all<{ pid: string }>(ctx.db,
    `SELECT DISTINCT y.pid FROM group_members x JOIN groups g ON g.id=x.group_id AND g.kind='unit'
     JOIN group_members y ON y.group_id=x.group_id WHERE x.pid=?`, dev.pid);
  const s = new Set(rows.map((r) => r.pid));
  s.add(dev.pid);
  return s;
}

export function startSos(ctx: Ctx, pid: string, orgId: string, kind: 'sos' | 'duress', lat: number | null, lon: number | null, simulated: boolean): string {
  const existing = one<{ id: string }>(ctx.db, 'SELECT id FROM sos WHERE pid=? AND status IN ("active","acknowledged")', pid);
  if (existing) return existing.id;
  const id = randomId(8);
  const t = now();
  const pol = policyFor(ctx, orgId);
  run(ctx.db, 'INSERT INTO sos (id,org_id,pid,kind,started_at,lat,lon,next_escalation,simulated) VALUES (?,?,?,?,?,?,?,?,?)',
    id, orgId, pid, kind, t, lat, lon, t + pol.sosEscalationSec * 1000, simulated ? 1 : 0);
  // An SOS is an explicit, user-initiated act: it opens a high-rate location share to command.
  run(ctx.db, 'INSERT OR REPLACE INTO shares (pid,started_at,expires_at,interval_sec,reason) VALUES (?,?,?,?,?)',
    pid, t, t + 2 * 3600_000, 5, 'sos');
  if (lat !== null && lon !== null) {
    run(ctx.db, 'INSERT INTO locations (pid,lat,lon,ts,recv_ts,simulated,sos) VALUES (?,?,?,?,?,?,1)', pid, lat, lon, t, t, simulated ? 1 : 0);
  }
  const p = one<any>(ctx.db, 'SELECT name, callsign FROM personnel WHERE pid=?', pid);
  incident(ctx, orgId, kind === 'duress' ? 'duress_alert' : 'sos_alert', 'critical', pid, null, { sosId: id, lat, lon }, { simulated });
  audit(ctx, orgId, 'device', pid, `sos.${kind}.raised`, id, { simulated });
  adminEvent(ctx, orgId, 'sos', { id, pid, kind, name: p?.name, callsign: p?.callsign, lat, lon, ts: t, status: 'active', level: 0, simulated });
  notifySos(ctx, id, 0);
  return id;
}

// Level 0: the person's emergency contacts and unit leads. Level 1+: every commander.
export function notifySos(ctx: Ctx, sosId: string, level: number): void {
  const s = one<any>(ctx.db, 'SELECT s.*, p.name, p.callsign FROM sos s JOIN personnel p ON p.pid=s.pid WHERE s.id=?', sosId);
  if (!s) return;
  const targets = new Set<string>();
  for (const r of all<{ contact_pid: string }>(ctx.db, 'SELECT contact_pid FROM emergency_contacts WHERE pid=? ORDER BY ord', s.pid)) targets.add(r.contact_pid);
  for (const r of all<{ pid: string }>(ctx.db,
    `SELECT y.pid FROM group_members x JOIN groups g ON g.id=x.group_id AND g.kind='unit'
     JOIN group_members y ON y.group_id=x.group_id AND y.role IN ('owner','poster') WHERE x.pid=?`, s.pid)) targets.add(r.pid);
  if (level >= 1) {
    for (const r of all<{ pid: string }>(ctx.db, 'SELECT pid FROM personnel WHERE org_id=? AND role="commander"', s.org_id)) targets.add(r.pid);
  }
  targets.delete(s.pid);
  const last = one<any>(ctx.db, 'SELECT lat, lon, ts FROM locations WHERE pid=? ORDER BY ts DESC LIMIT 1', s.pid);
  const msg = {
    t: 'event', kind: 'sos', id: s.id, pid: s.pid, name: s.name, callsign: s.callsign, sosKind: s.kind, status: s.status,
    level, lat: last?.lat ?? s.lat, lon: last?.lon ?? s.lon, ts: s.started_at, simulated: !!s.simulated,
  };
  for (const pid of targets) pushPid(ctx, pid, msg);
}

export function escalationTick(ctx: Ctx): void {
  const t = now();
  for (const s of all<any>(ctx.db, 'SELECT * FROM sos WHERE status="active" AND next_escalation<=? AND level<3', t)) {
    const pol = policyFor(ctx, s.org_id);
    const level = s.level + 1;
    run(ctx.db, 'UPDATE sos SET level=?, next_escalation=? WHERE id=?', level, t + pol.sosEscalationSec * 1000, s.id);
    audit(ctx, s.org_id, 'system', 'escalation', 'sos.escalated', s.id, { level });
    adminEvent(ctx, s.org_id, 'sos_escalated', { id: s.id, pid: s.pid, level, ts: t });
    notifySos(ctx, s.id, level);
  }
}

export function deviceRoutes(ctx: Ctx): Router {
  const r = new Router();
  const blobDir = join(ctx.dataDir, 'blobs');
  mkdirSync(blobDir, { recursive: true, mode: 0o700 });

  r.get('/v1/server-info', () => ({
    name: 'sentinel-relay',
    api: 1,
    time: now(),
    openSignup: process.env.SENTINEL_OPEN_SIGNUP !== '0',
  }));

  // ---- Public Self-Signup (WhatsApp-style) -----------------------------------------
  r.post('/v1/signup', async (req) => {
    if (process.env.SENTINEL_OPEN_SIGNUP === '0') throw forbidden('signup_disabled');
    if (!ctx.limiter.check(`signup:${req.ip}`, 10, 3600_000)) throw new HttpError(429, 'rate_limited');
    const b = req.body;
    const rawUser = str(b.username, 'username', 25, 3).trim().replace(/^@/, '').toLowerCase();
    if (!/^[a-z0-9_]{3,24}$/.test(rawUser)) throw bad('invalid_username');
    const name = str(b.name, 'name', 60, 1).trim();
    const authSpki = b64field(b.authPub, 'authPub', 200, 80);
    const authPub = importAuthPub(authSpki);
    const identityRaw = b64field(b.identityKey, 'identityKey', 33, 33);
    let identity: PublicKey;
    try { identity = PublicKey.deserialize(identityRaw); } catch { throw bad('invalid_field', 'identityKey'); }
    const registrationId = int(b.registrationId, 'registrationId', 1, 16380);
    const spk = parseSignedKey(b.signedPreKey, 'signedPreKey', identity, false);
    const lrk = parseSignedKey(b.lastResortKyber, 'lastResortKyber', identity, true);
    const preKeys = parsePreKeys(b.preKeys ?? [], 200);
    const kyberPreKeys = (Array.isArray(b.kyberPreKeys) ? b.kyberPreKeys : []).slice(0, 200)
      .map((k: any, i: number) => parseSignedKey(k, `kyberPreKeys[${i}]`, identity, true));
    const pop = b64field(b.pop, 'pop', 80, 60);
    if (!verifySig(authPub, `sentinel-signup-v1|${rawUser}|${b64(identityRaw)}`, pop)) throw forbidden('bad_proof');
    const d = b.device ?? {};
    const model = optStr(d.model, 'device.model', 80);
    const os = optStr(d.os, 'device.os', 40);
    const platform = oneOf(d.platform ?? 'android', 'device.platform', ['android', 'ios'] as const);
    const sdk = d.sdk === undefined ? null : int(d.sdk, 'device.sdk', 1, 200);
    const patch = optStr(d.patch, 'device.patch', 20);
    let attest: any = { status: 'not_provided' };
    if (Array.isArray(b.attestation) && b.attestation.length > 0 && b.attestation.length <= 8) {
      const chain = b.attestation.map((c: unknown, i: number) => b64field(c, `attestation[${i}]`, 8192, 100));
      attest = verifyAttestation(chain, Buffer.from(sha256hex(rawUser), 'hex'), authSpki);
    }

    const PUBLIC_ORG = 'public';
    const created = tx(ctx.db, () => {
      if (one(ctx.db, 'SELECT 1 FROM personnel WHERE lower(username)=?', rawUser)) return null;
      if (!one(ctx.db, 'SELECT 1 FROM orgs WHERE id=?', PUBLIC_ORG)) {
        run(ctx.db, 'INSERT INTO orgs (id,name,created_at,policy) VALUES (?,?,?,?)', PUBLIC_ORG, 'Sentinel Public', now(), '{}');
      }
      let pid = newPid();
      while (one(ctx.db, 'SELECT 1 FROM personnel WHERE pid=?', pid)) pid = newPid();
      const t = now();
      run(ctx.db,
        `INSERT INTO personnel (pid,org_id,name,callsign,username,role,title,status,availability,checked_in,checked_at,simulated,created_at)
         VALUES (?,?,?,?,?,'member','', 'active','available',0,0,0,?)`,
        pid, PUBLIC_ORG, name, `@${rawUser}`, rawUser, t);
      const id = randomId(10);
      run(ctx.db,
        `INSERT INTO devices (id,pid,auth_pub,identity_key,registration_id,model,os,sdk,patch,platform,attest,enrolled_at,last_ip)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
        id, pid, authSpki, identityRaw, registrationId, model, os, sdk, patch, platform, JSON.stringify(attest), t, req.ip);
      run(ctx.db, 'INSERT INTO signed_prekeys (device_id,key_id,pub,sig) VALUES (?,?,?,?)', id, spk.id, spk.pub, spk.sig);
      run(ctx.db, 'INSERT INTO kyber_last_resort (device_id,key_id,pub,sig) VALUES (?,?,?,?)', id, lrk.id, lrk.pub, lrk.sig);
      for (const k of preKeys) run(ctx.db, 'INSERT OR IGNORE INTO prekeys (device_id,key_id,pub) VALUES (?,?,?)', id, k.id, k.pub);
      for (const k of kyberPreKeys) run(ctx.db, 'INSERT OR IGNORE INTO kyber_prekeys (device_id,key_id,pub,sig) VALUES (?,?,?,?)', id, k.id, k.pub, k.sig);
      return { id, pid };
    });
    if (!created) throw new HttpError(409, 'username_taken');
    audit(ctx, PUBLIC_ORG, 'device', created.pid, 'user.signup', created.id, { username: rawUser, platform });
    return {
      pid: created.pid,
      deviceId: created.id,
      username: rawUser,
      name,
      callsign: `@${rawUser}`,
      org: { id: PUBLIC_ORG, name: 'Sentinel Public' },
    };
  });

  // ---- Enrolment -------------------------------------------------------------------
  r.post('/v1/enrol', async (req) => {
    if (!ctx.limiter.check(`enrol:${req.ip}`, 10, 600_000)) throw new HttpError(429, 'rate_limited');
    const b = req.body;
    const token = str(b.token, 'token', 128, 16);
    const th = sha256hex(token);
    const authSpki = b64field(b.authPub, 'authPub', 200, 80);
    const authPub = importAuthPub(authSpki);
    const identityRaw = b64field(b.identityKey, 'identityKey', 33, 33);
    let identity: PublicKey;
    try { identity = PublicKey.deserialize(identityRaw); } catch { throw bad('invalid_field', 'identityKey'); }
    const registrationId = int(b.registrationId, 'registrationId', 1, 16380);
    const spk = parseSignedKey(b.signedPreKey, 'signedPreKey', identity, false);
    const lrk = parseSignedKey(b.lastResortKyber, 'lastResortKyber', identity, true);
    const preKeys = parsePreKeys(b.preKeys ?? [], 200);
    const kyberPreKeys = (Array.isArray(b.kyberPreKeys) ? b.kyberPreKeys : []).slice(0, 200)
      .map((k: any, i: number) => parseSignedKey(k, `kyberPreKeys[${i}]`, identity, true));
    // Proof of possession: the auth key signs the enrolment transcript.
    const pop = b64field(b.pop, 'pop', 80, 60);
    if (!verifySig(authPub, `sentinel-enrol-v1|${th}|${b64(identityRaw)}`, pop)) throw forbidden('bad_proof');
    const d = b.device ?? {};
    const model = optStr(d.model, 'device.model', 80);
    const os = optStr(d.os, 'device.os', 40);
    const platform = oneOf(d.platform ?? 'android', 'device.platform', ['android', 'ios', 'simulated'] as const);
    const sdk = d.sdk === undefined ? null : int(d.sdk, 'device.sdk', 1, 200);
    const patch = optStr(d.patch, 'device.patch', 20);
    let attest: any = { status: 'not_provided' };
    if (Array.isArray(b.attestation) && b.attestation.length > 0 && b.attestation.length <= 8) {
      const chain = b.attestation.map((c: unknown, i: number) => b64field(c, `attestation[${i}]`, 8192, 100));
      attest = verifyAttestation(chain, Buffer.from(th, 'hex'), authSpki);
    }

    const result = tx(ctx.db, () => {
      const tok = one<any>(ctx.db, 'SELECT * FROM enrol_tokens WHERE token_hash=?', th);
      if (!tok || tok.used_at || tok.expires_at < now()) return null;
      const p = one<any>(ctx.db, 'SELECT * FROM personnel WHERE pid=?', tok.pid);
      if (!p || p.status !== 'active') return null;
      if (platform === 'simulated' && !p.simulated) return null;
      run(ctx.db, 'UPDATE enrol_tokens SET used_at=? WHERE token_hash=?', now(), th);
      const replaced = activeDevices(ctx, p.pid);
      const id = randomId(10);
      run(ctx.db,
        `INSERT INTO devices (id,pid,auth_pub,identity_key,registration_id,model,os,sdk,patch,platform,attest,enrolled_at,last_ip)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
        id, p.pid, authSpki, identityRaw, registrationId, model, os, sdk, patch, platform, JSON.stringify(attest), now(), req.ip);
      run(ctx.db, 'INSERT INTO signed_prekeys (device_id,key_id,pub,sig) VALUES (?,?,?,?)', id, spk.id, spk.pub, spk.sig);
      run(ctx.db, 'INSERT INTO kyber_last_resort (device_id,key_id,pub,sig) VALUES (?,?,?,?)', id, lrk.id, lrk.pub, lrk.sig);
      for (const k of preKeys) run(ctx.db, 'INSERT OR IGNORE INTO prekeys (device_id,key_id,pub) VALUES (?,?,?)', id, k.id, k.pub);
      for (const k of kyberPreKeys) run(ctx.db, 'INSERT OR IGNORE INTO kyber_prekeys (device_id,key_id,pub,sig) VALUES (?,?,?,?)', id, k.id, k.pub, k.sig);
      return { id, p, replaced };
    });
    if (!result) {
      accessLog(ctx, null, null, req.ip, 'enrol_fail', 'invalid_or_used_token');
      throw forbidden('invalid_token');
    }
    const { id, p, replaced } = result;
    for (const old of replaced) revokeDevice(ctx, old, 'replaced_by_new_enrolment');
    if (replaced.length > 0) {
      // Peers must drop their sessions with the old identity and re-verify.
      const peers = all<{ pid: string }>(ctx.db,
        `SELECT DISTINCT y.pid FROM group_members x JOIN group_members y ON y.group_id=x.group_id WHERE x.pid=? AND y.pid<>?
         UNION SELECT CASE WHEN a=? THEN b ELSE a END FROM contacts WHERE (a=? OR b=?) AND state='accepted'`,
        p.pid, p.pid, p.pid, p.pid, p.pid);
      for (const peer of peers) pushPid(ctx, peer.pid, { t: 'event', kind: 'identity_reset', pid: p.pid });
      for (const g of all<{ group_id: string }>(ctx.db, 'SELECT group_id FROM group_members WHERE pid=?', p.pid)) bumpGroup(ctx, g.group_id);
    }
    accessLog(ctx, id, p.pid, req.ip, 'enrolled', model ?? '');
    audit(ctx, p.org_id, 'device', p.pid, 'device.enrolled', id, { model, os, platform, attestation: attest.status, replaced: replaced.length });
    adminEvent(ctx, p.org_id, 'device', { id, pid: p.pid, event: 'enrolled' });
    const org = one<any>(ctx.db, 'SELECT id, name FROM orgs WHERE id=?', p.org_id);
    return {
      pid: p.pid, deviceId: id, name: p.name, callsign: p.callsign, role: p.role, title: p.title,
      org, policy: policyFor(ctx, p.org_id), attestation: attest.status,
    };
  });

  // ---- Authentication --------------------------------------------------------------
  r.post('/v1/auth/challenge', (req) => {
    if (!ctx.limiter.check(`chal:${req.ip}`, 60, 60_000)) throw new HttpError(429, 'rate_limited');
    const deviceId = str(req.body.deviceId, 'deviceId', 40, 8);
    // A nonce is issued whether or not the device exists, so this endpoint cannot be
    // used to enumerate device identifiers.
    const nonce = randomToken(24);
    run(ctx.db, 'INSERT INTO challenges (nonce,device_id,expires_at) VALUES (?,?,?)', nonce, deviceId, now() + 60_000);
    return { nonce };
  });

  r.post('/v1/auth/verify', (req) => {
    const deviceId = str(req.body.deviceId, 'deviceId', 40, 8);
    const nonce = str(req.body.nonce, 'nonce', 64, 16);
    const sig = b64field(req.body.sig, 'sig', 80, 60);
    if (!ctx.limiter.check(`verify:${req.ip}`, 30, 60_000) || !ctx.limiter.check(`verifyd:${deviceId}`, 20, 60_000)) {
      throw new HttpError(429, 'rate_limited');
    }
    // Single use: the challenge row is consumed before the signature is checked.
    const ch = one<any>(ctx.db, 'SELECT * FROM challenges WHERE nonce=?', nonce);
    run(ctx.db, 'DELETE FROM challenges WHERE nonce=?', nonce);
    const d = one<any>(ctx.db,
      'SELECT d.*, p.org_id, p.status, p.role FROM devices d JOIN personnel p ON p.pid=d.pid WHERE d.id=?', deviceId);
    const fail = (why: string): never => {
      accessLog(ctx, d?.id ?? null, d?.pid ?? null, req.ip, 'auth_fail', why);
      if (d) {
        const n = one<{ n: number }>(ctx.db,
          'SELECT COUNT(*) n FROM access_log WHERE device_id=? AND event="auth_fail" AND ts>?', d.id, now() - 600_000)!.n;
        if (n >= 5) {
          incident(ctx, d.org_id, 'auth_bruteforce', 'high', d.pid, d.id, { failures10m: n, ip: req.ip }, { dedupeMs: 600_000 });
          pushDevice(ctx, d.id, { t: 'event', kind: 'security_alert', alert: 'failed_logins', count: n, ip: req.ip, ts: now() });
        }
      }
      throw new HttpError(401, 'auth_failed');
    };
    if (!ch || ch.device_id !== deviceId || ch.expires_at < now() || !d) return fail('bad_challenge');
    if (d.revoked_at) return fail('device_revoked');
    if (d.status !== 'active') return fail('personnel_inactive');
    const pub = createPublicKey({ key: d.auth_pub, format: 'der', type: 'spki' });
    if (!verifySig(pub, `sentinel-auth-v1|${deviceId}|${nonce}`, sig)) return fail('bad_signature');
    const pol = policyFor(ctx, d.org_id);
    if (pol.blockCompromisedDevices && d.posture) {
      const v = evaluatePosture(JSON.parse(d.posture), pol);
      if (v.level === 'blocked') {
        accessLog(ctx, d.id, d.pid, req.ip, 'auth_blocked', 'posture');
        throw forbidden('device_blocked_by_policy');
      }
    }
    const token = randomToken(32);
    const t = now();
    const exp = t + pol.sessionTtlSec * 1000;
    run(ctx.db, 'INSERT INTO sessions (token_hash,device_id,created_at,expires_at,ip) VALUES (?,?,?,?,?)', sha256hex(token), d.id, t, exp, req.ip);
    if (d.last_ip && d.last_ip !== req.ip) {
      incident(ctx, d.org_id, 'new_network_login', 'low', d.pid, d.id, { previous: d.last_ip, current: req.ip }, { dedupeMs: 3600_000 });
      pushDevice(ctx, d.id, { t: 'event', kind: 'security_alert', alert: 'new_network', ip: req.ip, ts: t });
      accessLog(ctx, d.id, d.pid, req.ip, 'auth_ok_new_network', d.last_ip);
    } else {
      accessLog(ctx, d.id, d.pid, req.ip, 'auth_ok');
    }
    run(ctx.db, 'UPDATE devices SET last_seen=?, last_ip=? WHERE id=?', t, req.ip, d.id);
    return { token, expiresAt: exp };
  });

  r.post('/v1/logout', (req) => {
    const dev = auth(ctx, req);
    run(ctx.db, 'UPDATE sessions SET revoked_at=? WHERE token_hash=?', now(), dev.tokenHash);
    closeSessionSockets(ctx, dev.id, (th) => th === dev.tokenHash, 4001, 'logged_out');
    accessLog(ctx, dev.id, dev.pid, req.ip, 'logout');
    return { ok: true };
  });

  r.post('/v1/sessions/revoke-others', (req) => {
    const dev = auth(ctx, req);
    const n = run(ctx.db, 'UPDATE sessions SET revoked_at=? WHERE device_id=? AND token_hash<>? AND revoked_at IS NULL', now(), dev.id, dev.tokenHash).changes;
    closeSessionSockets(ctx, dev.id, (th) => th !== dev.tokenHash, 4001, 'session_revoked');
    audit(ctx, dev.orgId, 'device', dev.pid, 'sessions.revoked_others', dev.id, { count: Number(n) });
    return { revoked: Number(n) };
  });

  r.post('/v1/device/self-revoke', (req) => {
    const dev = auth(ctx, req);
    audit(ctx, dev.orgId, 'device', dev.pid, 'device.self_revoked', dev.id, {});
    revokeDevice(ctx, dev.id, 'user_signed_out');
    adminEvent(ctx, dev.orgId, 'device', { id: dev.id, pid: dev.pid, event: 'revoked' });
    return { ok: true };
  });

  r.get('/v1/sessions', (req) => {
    const dev = auth(ctx, req);
    return {
      devices: all(ctx.db, 'SELECT id, model, os, platform, enrolled_at, revoked_at, revoked_reason, last_seen, last_ip FROM devices WHERE pid=? ORDER BY enrolled_at DESC', dev.pid),
      current: dev.id,
      access: all(ctx.db, 'SELECT ts, ip, event, detail, device_id FROM access_log WHERE pid=? ORDER BY ts DESC LIMIT 100', dev.pid),
    };
  });

  // ---- Profile and directory -------------------------------------------------------
  r.get('/v1/me', (req) => {
    const dev = auth(ctx, req);
    const p = one<any>(ctx.db, 'SELECT pid, name, callsign, username, role, title, availability, checked_in, checked_at FROM personnel WHERE pid=?', dev.pid);
    const org = one<any>(ctx.db, 'SELECT id, name FROM orgs WHERE id=?', dev.orgId);
    const share = one<any>(ctx.db, 'SELECT started_at, expires_at, interval_sec, reason FROM shares WHERE pid=? AND expires_at>?', dev.pid, now());
    const sos = one<any>(ctx.db, 'SELECT id, kind, status, started_at, level FROM sos WHERE pid=? AND status IN ("active","acknowledged")', dev.pid);
    return { ...p, deviceId: dev.id, org, policy: policyFor(ctx, dev.orgId), share: share ?? null, sos: sos ?? null, sessionExpiresAt: dev.expiresAt };
  });

  r.get('/v1/directory', (req) => {
    const dev = auth(ctx, req);
    // Public org keeps user discovery private (WhatsApp-style): only return self,
    // accepted/pending contacts, and shared-group peers.
    const rows = dev.orgId === 'public'
      ? all<any>(ctx.db,
        `SELECT DISTINCT p.pid, p.name, p.callsign, p.username, p.role, p.title, p.availability, p.checked_in, p.simulated,
                EXISTS(SELECT 1 FROM devices d WHERE d.pid=p.pid AND d.revoked_at IS NULL) AS enrolled
         FROM personnel p
         WHERE p.org_id='public' AND p.status='active' AND (
           p.pid=?
           OR EXISTS(SELECT 1 FROM contacts c WHERE (c.a=? AND c.b=p.pid) OR (c.b=? AND c.a=p.pid))
           OR EXISTS(SELECT 1 FROM group_members x JOIN group_members y ON y.group_id=x.group_id WHERE x.pid=? AND y.pid=p.pid)
         )
         ORDER BY p.callsign`, dev.pid, dev.pid, dev.pid, dev.pid)
      : all<any>(ctx.db,
        `SELECT p.pid, p.name, p.callsign, p.username, p.role, p.title, p.availability, p.checked_in, p.simulated,
                EXISTS(SELECT 1 FROM devices d WHERE d.pid=p.pid AND d.revoked_at IS NULL) AS enrolled
         FROM personnel p WHERE p.org_id=? AND p.status='active' ORDER BY p.callsign`, dev.orgId);
    const units = all<any>(ctx.db,
      `SELECT gm.pid, g.name FROM group_members gm JOIN groups g ON g.id=gm.group_id WHERE g.org_id=? AND g.kind='unit'`, dev.orgId);
    const byPid = new Map<string, string[]>();
    for (const u of units) byPid.set(u.pid, [...(byPid.get(u.pid) ?? []), u.name]);
    return {
      personnel: rows.map((p) => {
        const [a, b] = dev.pid < p.pid ? [dev.pid, p.pid] : [p.pid, dev.pid];
        const c = p.pid === dev.pid ? null : one<{ state: string; requested_by: string }>(ctx.db, 'SELECT state, requested_by FROM contacts WHERE a=? AND b=?', a, b);
        const rel = p.pid === dev.pid
          ? 'self'
          : canCommunicate(ctx, dev.pid, p.pid)
            ? 'contact'
            : (c?.state ?? 'none');
        return {
          ...p,
          units: byPid.get(p.pid) ?? [],
          relation: rel,
          direction: c?.state === 'pending' ? (c.requested_by === dev.pid ? 'outgoing' : 'incoming') : null,
        };
      }),
    };
  });

  // ---- Exact user lookup by @username or Sentinel ID (XXXX-XXXX) ---------------------
  r.get('/v1/users/lookup', (req) => {
    const dev = auth(ctx, req);
    if (!ctx.limiter.check(`lookup:${dev.id}`, 30, 600_000)) throw new HttpError(429, 'rate_limited');
    const q = str(req.url.searchParams.get('q') ?? '', 'q', 40, 2).trim();
    const pid = normPid(q);
    const cleanUser = q.replace(/^@/, '').toLowerCase();
    const peer = pid
      ? one<any>(ctx.db, 'SELECT pid, name, callsign, username FROM personnel WHERE pid=? AND org_id=? AND status="active"', pid, dev.orgId)
      : one<any>(ctx.db, 'SELECT pid, name, callsign, username FROM personnel WHERE lower(username)=? AND org_id=? AND status="active"', cleanUser, dev.orgId);
    if (!peer) throw notFound('user_not_found');
    const [a, b] = dev.pid < peer.pid ? [dev.pid, peer.pid] : [peer.pid, dev.pid];
    const c = peer.pid === dev.pid ? null : one<{ state: string; requested_by: string }>(ctx.db, 'SELECT state, requested_by FROM contacts WHERE a=? AND b=?', a, b);
    const relation = peer.pid === dev.pid
      ? 'self'
      : canCommunicate(ctx, dev.pid, peer.pid)
        ? 'contact'
        : c?.state === 'pending'
          ? (c.requested_by === dev.pid ? 'pending_out' : 'pending_in')
          : 'none';
    return { ...peer, relation };
  });

  r.post('/v1/status', (req) => {
    const dev = auth(ctx, req);
    const a = oneOf(req.body.availability, 'availability', ['available', 'busy', 'off_duty', 'unreachable'] as const);
    run(ctx.db, 'UPDATE personnel SET availability=? WHERE pid=?', a, dev.pid);
    adminEvent(ctx, dev.orgId, 'presence', { pid: dev.pid, availability: a });
    return { ok: true };
  });

  r.post('/v1/checkin', (req) => {
    const dev = auth(ctx, req);
    const state = oneOf(req.body.state, 'state', ['in', 'out'] as const);
    const t = now();
    run(ctx.db, 'UPDATE personnel SET checked_in=?, checked_at=?, availability=? WHERE pid=?', state === 'in' ? 1 : 0, t,
      state === 'in' ? 'available' : 'off_duty', dev.pid);
    if (state === 'out') run(ctx.db, 'DELETE FROM shares WHERE pid=? AND reason="duty"', dev.pid);
    audit(ctx, dev.orgId, 'device', dev.pid, `duty.check_${state}`, dev.pid, { simulated: dev.simulated });
    adminEvent(ctx, dev.orgId, 'presence', { pid: dev.pid, checkedIn: state === 'in', ts: t });
    return { ok: true, checkedIn: state === 'in', at: t };
  });

  // ---- Contacts ----------------------------------------------------------------------
  r.get('/v1/contacts', (req) => {
    const dev = auth(ctx, req);
    const rows = all<any>(ctx.db,
      `SELECT c.state, c.requested_by, c.created_at, p.pid, p.name, p.callsign, p.role, p.title, p.simulated
       FROM contacts c JOIN personnel p ON p.pid = CASE WHEN c.a=? THEN c.b ELSE c.a END
       WHERE (c.a=? OR c.b=?)`, dev.pid, dev.pid, dev.pid);
    return { contacts: rows.map((c) => ({ ...c, direction: c.requested_by === dev.pid ? 'outgoing' : 'incoming' })) };
  });

  r.post('/v1/contacts/request', (req) => {
    const dev = auth(ctx, req);
    if (!ctx.limiter.check(`creq:${dev.id}`, 20, 3600_000)) throw new HttpError(429, 'rate_limited');
    let pid = normPid(req.body.pid);
    if (!pid && typeof req.body.username === 'string') {
      const clean = req.body.username.trim().replace(/^@/, '').toLowerCase();
      const found = one<{ pid: string }>(ctx.db, 'SELECT pid FROM personnel WHERE lower(username)=? AND org_id=? AND status="active"', clean, dev.orgId);
      pid = found?.pid ?? null;
    }
    if (!pid || pid === dev.pid) throw bad('invalid_field', 'pid');
    const peer = one<any>(ctx.db, 'SELECT org_id, status FROM personnel WHERE pid=?', pid);
    // Same answer for "unknown ID" and "other organisation": no cross-org enumeration.
    if (!peer || peer.org_id !== dev.orgId || peer.status !== 'active') throw notFound('unknown_pid');
    const [a, b] = dev.pid < pid ? [dev.pid, pid] : [pid, dev.pid];
    const cur = one<any>(ctx.db, 'SELECT * FROM contacts WHERE a=? AND b=?', a, b);
    if (cur?.state === 'accepted') return { state: 'accepted' };
    if (cur?.state === 'blocked') return { state: 'pending' };
    if (cur?.state === 'pending' && cur.requested_by !== dev.pid) {
      run(ctx.db, 'UPDATE contacts SET state="accepted" WHERE a=? AND b=?', a, b);
      pushPid(ctx, pid, { t: 'event', kind: 'contact', pid: dev.pid, state: 'accepted' });
      return { state: 'accepted' };
    }
    if (!cur) run(ctx.db, 'INSERT INTO contacts (a,b,state,requested_by,created_at) VALUES (?,?,?,?,?)', a, b, 'pending', dev.pid, now());
    pushPid(ctx, pid, { t: 'event', kind: 'contact', pid: dev.pid, name: dev.name, callsign: dev.callsign, state: 'request' });
    return { state: 'pending' };
  });

  r.post('/v1/contacts/respond', (req) => {
    const dev = auth(ctx, req);
    const pid = normPid(req.body.pid);
    if (!pid) throw bad('invalid_field', 'pid');
    const action = oneOf(req.body.action, 'action', ['accept', 'decline', 'block', 'remove'] as const);
    const [a, b] = dev.pid < pid ? [dev.pid, pid] : [pid, dev.pid];
    const cur = one<any>(ctx.db, 'SELECT * FROM contacts WHERE a=? AND b=?', a, b);
    if (!cur) throw notFound();
    if (action === 'accept') {
      if (cur.state !== 'pending' || cur.requested_by === dev.pid) throw forbidden();
      run(ctx.db, 'UPDATE contacts SET state="accepted" WHERE a=? AND b=?', a, b);
      pushPid(ctx, pid, { t: 'event', kind: 'contact', pid: dev.pid, state: 'accepted' });
    } else if (action === 'block') {
      run(ctx.db, 'UPDATE contacts SET state="blocked", requested_by=? WHERE a=? AND b=?', pid, a, b);
    } else {
      run(ctx.db, 'DELETE FROM contacts WHERE a=? AND b=?', a, b);
      if (cur.state === 'accepted') pushPid(ctx, pid, { t: 'event', kind: 'contact', pid: dev.pid, state: 'removed' });
    }
    return { ok: true };
  });

  // ---- Keys --------------------------------------------------------------------------
  r.get('/v1/keys/bundle/:pid', (req) => {
    const dev = auth(ctx, req);
    const pid = normPid(req.params.pid);
    if (!pid || !canCommunicate(ctx, dev.pid, pid)) throw forbidden('not_a_contact');
    if (!ctx.limiter.check(`bundle:${dev.id}`, 40, 600_000)) {
      incident(ctx, dev.orgId, 'prekey_harvest', 'medium', dev.pid, dev.id, { limit: '40/10min' }, { dedupeMs: 600_000 });
      throw new HttpError(429, 'rate_limited');
    }
    // One-time prekeys are precious: at most 3 per (requester, target) pair per hour.
    const oneTimeOk = ctx.limiter.check(`bundle1:${dev.id}:${pid}`, 3, 3600_000);
    const d = one<any>(ctx.db, 'SELECT id, identity_key, registration_id FROM devices WHERE pid=? AND revoked_at IS NULL ORDER BY enrolled_at DESC LIMIT 1', pid);
    if (!d) throw new HttpError(409, 'recipient_has_no_device');
    return tx(ctx.db, () => {
      const spk = one<any>(ctx.db, 'SELECT * FROM signed_prekeys WHERE device_id=?', d.id);
      let pk: any = null;
      let kpk: any = null;
      if (oneTimeOk) {
        pk = one<any>(ctx.db, 'SELECT key_id, pub FROM prekeys WHERE device_id=? ORDER BY key_id LIMIT 1', d.id);
        if (pk) run(ctx.db, 'DELETE FROM prekeys WHERE device_id=? AND key_id=?', d.id, pk.key_id);
        kpk = one<any>(ctx.db, 'SELECT key_id, pub, sig FROM kyber_prekeys WHERE device_id=? ORDER BY key_id LIMIT 1', d.id);
        if (kpk) run(ctx.db, 'DELETE FROM kyber_prekeys WHERE device_id=? AND key_id=?', d.id, kpk.key_id);
      }
      if (!kpk) kpk = one<any>(ctx.db, 'SELECT key_id, pub, sig FROM kyber_last_resort WHERE device_id=?', d.id);
      const left = one<{ n: number }>(ctx.db, 'SELECT COUNT(*) n FROM prekeys WHERE device_id=?', d.id)!.n;
      if (left < 20) pushDevice(ctx, d.id, { t: 'event', kind: 'prekeys_low', count: left });
      return {
        pid, deviceId: 1, registrationId: d.registration_id, identityKey: b64(d.identity_key),
        signedPreKey: { id: spk.key_id, pub: b64(spk.pub), sig: b64(spk.sig) },
        preKey: pk ? { id: pk.key_id, pub: b64(pk.pub) } : null,
        kyberPreKey: { id: kpk.key_id, pub: b64(kpk.pub), sig: b64(kpk.sig) },
      };
    });
  });

  r.get('/v1/keys/identity/:pid', (req) => {
    const dev = auth(ctx, req);
    const pid = normPid(req.params.pid);
    if (!pid || (pid !== dev.pid && !canCommunicate(ctx, dev.pid, pid))) throw forbidden('not_a_contact');
    const d = one<any>(ctx.db, 'SELECT identity_key FROM devices WHERE pid=? AND revoked_at IS NULL ORDER BY enrolled_at DESC LIMIT 1', pid);
    if (!d) throw new HttpError(409, 'recipient_has_no_device');
    return { pid, identityKey: b64(d.identity_key) };
  });

  r.get('/v1/keys/count', (req) => {
    const dev = auth(ctx, req);
    return {
      preKeys: one<{ n: number }>(ctx.db, 'SELECT COUNT(*) n FROM prekeys WHERE device_id=?', dev.id)!.n,
      kyberPreKeys: one<{ n: number }>(ctx.db, 'SELECT COUNT(*) n FROM kyber_prekeys WHERE device_id=?', dev.id)!.n,
    };
  });

  r.post('/v1/keys/replenish', (req) => {
    const dev = auth(ctx, req);
    const d = one<any>(ctx.db, 'SELECT identity_key FROM devices WHERE id=?', dev.id);
    const identity = PublicKey.deserialize(d.identity_key);
    const preKeys = parsePreKeys(req.body.preKeys ?? [], 200);
    const kyber = (Array.isArray(req.body.kyberPreKeys) ? req.body.kyberPreKeys : []).slice(0, 200)
      .map((k: any, i: number) => parseSignedKey(k, `kyberPreKeys[${i}]`, identity, true));
    const have = one<{ n: number }>(ctx.db, 'SELECT COUNT(*) n FROM prekeys WHERE device_id=?', dev.id)!.n;
    if (have + preKeys.length > 400) throw bad('too_many_prekeys');
    tx(ctx.db, () => {
      for (const k of preKeys) run(ctx.db, 'INSERT OR IGNORE INTO prekeys (device_id,key_id,pub) VALUES (?,?,?)', dev.id, k.id, k.pub);
      for (const k of kyber) run(ctx.db, 'INSERT OR IGNORE INTO kyber_prekeys (device_id,key_id,pub,sig) VALUES (?,?,?,?)', dev.id, k.id, k.pub, k.sig);
    });
    if (req.body.signedPreKey) {
      const spk = parseSignedKey(req.body.signedPreKey, 'signedPreKey', identity, false);
      run(ctx.db, 'UPDATE signed_prekeys SET key_id=?, pub=?, sig=? WHERE device_id=?', spk.id, spk.pub, spk.sig, dev.id);
    }
    return { ok: true };
  });

  // ---- Messages ----------------------------------------------------------------------
  r.post('/v1/messages', (req) => {
    const dev = auth(ctx, req);
    return sendMessage(ctx, dev, req.body);
  });
  r.get('/v1/messages/pending', (req) => {
    const dev = auth(ctx, req);
    return { envelopes: pendingEnvelopes(ctx, dev.id) };
  });
  r.post('/v1/messages/ack', (req) => {
    const dev = auth(ctx, req);
    return { acked: ackEnvelopes(ctx, dev.id, req.body.ids) };
  });

  // ---- Encrypted attachments ---------------------------------------------------------
  // The relay stores opaque ciphertext. Keys and digests travel inside E2EE messages.
  r.post('/v1/blobs', async (req) => {
    const dev = auth(ctx, req);
    if (!ctx.limiter.check(`blob:${dev.id}`, 60, 3600_000)) throw new HttpError(429, 'rate_limited');
    const pol = policyFor(ctx, dev.orgId);
    const len = Number(req.headers['content-length'] ?? 0);
    if (!len || len > pol.maxBlobBytes) throw new HttpError(413, 'too_large');
    const id = randomToken(24);
    const path = join(blobDir, id);
    let n = 0;
    await new Promise<void>((resolve, reject) => {
      const out = createWriteStream(path, { mode: 0o600 });
      req.raw.on('data', (c: Buffer) => {
        n += c.length;
        if (n > pol.maxBlobBytes) { req.raw.destroy(); out.destroy(); reject(new HttpError(413, 'too_large')); }
      });
      req.raw.pipe(out);
      out.on('finish', () => resolve());
      out.on('error', () => reject(new HttpError(500, 'store_failed')));
      req.raw.on('error', () => reject(new HttpError(400, 'bad_body')));
    }).catch((e) => { try { unlinkSync(path); } catch { /* gone */ } throw e; });
    if (n === 0) { try { unlinkSync(path); } catch { /* gone */ } throw bad('empty'); }
    const t = now();
    run(ctx.db, 'INSERT INTO blobs (id,org_id,uploader,size,created_at,expires_at) VALUES (?,?,?,?,?,?)', id, dev.orgId, dev.pid, n, t, t + pol.blobTtlSec * 1000);
    return { id, size: n };
  }, { rawBody: true });

  r.get('/v1/blobs/:id', (req) => {
    const dev = auth(ctx, req);
    const id = req.params.id;
    if (!/^[A-Za-z0-9_-]{20,64}$/.test(id)) throw notFound();
    const b = one<any>(ctx.db, 'SELECT * FROM blobs WHERE id=? AND org_id=? AND expires_at>?', id, dev.orgId, now());
    const path = join(blobDir, id);
    if (!b || !existsSync(path)) throw notFound();
    req.res.writeHead(200, {
      'content-type': 'application/octet-stream', 'content-length': String(statSync(path).size),
      'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'content-disposition': 'attachment',
    });
    createReadStream(path).pipe(req.res);
    return RAW;
  });

  // ---- Groups ------------------------------------------------------------------------
  r.get('/v1/groups', (req) => {
    const dev = auth(ctx, req);
    const ids = all<{ group_id: string }>(ctx.db, 'SELECT group_id FROM group_members WHERE pid=?', dev.pid);
    return { groups: ids.map((g) => groupView(ctx, g.group_id)).filter(Boolean) };
  });

  r.post('/v1/groups', (req) => {
    const dev = auth(ctx, req);
    if (!ctx.limiter.check(`gcreate:${dev.id}`, 10, 3600_000)) throw new HttpError(429, 'rate_limited');
    const name = str(req.body.name, 'name', 60).trim();
    if (!Array.isArray(req.body.members) || req.body.members.length < 1 || req.body.members.length > 100) throw bad('invalid_field', 'members');
    const members = [...new Set(req.body.members.map((m: unknown) => normPid(m)))] as (string | null)[];
    for (const m of members) if (!m || !canCommunicate(ctx, dev.pid, m)) throw forbidden('not_a_contact');
    const id = randomId(10);
    const t = now();
    tx(ctx.db, () => {
      run(ctx.db, 'INSERT INTO groups (id,org_id,name,kind,managed,created_by,created_at) VALUES (?,?,?,?,0,?,?)', id, dev.orgId, name, 'group', dev.pid, t);
      run(ctx.db, 'INSERT INTO group_members (group_id,pid,role,added_at) VALUES (?,?,?,?)', id, dev.pid, 'owner', t);
      for (const m of members) if (m !== dev.pid) run(ctx.db, 'INSERT INTO group_members (group_id,pid,role,added_at) VALUES (?,?,?,?)', id, m, 'member', t);
    });
    audit(ctx, dev.orgId, 'device', dev.pid, 'group.created', id, { members: members.length + 1 });
    for (const m of members) pushPid(ctx, m!, { t: 'event', kind: 'group_changed', id });
    return groupView(ctx, id);
  });

  r.post('/v1/groups/:id/members', (req) => {
    const dev = auth(ctx, req);
    const g = one<any>(ctx.db, 'SELECT * FROM groups WHERE id=? AND org_id=?', req.params.id, dev.orgId);
    const me = g && one<any>(ctx.db, 'SELECT role FROM group_members WHERE group_id=? AND pid=?', g.id, dev.pid);
    if (!g || !me) throw notFound();
    if (g.managed) throw forbidden('managed_by_command');
    if (me.role !== 'owner') throw forbidden('owner_only');
    const add = (Array.isArray(req.body.add) ? req.body.add : []).slice(0, 50).map(normPid);
    const remove = (Array.isArray(req.body.remove) ? req.body.remove : []).slice(0, 50).map(normPid);
    for (const m of add) if (!m || !canCommunicate(ctx, dev.pid, m)) throw forbidden('not_a_contact');
    const removed: string[] = [];
    tx(ctx.db, () => {
      const t = now();
      for (const m of add) run(ctx.db, 'INSERT OR IGNORE INTO group_members (group_id,pid,role,added_at) VALUES (?,?,?,?)', g.id, m, 'member', t);
      for (const m of remove) {
        if (m && m !== dev.pid && run(ctx.db, 'DELETE FROM group_members WHERE group_id=? AND pid=?', g.id, m).changes) removed.push(m);
      }
    });
    audit(ctx, dev.orgId, 'device', dev.pid, 'group.members_changed', g.id, { added: add.length, removed: removed.length });
    bumpGroup(ctx, g.id, removed);
    return groupView(ctx, g.id);
  });

  r.post('/v1/groups/:id/leave', (req) => {
    const dev = auth(ctx, req);
    const g = one<any>(ctx.db, 'SELECT * FROM groups WHERE id=? AND org_id=?', req.params.id, dev.orgId);
    if (!g) throw notFound();
    if (g.managed) throw forbidden('managed_by_command');
    run(ctx.db, 'DELETE FROM group_members WHERE group_id=? AND pid=?', g.id, dev.pid);
    bumpGroup(ctx, g.id, [dev.pid]);
    return { ok: true };
  });

  // ---- Location (explicit, time-boxed sharing with command) ---------------------------
  r.post('/v1/location/share', (req) => {
    const dev = auth(ctx, req);
    const pol = policyFor(ctx, dev.orgId);
    const durationSec = int(req.body.durationSec, 'durationSec', 60, pol.maxShareHours * 3600);
    const intervalSec = int(req.body.intervalSec ?? pol.defaultShareIntervalSec, 'intervalSec', pol.minShareIntervalSec, 3600);
    const reason = oneOf(req.body.reason ?? 'manual', 'reason', ['manual', 'duty'] as const);
    const t = now();
    const cur = one<any>(ctx.db, 'SELECT reason FROM shares WHERE pid=? AND expires_at>?', dev.pid, t);
    if (cur?.reason === 'sos') return { ok: true, expiresAt: null, reason: 'sos' };
    run(ctx.db, 'INSERT OR REPLACE INTO shares (pid,started_at,expires_at,interval_sec,reason) VALUES (?,?,?,?,?)', dev.pid, t, t + durationSec * 1000, intervalSec, reason);
    audit(ctx, dev.orgId, 'device', dev.pid, 'location.share_started', dev.pid, { durationSec, intervalSec, reason, simulated: dev.simulated });
    adminEvent(ctx, dev.orgId, 'share', { pid: dev.pid, active: true, expiresAt: t + durationSec * 1000, intervalSec });
    return { ok: true, expiresAt: t + durationSec * 1000, intervalSec };
  });

  r.post('/v1/location/stop', (req) => {
    const dev = auth(ctx, req);
    const cur = one<any>(ctx.db, 'SELECT reason FROM shares WHERE pid=?', dev.pid);
    if (cur?.reason === 'sos') throw forbidden('sos_active');
    run(ctx.db, 'DELETE FROM shares WHERE pid=?', dev.pid);
    audit(ctx, dev.orgId, 'device', dev.pid, 'location.share_stopped', dev.pid, {});
    adminEvent(ctx, dev.orgId, 'share', { pid: dev.pid, active: false });
    return { ok: true };
  });

  r.post('/v1/location/batch', (req) => {
    const dev = auth(ctx, req);
    const t = now();
    const share = one<any>(ctx.db, 'SELECT * FROM shares WHERE pid=? AND expires_at>?', dev.pid, t);
    // The relay refuses positions that are not covered by a share the user started.
    if (!share) throw forbidden('no_active_share');
    const pts = req.body.points;
    if (!Array.isArray(pts) || pts.length === 0 || pts.length > 500) throw bad('invalid_field', 'points');
    const pol = policyFor(ctx, dev.orgId);
    const oldest = Math.max(share.started_at - 1000, t - pol.locationRetentionHours * 3600_000);
    let stored = 0;
    let last: any = null;
    tx(ctx.db, () => {
      for (const p of pts) {
        const lat = num(p?.lat, 'lat', -90, 90);
        const lon = num(p?.lon, 'lon', -180, 180);
        const ts = int(p?.ts, 'ts', 0);
        if (ts < oldest || ts > t + 120_000) continue; // outside the consented window
        const acc = p.acc === undefined || p.acc === null ? null : num(p.acc, 'acc', 0, 100000);
        const spd = p.spd === undefined || p.spd === null ? null : num(p.spd, 'spd', 0, 1000);
        const hdg = p.hdg === undefined || p.hdg === null ? null : num(p.hdg, 'hdg', 0, 360);
        const sim = dev.simulated || p.sim === true ? 1 : 0;
        run(ctx.db, 'INSERT INTO locations (pid,lat,lon,acc,spd,hdg,ts,recv_ts,simulated,sos) VALUES (?,?,?,?,?,?,?,?,?,?)',
          dev.pid, lat, lon, acc, spd, hdg, ts, t, sim, share.reason === 'sos' ? 1 : 0);
        stored++;
        if (!last || ts >= last.ts) last = { pid: dev.pid, lat, lon, acc, spd, hdg, ts, simulated: !!sim, sos: share.reason === 'sos' };
      }
    });
    if (last) {
      adminEvent(ctx, dev.orgId, 'location', last);
      evaluateGeofences(ctx, dev.orgId, dev.pid, last.lat, last.lon, last.simulated);
      const msg = { t: 'event', kind: 'location', ...last };
      const viewers = all<{ pid: string }>(ctx.db,
        `SELECT DISTINCT y.pid FROM group_members x JOIN groups g ON g.id=x.group_id AND g.kind='unit'
         JOIN group_members y ON y.group_id=x.group_id WHERE x.pid=? AND y.pid<>?
         UNION SELECT pid FROM personnel WHERE org_id=? AND role='commander' AND pid<>?`, dev.pid, dev.pid, dev.orgId, dev.pid);
      for (const v of viewers) pushPid(ctx, v.pid, msg);
    }
    return { stored, expiresAt: share.expires_at };
  });

  r.get('/v1/team/locations', (req) => {
    const dev = auth(ctx, req);
    const vis = visiblePids(ctx, dev);
    const t = now();
    const out: any[] = [];
    for (const pid of vis) {
      const l = one<any>(ctx.db, 'SELECT lat, lon, acc, spd, hdg, ts, simulated, sos FROM locations WHERE pid=? ORDER BY ts DESC LIMIT 1', pid);
      if (!l) continue;
      const share = one<any>(ctx.db, 'SELECT expires_at, reason FROM shares WHERE pid=? AND expires_at>?', pid, t);
      const p = one<any>(ctx.db, 'SELECT name, callsign, role, availability, checked_in FROM personnel WHERE pid=?', pid);
      out.push({ pid, ...p, ...l, simulated: !!l.simulated, sos: !!l.sos && share?.reason === 'sos', live: !!share, shareExpiresAt: share?.expires_at ?? null });
    }
    const fences = all(ctx.db, 'SELECT id, name, lat, lon, radius_m, kind FROM geofences WHERE org_id=?', dev.orgId);
    return { locations: out, geofences: fences };
  });

  r.get('/v1/team/track/:pid', (req) => {
    const dev = auth(ctx, req);
    const pid = normPid(req.params.pid);
    if (!pid || !visiblePids(ctx, dev).has(pid)) throw forbidden();
    const since = Math.max(Number(req.query.get('since') ?? 0) || 0, now() - 24 * 3600_000);
    return { pid, points: all(ctx.db, 'SELECT lat, lon, ts, simulated FROM locations WHERE pid=? AND ts>=? ORDER BY ts ASC LIMIT 5000', pid, since) };
  });

  // ---- Emergency ---------------------------------------------------------------------
  r.get('/v1/emergency-contacts', (req) => {
    const dev = auth(ctx, req);
    return { contacts: all(ctx.db, 'SELECT e.contact_pid AS pid, p.name, p.callsign FROM emergency_contacts e JOIN personnel p ON p.pid=e.contact_pid WHERE e.pid=? ORDER BY e.ord', dev.pid) };
  });
  r.put('/v1/emergency-contacts', (req) => {
    const dev = auth(ctx, req);
    if (!Array.isArray(req.body.pids) || req.body.pids.length > 5) throw bad('invalid_field', 'pids');
    const pids = req.body.pids.map(normPid);
    for (const p of pids) if (!p || !canCommunicate(ctx, dev.pid, p)) throw forbidden('not_a_contact');
    tx(ctx.db, () => {
      run(ctx.db, 'DELETE FROM emergency_contacts WHERE pid=?', dev.pid);
      pids.forEach((p: string, i: number) => run(ctx.db, 'INSERT OR IGNORE INTO emergency_contacts (pid,contact_pid,ord) VALUES (?,?,?)', dev.pid, p, i));
    });
    return { ok: true };
  });

  r.post('/v1/sos', (req) => {
    const dev = auth(ctx, req);
    const kind = oneOf(req.body.kind ?? 'sos', 'kind', ['sos', 'duress'] as const);
    const lat = req.body.lat === undefined || req.body.lat === null ? null : num(req.body.lat, 'lat', -90, 90);
    const lon = req.body.lon === undefined || req.body.lon === null ? null : num(req.body.lon, 'lon', -180, 180);
    const id = startSos(ctx, dev.pid, dev.orgId, kind, lat, lon, dev.simulated || req.body.sim === true);
    return { id };
  });

  r.post('/v1/sos/:id/cancel', (req) => {
    const dev = auth(ctx, req);
    const s = one<any>(ctx.db, 'SELECT * FROM sos WHERE id=? AND pid=?', req.params.id, dev.pid);
    if (!s) throw notFound();
    // A duress alert cannot be withdrawn from the device: the person may be acting under
    // coercion. The request is accepted so the screen looks normal, but the alert stays
    // open until command resolves it.
    if (s.kind === 'duress') {
      audit(ctx, dev.orgId, 'device', dev.pid, 'sos.duress.cancel_attempt', s.id, {});
      adminEvent(ctx, dev.orgId, 'sos_note', { id: s.id, note: 'cancel attempted on device, ignored (duress)' });
      return { ok: true };
    }
    if (s.status === 'active' || s.status === 'acknowledged') {
      run(ctx.db, 'UPDATE sos SET status="cancelled", resolved_at=? WHERE id=?', now(), s.id);
      run(ctx.db, 'DELETE FROM shares WHERE pid=? AND reason="sos"', dev.pid);
      audit(ctx, dev.orgId, 'device', dev.pid, 'sos.cancelled', s.id, {});
      adminEvent(ctx, dev.orgId, 'sos', { id: s.id, pid: dev.pid, status: 'cancelled' });
      notifySos(ctx, s.id, s.level);
    }
    return { ok: true };
  });

  // ---- Device posture ------------------------------------------------------------------
  r.post('/v1/device/posture', (req) => {
    const dev = auth(ctx, req);
    const raw = JSON.stringify(req.body);
    if (raw.length > 8192) throw bad('too_large');
    const pol = policyFor(ctx, dev.orgId);
    const verdict = evaluatePosture(req.body, pol);
    run(ctx.db, 'UPDATE devices SET posture=?, posture_at=? WHERE id=?', raw, now(), dev.id);
    for (const f of verdict.findings) {
      if (f.severity === 'high' || f.severity === 'critical') {
        incident(ctx, dev.orgId, `device_${f.code}`, f.severity, dev.pid, dev.id, { finding: f.text }, { dedupeMs: 6 * 3600_000, simulated: dev.simulated });
      }
    }
    adminEvent(ctx, dev.orgId, 'device', { id: dev.id, pid: dev.pid, event: 'posture', level: verdict.level });
    return { verdict, policy: pol };
  });

  r.get('/v1/announcements', (req) => {
    const dev = auth(ctx, req);
    const since = Number(req.query.get('since') ?? 0) || 0;
    return { announcements: all(ctx.db, 'SELECT id, title, body, priority, ts FROM announcements WHERE org_id=? AND ts>? ORDER BY ts DESC LIMIT 50', dev.orgId, since) };
  });

  return r;
}

export { verifySig, importAuthPub };
export const _log = log;
