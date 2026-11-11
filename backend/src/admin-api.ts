// Command dashboard API. Bound to the loopback interface only: the admin plane is
// never reachable from the network the devices use. Cookie session + CSRF token,
// role-based permissions, every state change audited.
//
// Deliberate absence: nothing in this file reads envelope bodies or blob contents.
// Administrators manage people, devices and policy. They cannot read conversations.
import { spawn } from 'node:child_process';
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { X509Certificate } from 'node:crypto';
import { Router, type Req, RAW } from './http.ts';
import { one, all, run, tx, DEFAULT_POLICY } from './db.ts';
import {
  type Ctx, audit, verifyAuditChain, adminEvent, pushPid, pushOrgDevices, revokeDevice, policyFor, activeDevices,
} from './core.ts';
import { bumpGroup, notifySos } from './device-api.ts';
import { evaluatePosture } from './posture.ts';
import {
  now, sha256hex, randomToken, randomId, newPid, HttpError, bad, forbidden, notFound, str, optStr, int, num, oneOf,
  normPid, hashPassword, verifyPassword, log,
} from './util.ts';

type Perm = 'view' | 'personnel' | 'groups' | 'devices' | 'incidents' | 'sos' | 'announce' | 'geofences' | 'policy' | 'admins' | 'audit' | 'demo' | 'security';
const ROLE_PERMS: Record<string, Perm[] | '*'> = {
  owner: '*',
  security_officer: ['view', 'devices', 'incidents', 'sos', 'audit', 'security'],
  dispatcher: ['view', 'sos', 'announce', 'groups', 'geofences'],
  observer: ['view'],
};
export const ADMIN_ROLES = Object.keys(ROLE_PERMS);

interface Admin { id: string; orgId: string; username: string; display: string; role: string; sidHash: string }

function cookie(req: Req, name: string): string | null {
  const c = String(req.headers.cookie ?? '');
  for (const part of c.split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return v.join('=');
  }
  return null;
}

export interface ServerInfo { lanUrl: string; caSha256: string; port: number }

export function adminRoutes(ctx: Ctx, info: () => ServerInfo, repoRoot: string): Router {
  const r = new Router();

  function session(req: Req, perm: Perm | null, mutate: boolean): Admin {
    const sid = cookie(req, 'sentinel_sid');
    if (!sid) throw new HttpError(401, 'unauthenticated');
    const h = sha256hex(sid);
    const s = one<any>(ctx.db,
      `SELECT s.csrf, s.expires_at, a.id, a.org_id, a.username, a.display, a.role, a.disabled
       FROM admin_sessions s JOIN admins a ON a.id=s.admin_id WHERE s.id_hash=?`, h);
    if (!s || s.expires_at < now() || s.disabled) throw new HttpError(401, 'unauthenticated');
    if (mutate) {
      // CSRF: custom header carrying the per-session token, plus an origin check.
      if (req.headers['x-csrf'] !== s.csrf) throw forbidden('csrf');
      const origin = req.headers.origin;
      if (origin && !/^http:\/\/(127\.0\.0\.1|localhost):\d+$/.test(String(origin))) throw forbidden('origin');
    }
    const perms = ROLE_PERMS[s.role];
    if (perm && perms !== '*' && !perms?.includes(perm)) throw forbidden('insufficient_role');
    return { id: s.id, orgId: s.org_id, username: s.username, display: s.display, role: s.role, sidHash: h };
  }
  const view = (req: Req, perm: Perm = 'view') => session(req, perm, false);
  const act = (req: Req, perm: Perm) => session(req, perm, true);

  const personRow = (orgId: string, pidRaw: unknown) => {
    const pid = normPid(pidRaw);
    const p = pid && one<any>(ctx.db, 'SELECT * FROM personnel WHERE pid=? AND org_id=?', pid, orgId);
    if (!p) throw notFound();
    return p;
  };

  // ---- Bootstrap and login -----------------------------------------------------------
  r.get('/admin/api/state', () => ({ bootstrapped: !!one(ctx.db, 'SELECT 1 FROM admins LIMIT 1') }));

  r.post('/admin/api/bootstrap', (req) => {
    if (!ctx.limiter.check(`boot:${req.ip}`, 10, 600_000)) throw new HttpError(429, 'rate_limited');
    if (one(ctx.db, 'SELECT 1 FROM admins LIMIT 1')) throw forbidden('already_bootstrapped');
    const code = str(req.body.setupCode, 'setupCode', 64, 8);
    const want = one<{ v: string }>(ctx.db, 'SELECT v FROM meta WHERE k="setup_code_hash"')?.v;
    if (!want || sha256hex(code) !== want) throw forbidden('bad_setup_code');
    const orgName = str(req.body.orgName, 'orgName', 80).trim();
    const username = str(req.body.username, 'username', 40, 3).toLowerCase();
    if (!/^[a-z0-9._-]+$/.test(username)) throw bad('invalid_field', 'username');
    const password = str(req.body.password, 'password', 200, 12);
    const display = str(req.body.display ?? username, 'display', 60);
    const orgId = randomId(6);
    const adminId = randomId(6);
    tx(ctx.db, () => {
      run(ctx.db, 'INSERT INTO orgs (id,name,created_at,policy) VALUES (?,?,?,?)', orgId, orgName, now(), JSON.stringify(DEFAULT_POLICY));
      run(ctx.db, 'INSERT INTO admins (id,org_id,username,display,pw_hash,role,created_at) VALUES (?,?,?,?,?,?,?)',
        adminId, orgId, username, display, hashPassword(password), 'owner', now());
      run(ctx.db, 'DELETE FROM meta WHERE k="setup_code_hash"');
    });
    audit(ctx, orgId, 'admin', username, 'org.created', orgId, { name: orgName });
    return { ok: true };
  });

  r.post('/admin/api/login', (req) => {
    if (!ctx.limiter.check(`login:${req.ip}`, 20, 600_000)) throw new HttpError(429, 'rate_limited');
    const username = str(req.body.username, 'username', 40).toLowerCase();
    const password = str(req.body.password, 'password', 200);
    const a = one<any>(ctx.db, 'SELECT * FROM admins WHERE username=?', username);
    const t = now();
    // Same work factor and same answer whether or not the account exists.
    const ok = a ? verifyPassword(password, a.pw_hash) : (verifyPassword(password, DUMMY_HASH), false);
    if (!a || a.disabled || a.locked_until > t || !ok) {
      if (a && !ok && a.locked_until <= t) {
        const failed = a.failed + 1;
        const lock = failed >= 5 ? t + 15 * 60_000 : 0;
        run(ctx.db, 'UPDATE admins SET failed=?, locked_until=? WHERE id=?', lock ? 0 : failed, lock, a.id);
        if (lock) audit(ctx, a.org_id, 'system', 'auth', 'admin.locked', a.username, { minutes: 15 });
      }
      throw new HttpError(401, 'invalid_credentials');
    }
    run(ctx.db, 'UPDATE admins SET failed=0 WHERE id=?', a.id);
    const sid = randomToken(32);
    const csrf = randomToken(24);
    run(ctx.db, 'INSERT INTO admin_sessions (id_hash,admin_id,csrf,created_at,expires_at,ip) VALUES (?,?,?,?,?,?)', sha256hex(sid), a.id, csrf, t, t + 8 * 3600_000, req.ip);
    audit(ctx, a.org_id, 'admin', a.username, 'admin.login', null, {});
    req.res.setHeader('set-cookie', `sentinel_sid=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800`);
    return { csrf, admin: { username: a.username, display: a.display, role: a.role } };
  });

  r.post('/admin/api/logout', (req) => {
    const a = act(req, 'view');
    run(ctx.db, 'DELETE FROM admin_sessions WHERE id_hash=?', a.sidHash);
    req.res.setHeader('set-cookie', 'sentinel_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
    return { ok: true };
  });

  r.get('/admin/api/me', (req) => {
    const a = view(req);
    const s = one<any>(ctx.db, 'SELECT csrf FROM admin_sessions WHERE id_hash=?', a.sidHash);
    const org = one<any>(ctx.db, 'SELECT id, name, created_at FROM orgs WHERE id=?', a.orgId);
    const perms = ROLE_PERMS[a.role];
    return { admin: { username: a.username, display: a.display, role: a.role }, csrf: s.csrf, org, perms, policy: policyFor(ctx, a.orgId), server: info() };
  });

  // ---- Live event stream ---------------------------------------------------------------
  r.get('/admin/api/stream', (req) => {
    const a = view(req);
    req.res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', connection: 'keep-alive' });
    req.res.write(': connected\n\n');
    const entry = { res: req.res, orgId: a.orgId };
    ctx.adminStreams.add(entry);
    const ka = setInterval(() => { try { req.res.write(': ka\n\n'); } catch { /* closed */ } }, 20_000);
    req.raw.on('close', () => { clearInterval(ka); ctx.adminStreams.delete(entry); });
    return RAW;
  });

  // ---- Overview --------------------------------------------------------------------------
  r.get('/admin/api/overview', (req) => {
    const a = view(req);
    const c = (sql: string, ...p: any[]) => one<{ n: number }>(ctx.db, sql, ...p)!.n;
    const t = now();
    return {
      personnel: c('SELECT COUNT(*) n FROM personnel WHERE org_id=? AND status="active"', a.orgId),
      simulatedPersonnel: c('SELECT COUNT(*) n FROM personnel WHERE org_id=? AND simulated=1', a.orgId),
      enrolledDevices: c('SELECT COUNT(*) n FROM devices d JOIN personnel p ON p.pid=d.pid WHERE p.org_id=? AND d.revoked_at IS NULL', a.orgId),
      online: [...ctx.sockets.entries()].filter(([id, s]) => s.size > 0 && one(ctx.db, 'SELECT 1 FROM devices d JOIN personnel p ON p.pid=d.pid WHERE d.id=? AND p.org_id=?', id, a.orgId)).length,
      onDuty: c('SELECT COUNT(*) n FROM personnel WHERE org_id=? AND checked_in=1', a.orgId),
      sharing: c('SELECT COUNT(*) n FROM shares s JOIN personnel p ON p.pid=s.pid WHERE p.org_id=? AND s.expires_at>?', a.orgId, t),
      openIncidents: c('SELECT COUNT(*) n FROM incidents WHERE org_id=? AND status="open"', a.orgId),
      activeSos: c('SELECT COUNT(*) n FROM sos WHERE org_id=? AND status IN ("active","acknowledged")', a.orgId),
      units: c('SELECT COUNT(*) n FROM groups WHERE org_id=? AND kind="unit"', a.orgId),
      // Traffic figures are counts only. Content is not available to the relay.
      queuedEnvelopes: c('SELECT COUNT(*) n FROM envelopes e JOIN devices d ON d.id=e.to_device JOIN personnel p ON p.pid=d.pid WHERE p.org_id=?', a.orgId),
      relayedLast24h: c('SELECT COUNT(*) n FROM seen_msgs m JOIN devices d ON d.id=m.from_device JOIN personnel p ON p.pid=d.pid WHERE p.org_id=? AND m.ts>?', a.orgId, t - 86400_000),
      uptimeSec: Math.round((t - ctx.startedAt) / 1000),
    };
  });

  // ---- Organisation, policy, admins ------------------------------------------------------
  r.put('/admin/api/org/policy', (req) => {
    const a = act(req, 'policy');
    const cur = policyFor(ctx, a.orgId) as any;
    const next: any = { ...cur };
    for (const [k, v] of Object.entries(req.body ?? {})) {
      if (!(k in DEFAULT_POLICY)) throw bad('unknown_policy_key', k);
      if (typeof v !== typeof (DEFAULT_POLICY as any)[k]) throw bad('invalid_field', k);
      if (typeof v === 'number' && (!Number.isFinite(v) || v < 0 || v > 1e9)) throw bad('invalid_field', k);
      next[k] = v;
    }
    if (next.sessionTtlSec < 300 || next.sessionTtlSec > 86400) throw bad('invalid_field', 'sessionTtlSec');
    if (next.minShareIntervalSec < 1) throw bad('invalid_field', 'minShareIntervalSec');
    if (next.sosEscalationSec < 10) throw bad('invalid_field', 'sosEscalationSec');
    run(ctx.db, 'UPDATE orgs SET policy=? WHERE id=?', JSON.stringify(next), a.orgId);
    const changed = Object.keys(next).filter((k) => next[k] !== cur[k]);
    audit(ctx, a.orgId, 'admin', a.username, 'policy.updated', null, { changed });
    pushOrgDevices(ctx, a.orgId, { t: 'event', kind: 'policy', policy: next });
    return { policy: next };
  });

  r.get('/admin/api/admins', (req) => {
    const a = view(req, 'admins');
    return { admins: all(ctx.db, 'SELECT id, username, display, role, created_at, disabled, locked_until FROM admins WHERE org_id=? ORDER BY created_at', a.orgId), roles: ROLE_PERMS };
  });
  r.post('/admin/api/admins', (req) => {
    const a = act(req, 'admins');
    const username = str(req.body.username, 'username', 40, 3).toLowerCase();
    if (!/^[a-z0-9._-]+$/.test(username)) throw bad('invalid_field', 'username');
    const role = oneOf(req.body.role, 'role', ADMIN_ROLES as any);
    const password = str(req.body.password, 'password', 200, 12);
    if (one(ctx.db, 'SELECT 1 FROM admins WHERE username=?', username)) throw new HttpError(409, 'username_taken');
    run(ctx.db, 'INSERT INTO admins (id,org_id,username,display,pw_hash,role,created_at) VALUES (?,?,?,?,?,?,?)',
      randomId(6), a.orgId, username, str(req.body.display ?? username, 'display', 60), hashPassword(password), role, now());
    audit(ctx, a.orgId, 'admin', a.username, 'admin.created', username, { role });
    return { ok: true };
  });
  r.post('/admin/api/admins/:id/disable', (req) => {
    const a = act(req, 'admins');
    if (req.params.id === a.id) throw bad('cannot_disable_self');
    const target = one<any>(ctx.db, 'SELECT username FROM admins WHERE id=? AND org_id=?', req.params.id, a.orgId);
    if (!target) throw notFound();
    run(ctx.db, 'UPDATE admins SET disabled=1 WHERE id=?', req.params.id);
    run(ctx.db, 'DELETE FROM admin_sessions WHERE admin_id=?', req.params.id);
    audit(ctx, a.orgId, 'admin', a.username, 'admin.disabled', target.username, {});
    return { ok: true };
  });

  // ---- Personnel -------------------------------------------------------------------------
  r.get('/admin/api/personnel', (req) => {
    const a = view(req);
    const rows = all<any>(ctx.db, 'SELECT * FROM personnel WHERE org_id=? ORDER BY callsign', a.orgId);
    const t = now();
    return {
      personnel: rows.map((p) => {
        const d = one<any>(ctx.db, 'SELECT id, model, os, platform, enrolled_at, last_seen, attest, posture FROM devices WHERE pid=? AND revoked_at IS NULL ORDER BY enrolled_at DESC LIMIT 1', p.pid);
        return {
          ...p, simulated: !!p.simulated,
          units: all(ctx.db, 'SELECT g.id, g.name, gm.role FROM group_members gm JOIN groups g ON g.id=gm.group_id WHERE gm.pid=? AND g.kind="unit"', p.pid),
          device: d ? { id: d.id, model: d.model, os: d.os, platform: d.platform, enrolledAt: d.enrolled_at, lastSeen: d.last_seen, online: (ctx.sockets.get(d.id)?.size ?? 0) > 0 } : null,
          sharing: !!one(ctx.db, 'SELECT 1 FROM shares WHERE pid=? AND expires_at>?', p.pid, t),
          pendingToken: !!one(ctx.db, 'SELECT 1 FROM enrol_tokens WHERE pid=? AND used_at IS NULL AND expires_at>?', p.pid, t),
        };
      }),
    };
  });

  r.post('/admin/api/personnel', (req) => {
    const a = act(req, 'personnel');
    const name = str(req.body.name, 'name', 80).trim();
    const callsign = str(req.body.callsign, 'callsign', 24).trim().toUpperCase();
    const role = oneOf(req.body.role ?? 'member', 'role', ['member', 'team_lead', 'commander'] as const);
    const title = optStr(req.body.title, 'title', 60) ?? '';
    let pid = newPid();
    while (one(ctx.db, 'SELECT 1 FROM personnel WHERE pid=?', pid)) pid = newPid();
    run(ctx.db, 'INSERT INTO personnel (pid,org_id,name,callsign,role,title,created_at,simulated) VALUES (?,?,?,?,?,?,?,?)',
      pid, a.orgId, name, callsign, role, title, now(), req.body.simulated === true ? 1 : 0);
    audit(ctx, a.orgId, 'admin', a.username, 'personnel.created', pid, { callsign, role });
    return { pid };
  });

  r.put('/admin/api/personnel/:pid', (req) => {
    const a = act(req, 'personnel');
    const p = personRow(a.orgId, req.params.pid);
    const role = req.body.role === undefined ? p.role : oneOf(req.body.role, 'role', ['member', 'team_lead', 'commander'] as const);
    const title = req.body.title === undefined ? p.title : (optStr(req.body.title, 'title', 60) ?? '');
    const status = req.body.status === undefined ? p.status : oneOf(req.body.status, 'status', ['active', 'suspended'] as const);
    run(ctx.db, 'UPDATE personnel SET role=?, title=?, status=? WHERE pid=?', role, title, status, p.pid);
    if (status === 'suspended' && p.status !== 'suspended') {
      for (const d of activeDevices(ctx, p.pid)) {
        run(ctx.db, 'UPDATE sessions SET revoked_at=? WHERE device_id=? AND revoked_at IS NULL', now(), d);
        for (const ws of ctx.sockets.get(d) ?? []) { try { ws.close(4003, 'suspended'); } catch { /* ignore */ } }
      }
    }
    audit(ctx, a.orgId, 'admin', a.username, 'personnel.updated', p.pid, { role, status });
    return { ok: true };
  });

  r.post('/admin/api/personnel/:pid/enrol-token', (req) => {
    const a = act(req, 'personnel');
    const p = personRow(a.orgId, req.params.pid);
    if (p.status !== 'active') throw bad('personnel_inactive');
    const pol = policyFor(ctx, a.orgId);
    const token = randomToken(24);
    const exp = now() + pol.enrolTokenTtlSec * 1000;
    // One live token per person: issuing a new one cancels the previous.
    run(ctx.db, 'DELETE FROM enrol_tokens WHERE pid=? AND used_at IS NULL', p.pid);
    run(ctx.db, 'INSERT INTO enrol_tokens (token_hash,pid,created_by,created_at,expires_at) VALUES (?,?,?,?,?)', sha256hex(token), p.pid, a.username, now(), exp);
    const hasDevice = activeDevices(ctx, p.pid).length > 0;
    audit(ctx, a.orgId, 'admin', a.username, hasDevice ? 'device.recovery_token_issued' : 'device.enrol_token_issued', p.pid, {});
    const i = info();
    const uri = `sentinel://enrol?u=${encodeURIComponent(i.lanUrl)}&ca=${i.caSha256}&t=${token}`;
    // The token is returned once and stored only as a hash.
    return { token, uri, expiresAt: exp, replacesExistingDevice: hasDevice };
  });

  // ---- Groups, units and channels ----------------------------------------------------------
  r.get('/admin/api/groups', (req) => {
    const a = view(req);
    const gs = all<any>(ctx.db, 'SELECT * FROM groups WHERE org_id=? ORDER BY kind DESC, name', a.orgId);
    return {
      groups: gs.map((g) => ({
        ...g,
        members: all(ctx.db, 'SELECT gm.pid, gm.role, p.name, p.callsign FROM group_members gm JOIN personnel p ON p.pid=gm.pid WHERE gm.group_id=? ORDER BY p.callsign', g.id),
      })),
    };
  });
  r.post('/admin/api/groups', (req) => {
    const a = act(req, 'groups');
    const name = str(req.body.name, 'name', 60).trim();
    const kind = oneOf(req.body.kind, 'kind', ['unit', 'channel', 'group'] as const);
    const id = randomId(10);
    run(ctx.db, 'INSERT INTO groups (id,org_id,name,kind,managed,created_by,created_at) VALUES (?,?,?,?,1,?,?)', id, a.orgId, name, kind, `admin:${a.username}`, now());
    audit(ctx, a.orgId, 'admin', a.username, 'group.created', id, { name, kind });
    return { id };
  });
  r.post('/admin/api/groups/:id/members', (req) => {
    const a = act(req, 'groups');
    const g = one<any>(ctx.db, 'SELECT * FROM groups WHERE id=? AND org_id=?', req.params.id, a.orgId);
    if (!g) throw notFound();
    // Command manages its own units and channels. Private groups created by personnel
    // are outside administrative reach: nobody can be inserted into them from here.
    if (!g.managed) throw forbidden('private_group');
    const add: { pid: string; role: string }[] = (Array.isArray(req.body.add) ? req.body.add : []).slice(0, 200).map((m: any) => ({
      pid: personRow(a.orgId, m?.pid).pid, role: oneOf(m?.role ?? 'member', 'role', ['member', 'poster', 'owner'] as const),
    }));
    const remove: string[] = (Array.isArray(req.body.remove) ? req.body.remove : []).slice(0, 200).map((m: unknown) => personRow(a.orgId, m).pid);
    const t = now();
    tx(ctx.db, () => {
      for (const m of add) run(ctx.db, 'INSERT INTO group_members (group_id,pid,role,added_at) VALUES (?,?,?,?) ON CONFLICT(group_id,pid) DO UPDATE SET role=excluded.role', g.id, m.pid, m.role, t);
      for (const m of remove) run(ctx.db, 'DELETE FROM group_members WHERE group_id=? AND pid=?', g.id, m);
    });
    audit(ctx, a.orgId, 'admin', a.username, 'group.members_changed', g.id, { name: g.name, added: add.map((m) => m.pid), removed: remove });
    // Every member's client is told, shows the change in the conversation, and rotates its sender key.
    bumpGroup(ctx, g.id, remove);
    return { ok: true };
  });
  r.del('/admin/api/groups/:id', (req) => {
    const a = act(req, 'groups');
    const g = one<any>(ctx.db, 'SELECT * FROM groups WHERE id=? AND org_id=?', req.params.id, a.orgId);
    if (!g) throw notFound();
    if (!g.managed) throw forbidden('private_group');
    const members = all<{ pid: string }>(ctx.db, 'SELECT pid FROM group_members WHERE group_id=?', g.id).map((m) => m.pid);
    run(ctx.db, 'DELETE FROM groups WHERE id=?', g.id);
    for (const pid of members) pushPid(ctx, pid, { t: 'event', kind: 'group_changed', id: g.id });
    audit(ctx, a.orgId, 'admin', a.username, 'group.deleted', g.id, { name: g.name });
    return { ok: true };
  });

  // ---- Devices -----------------------------------------------------------------------------
  r.get('/admin/api/devices', (req) => {
    const a = view(req);
    const pol = policyFor(ctx, a.orgId);
    const rows = all<any>(ctx.db,
      `SELECT d.*, p.name, p.callsign, p.simulated FROM devices d JOIN personnel p ON p.pid=d.pid WHERE p.org_id=? ORDER BY d.enrolled_at DESC`, a.orgId);
    return {
      devices: rows.map((d) => {
        const posture = d.posture ? JSON.parse(d.posture) : null;
        return {
          id: d.id, pid: d.pid, name: d.name, callsign: d.callsign, simulated: !!d.simulated, model: d.model, os: d.os, sdk: d.sdk,
          patch: d.patch, platform: d.platform, enrolledAt: d.enrolled_at, revokedAt: d.revoked_at, revokedReason: d.revoked_reason,
          lastSeen: d.last_seen, lastIp: d.last_ip, online: (ctx.sockets.get(d.id)?.size ?? 0) > 0,
          attestation: d.attest ? JSON.parse(d.attest) : null, posture, postureAt: d.posture_at,
          verdict: posture ? evaluatePosture(posture, pol) : null,
          identityFingerprint: sha256hex(d.identity_key).slice(0, 16),
          sessions: one<{ n: number }>(ctx.db, 'SELECT COUNT(*) n FROM sessions WHERE device_id=? AND revoked_at IS NULL AND expires_at>?', d.id, now())!.n,
          preKeys: one<{ n: number }>(ctx.db, 'SELECT COUNT(*) n FROM prekeys WHERE device_id=?', d.id)!.n,
        };
      }),
    };
  });
  r.post('/admin/api/devices/:id/revoke', (req) => {
    const a = act(req, 'devices');
    const d = one<any>(ctx.db, 'SELECT d.id, d.pid FROM devices d JOIN personnel p ON p.pid=d.pid WHERE d.id=? AND p.org_id=?', req.params.id, a.orgId);
    if (!d) throw notFound();
    const reason = optStr(req.body.reason, 'reason', 120) ?? 'revoked_by_command';
    revokeDevice(ctx, d.id, reason);
    audit(ctx, a.orgId, 'admin', a.username, 'device.revoked', d.id, { pid: d.pid, reason });
    adminEvent(ctx, a.orgId, 'device', { id: d.id, pid: d.pid, event: 'revoked' });
    return { ok: true };
  });
  r.post('/admin/api/devices/:id/end-sessions', (req) => {
    const a = act(req, 'devices');
    const d = one<any>(ctx.db, 'SELECT d.id, d.pid FROM devices d JOIN personnel p ON p.pid=d.pid WHERE d.id=? AND p.org_id=?', req.params.id, a.orgId);
    if (!d) throw notFound();
    run(ctx.db, 'UPDATE sessions SET revoked_at=? WHERE device_id=? AND revoked_at IS NULL', now(), d.id);
    for (const ws of ctx.sockets.get(d.id) ?? []) { try { ws.close(4001, 'session_ended'); } catch { /* ignore */ } }
    audit(ctx, a.orgId, 'admin', a.username, 'device.sessions_ended', d.id, { pid: d.pid });
    return { ok: true };
  });
  r.get('/admin/api/access', (req) => {
    const a = view(req, 'devices');
    const pid = normPid(req.query.get('pid'));
    const rows = pid
      ? all(ctx.db, 'SELECT l.* FROM access_log l JOIN personnel p ON p.pid=l.pid WHERE p.org_id=? AND l.pid=? ORDER BY l.ts DESC LIMIT 200', a.orgId, pid)
      : all(ctx.db, 'SELECT l.*, p.callsign FROM access_log l JOIN personnel p ON p.pid=l.pid WHERE p.org_id=? ORDER BY l.ts DESC LIMIT 200', a.orgId);
    return { access: rows };
  });

  // ---- Incidents and SOS ---------------------------------------------------------------------
  r.get('/admin/api/incidents', (req) => {
    const a = view(req);
    return {
      incidents: all<any>(ctx.db,
        `SELECT i.*, p.callsign, p.name FROM incidents i LEFT JOIN personnel p ON p.pid=i.pid WHERE i.org_id=? ORDER BY i.ts DESC LIMIT 300`, a.orgId)
        .map((i) => ({ ...i, detail: JSON.parse(i.detail), simulated: !!i.simulated })),
    };
  });
  r.post('/admin/api/incidents/:id/:action', (req) => {
    const a = act(req, 'incidents');
    const action = oneOf(req.params.action, 'action', ['ack', 'resolve'] as const);
    const i = one<any>(ctx.db, 'SELECT * FROM incidents WHERE id=? AND org_id=?', req.params.id, a.orgId);
    if (!i) throw notFound();
    run(ctx.db, 'UPDATE incidents SET status=?, ack_by=?, ack_at=? WHERE id=?', action === 'ack' ? 'acknowledged' : 'resolved', a.username, now(), i.id);
    audit(ctx, a.orgId, 'admin', a.username, `incident.${action}`, i.id, { kind: i.kind });
    return { ok: true };
  });
  r.get('/admin/api/sos', (req) => {
    const a = view(req);
    return {
      sos: all<any>(ctx.db, 'SELECT s.*, p.name, p.callsign FROM sos s JOIN personnel p ON p.pid=s.pid WHERE s.org_id=? ORDER BY s.started_at DESC LIMIT 100', a.orgId)
        .map((s) => {
          const last = one<any>(ctx.db, 'SELECT lat, lon, ts FROM locations WHERE pid=? ORDER BY ts DESC LIMIT 1', s.pid);
          return { ...s, simulated: !!s.simulated, lastLat: last?.lat ?? s.lat, lastLon: last?.lon ?? s.lon, lastTs: last?.ts ?? s.started_at };
        }),
    };
  });
  r.post('/admin/api/sos/:id/:action', (req) => {
    const a = act(req, 'sos');
    const action = oneOf(req.params.action, 'action', ['ack', 'resolve'] as const);
    const s = one<any>(ctx.db, 'SELECT * FROM sos WHERE id=? AND org_id=?', req.params.id, a.orgId);
    if (!s) throw notFound();
    const t = now();
    if (action === 'ack' && s.status === 'active') {
      run(ctx.db, 'UPDATE sos SET status="acknowledged", ack_by=?, ack_at=? WHERE id=?', a.username, t, s.id);
      // The person is told help is coming, except under duress, where the device must stay quiet.
      if (s.kind !== 'duress') pushPid(ctx, s.pid, { t: 'event', kind: 'sos_ack', id: s.id, by: a.display, ts: t });
    } else if (action === 'resolve' && s.status !== 'resolved') {
      run(ctx.db, 'UPDATE sos SET status="resolved", resolved_at=?, note=? WHERE id=?', t, optStr(req.body.note, 'note', 300), s.id);
      run(ctx.db, 'DELETE FROM shares WHERE pid=? AND reason="sos"', s.pid);
      if (s.kind !== 'duress') pushPid(ctx, s.pid, { t: 'event', kind: 'sos_resolved', id: s.id, ts: t });
    } else {
      return { ok: true };
    }
    audit(ctx, a.orgId, 'admin', a.username, `sos.${action}`, s.id, { pid: s.pid });
    const status = action === 'ack' ? 'acknowledged' : 'resolved';
    adminEvent(ctx, a.orgId, 'sos', { id: s.id, pid: s.pid, status, by: a.username, ts: t });
    notifySos(ctx, s.id, s.level);
    return { ok: true };
  });

  // ---- Map ---------------------------------------------------------------------------------
  r.get('/admin/api/map', (req) => {
    const a = view(req);
    const t = now();
    const people = all<any>(ctx.db, 'SELECT pid, name, callsign, role, availability, checked_in, simulated FROM personnel WHERE org_id=? AND status="active"', a.orgId);
    const out: any[] = [];
    for (const p of people) {
      const l = one<any>(ctx.db, 'SELECT lat, lon, acc, spd, hdg, ts, simulated, sos FROM locations WHERE pid=? ORDER BY ts DESC LIMIT 1', p.pid);
      if (!l) continue;
      const share = one<any>(ctx.db, 'SELECT expires_at, interval_sec, reason FROM shares WHERE pid=? AND expires_at>?', p.pid, t);
      out.push({ ...p, ...l, simulated: !!l.simulated || !!p.simulated, live: !!share, share: share ?? null, sos: share?.reason === 'sos' });
    }
    return { locations: out, geofences: all(ctx.db, 'SELECT * FROM geofences WHERE org_id=?', a.orgId) };
  });
  r.get('/admin/api/track/:pid', (req) => {
    const a = view(req);
    const p = personRow(a.orgId, req.params.pid);
    const hours = Math.min(Number(req.query.get('hours') ?? 6) || 6, 72);
    return { pid: p.pid, points: all(ctx.db, 'SELECT lat, lon, ts, simulated, sos FROM locations WHERE pid=? AND ts>=? ORDER BY ts ASC LIMIT 10000', p.pid, now() - hours * 3600_000) };
  });
  r.post('/admin/api/geofences', (req) => {
    const a = act(req, 'geofences');
    const id = randomId(6);
    const name = str(req.body.name, 'name', 60);
    const kind = oneOf(req.body.kind, 'kind', ['safe', 'restricted', 'checkpoint'] as const);
    run(ctx.db, 'INSERT INTO geofences (id,org_id,name,lat,lon,radius_m,kind,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?)',
      id, a.orgId, name, num(req.body.lat, 'lat', -90, 90), num(req.body.lon, 'lon', -180, 180), num(req.body.radiusM, 'radiusM', 10, 100000), kind, a.username, now());
    audit(ctx, a.orgId, 'admin', a.username, 'geofence.created', id, { name, kind });
    return { id };
  });
  r.del('/admin/api/geofences/:id', (req) => {
    const a = act(req, 'geofences');
    const n = run(ctx.db, 'DELETE FROM geofences WHERE id=? AND org_id=?', req.params.id, a.orgId).changes;
    if (!n) throw notFound();
    audit(ctx, a.orgId, 'admin', a.username, 'geofence.deleted', req.params.id, {});
    return { ok: true };
  });

  // ---- Announcements ---------------------------------------------------------------------------
  r.get('/admin/api/announcements', (req) => {
    const a = view(req);
    return { announcements: all(ctx.db, 'SELECT * FROM announcements WHERE org_id=? ORDER BY ts DESC LIMIT 100', a.orgId) };
  });
  r.post('/admin/api/announcements', (req) => {
    const a = act(req, 'announce');
    const id = randomId(8);
    const title = str(req.body.title, 'title', 120);
    const body = str(req.body.body, 'body', 2000);
    const priority = oneOf(req.body.priority ?? 'routine', 'priority', ['routine', 'priority', 'immediate', 'flash'] as const);
    const ts = now();
    run(ctx.db, 'INSERT INTO announcements (id,org_id,title,body,priority,created_by,ts) VALUES (?,?,?,?,?,?,?)', id, a.orgId, title, body, priority, a.username, ts);
    audit(ctx, a.orgId, 'admin', a.username, 'announcement.published', id, { priority });
    // Announcements are organisational broadcasts from command. They are protected in
    // transit by TLS but are not end-to-end encrypted, and clients label them as such.
    pushOrgDevices(ctx, a.orgId, { t: 'event', kind: 'announcement', id, title, body, priority, ts });
    return { id };
  });

  // ---- Audit -----------------------------------------------------------------------------------
  r.get('/admin/api/audit', (req) => {
    const a = view(req, 'audit');
    const before = Number(req.query.get('before') ?? 0) || Number.MAX_SAFE_INTEGER;
    return {
      entries: all<any>(ctx.db, 'SELECT seq, ts, actor_type, actor, action, target, detail, hash FROM audit WHERE org_id=? AND seq<? ORDER BY seq DESC LIMIT 200', a.orgId, before)
        .map((e) => ({ ...e, detail: JSON.parse(e.detail) })),
    };
  });
  r.get('/admin/api/audit/verify', (req) => {
    const a = view(req, 'audit');
    return verifyAuditChain(ctx, a.orgId);
  });

  // ---- Security scorecard (produced by the red team suite) ----------------------------------------
  const scorecardPath = join(repoRoot, 'redteam', 'out', 'scorecard.json');
  let running: { startedAt: number } | null = null;
  r.get('/admin/api/security/scorecard', (req) => {
    view(req);
    if (!existsSync(scorecardPath)) return { available: false, running: !!running };
    return { available: true, running: !!running, ...JSON.parse(readFileSync(scorecardPath, 'utf8')) };
  });
  r.post('/admin/api/security/run', (req) => {
    const a = act(req, 'security');
    if (running) throw new HttpError(409, 'already_running');
    const runner = join(repoRoot, 'redteam', 'run.ts');
    if (!existsSync(runner)) throw new HttpError(501, 'redteam_suite_not_installed');
    running = { startedAt: now() };
    audit(ctx, a.orgId, 'admin', a.username, 'security.redteam_run_started', null, {});
    const child = spawn(process.execPath, [runner, '--live', '--isolated'], { cwd: join(repoRoot, 'redteam'), env: { ...process.env, SENTINEL_STREAM: '1' } });
    let buf = '';
    child.stdout.on('data', (c: Buffer) => {
      buf += c.toString('utf8');
      let i: number;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i);
        buf = buf.slice(i + 1);
        if (line.startsWith('@@')) {
          try { adminEvent(ctx, a.orgId, 'redteam', JSON.parse(line.slice(2))); } catch { /* not json */ }
        }
      }
    });
    child.on('close', (code) => {
      running = null;
      adminEvent(ctx, a.orgId, 'redteam', { type: 'done', code });
      log('redteam_run_finished', { code });
    });
    return { ok: true };
  });

  // ---- Demonstration control ----------------------------------------------------------------------
  r.get('/admin/api/demo/state', (req) => {
    view(req);
    return { controllers: ctx.simControl.size, state: demoState };
  });
  r.post('/admin/api/demo/:cmd', (req) => {
    const a = act(req, 'demo');
    const cmd = str(req.params.cmd, 'cmd', 40);
    if (!/^[a-z_]+$/.test(cmd)) throw bad('invalid_field', 'cmd');
    if (ctx.simControl.size === 0) throw new HttpError(409, 'simulator_not_running');
    audit(ctx, a.orgId, 'admin', a.username, 'demo.command', cmd, {});
    const msg = JSON.stringify({ cmd, args: req.body ?? {}, orgId: a.orgId });
    for (const ws of ctx.simControl) { try { ws.send(msg); } catch { /* ignore */ } }
    return { ok: true };
  });

  return r;
}

export const demoState: Record<string, unknown> = {};

// Used to equalise login timing for unknown usernames.
const DUMMY_HASH = hashPassword('sentinel-dummy-password');

export function caFingerprint(dataDir: string): string {
  const pem = readFileSync(join(dataDir, 'pki', 'ca.pem'), 'utf8');
  return sha256hex(new X509Certificate(pem).raw);
}
