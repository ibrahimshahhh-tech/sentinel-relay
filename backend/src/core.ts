// Shared server context plus the cross-cutting services: hash-chained audit log,
// security incidents, device push fan-out and anomaly detection.
import type { WebSocket } from 'ws';
import type { ServerResponse } from 'node:http';
import { type DB, one, all, run, getPolicy } from './db.ts';
import { now, randomId, sha256hex, RateLimiter, log } from './util.ts';

export interface Ctx {
  db: DB;
  dataDir: string;
  limiter: RateLimiter;
  sockets: Map<string, Set<WebSocket>>; // deviceId -> live sockets
  adminStreams: Set<{ res: ServerResponse; orgId: string }>;
  simControl: Set<WebSocket>;
  startedAt: number;
  demoSecret: string;
}

export function audit(
  ctx: Ctx, orgId: string, actorType: 'admin' | 'device' | 'system', actor: string, action: string,
  target: string | null, detail: Record<string, unknown> = {},
): void {
  const prev = one<{ hash: string }>(ctx.db, 'SELECT hash FROM audit WHERE org_id=? ORDER BY seq DESC LIMIT 1', orgId);
  const prevHash = prev?.hash ?? '0'.repeat(64);
  const ts = now();
  const d = JSON.stringify(detail);
  const hash = sha256hex([prevHash, orgId, ts, actorType, actor, action, target ?? '', d].join('\n'));
  const ins = run(ctx.db, 'INSERT INTO audit (org_id,ts,actor_type,actor,action,target,detail,prev_hash,hash) VALUES (?,?,?,?,?,?,?,?,?)',
    orgId, ts, actorType, actor, action, target, d, prevHash, hash);
  // Head anchor: where the chain must end. Without it, deleting the newest entries leaves a
  // chain that still verifies. (Someone who can also rewrite this row can still truncate;
  // the dashboard shows the head so it can be noted outside the relay.)
  run(ctx.db, 'INSERT OR REPLACE INTO meta (k,v) VALUES (?,?)', `audit_head:${orgId}`, `${Number(ins.lastInsertRowid)}|${hash}`);
  adminEvent(ctx, orgId, 'audit', { action, actor, actorType, target, ts });
}

export function verifyAuditChain(ctx: Ctx, orgId: string): { ok: boolean; entries: number; brokenAt: number | null; reason?: string; head?: { seq: number; hash: string } | null } {
  const rows = all<any>(ctx.db, 'SELECT * FROM audit WHERE org_id=? ORDER BY seq ASC', orgId);
  let prev = '0'.repeat(64);
  for (const r of rows) {
    const h = sha256hex([prev, r.org_id, r.ts, r.actor_type, r.actor, r.action, r.target ?? '', r.detail].join('\n'));
    if (r.prev_hash !== prev || r.hash !== h) return { ok: false, entries: rows.length, brokenAt: r.seq, reason: 'hash_mismatch' };
    prev = r.hash;
  }
  const anchor = one<{ v: string }>(ctx.db, 'SELECT v FROM meta WHERE k=?', `audit_head:${orgId}`)?.v;
  if (anchor) {
    const [seqS, hash] = anchor.split('|');
    const seq = Number(seqS);
    const at = rows.find((r) => r.seq === seq);
    // The anchored entry must still be there with the same hash. Entries after it are allowed
    // (a crash between the insert and the anchor update) and are covered by the chain check.
    if (!at || at.hash !== hash) return { ok: false, entries: rows.length, brokenAt: seq, reason: 'truncated_or_rewritten_head' };
  }
  const last = rows[rows.length - 1];
  return { ok: true, entries: rows.length, brokenAt: null, head: last ? { seq: last.seq, hash: last.hash } : null };
}

export function incident(
  ctx: Ctx, orgId: string, kind: string, severity: 'low' | 'medium' | 'high' | 'critical',
  pid: string | null, deviceId: string | null, detail: Record<string, unknown>, opts: { dedupeMs?: number; simulated?: boolean } = {},
): string | null {
  if (opts.dedupeMs) {
    const recent = one(ctx.db,
      'SELECT id FROM incidents WHERE org_id=? AND kind=? AND IFNULL(pid,"")=? AND IFNULL(device_id,"")=? AND ts>? AND status="open"',
      orgId, kind, pid ?? '', deviceId ?? '', now() - opts.dedupeMs);
    if (recent) return null;
  }
  // Anything about a simulated person is simulated, whether or not the caller said so.
  if (pid && !opts.simulated && one<{ simulated: number }>(ctx.db, 'SELECT simulated FROM personnel WHERE pid=?', pid)?.simulated) opts = { ...opts, simulated: true };
  const id = randomId(8);
  const ts = now();
  run(ctx.db, 'INSERT INTO incidents (id,org_id,kind,severity,pid,device_id,detail,ts,simulated) VALUES (?,?,?,?,?,?,?,?,?)',
    id, orgId, kind, severity, pid, deviceId, JSON.stringify(detail), ts, opts.simulated ? 1 : 0);
  adminEvent(ctx, orgId, 'incident', { id, kind, severity, pid, deviceId, detail, ts, simulated: !!opts.simulated });
  log('incident', { kind, severity, pid, device: deviceId });
  return id;
}

export function adminEvent(ctx: Ctx, orgId: string, type: string, data: unknown): void {
  const payload = `event: ${type}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const s of ctx.adminStreams) {
    if (s.orgId === orgId) {
      try { s.res.write(payload); } catch { /* stream closed */ }
    }
  }
}

export function activeDevices(ctx: Ctx, pid: string): string[] {
  return all<{ id: string }>(ctx.db, 'SELECT id FROM devices WHERE pid=? AND revoked_at IS NULL', pid).map((r) => r.id);
}

export function pushDevice(ctx: Ctx, deviceId: string, msg: unknown): boolean {
  const set = ctx.sockets.get(deviceId);
  if (!set || set.size === 0) return false;
  const s = JSON.stringify(msg);
  for (const ws of set) {
    try { ws.send(s); } catch { /* ignore */ }
  }
  return true;
}

export function pushPid(ctx: Ctx, pid: string, msg: unknown): void {
  for (const d of activeDevices(ctx, pid)) pushDevice(ctx, d, msg);
}

export function pushOrgDevices(ctx: Ctx, orgId: string, msg: unknown, filter?: (pid: string) => boolean): void {
  const rows = all<{ id: string; pid: string }>(ctx.db,
    'SELECT d.id, d.pid FROM devices d JOIN personnel p ON p.pid=d.pid WHERE p.org_id=? AND d.revoked_at IS NULL', orgId);
  for (const r of rows) if (!filter || filter(r.pid)) pushDevice(ctx, r.id, msg);
}

export function accessLog(ctx: Ctx, deviceId: string | null, pid: string | null, ip: string, event: string, detail = ''): void {
  run(ctx.db, 'INSERT INTO access_log (device_id,pid,ts,ip,event,detail) VALUES (?,?,?,?,?,?)', deviceId, pid, now(), ip, event, detail);
}

// Revoke a device: kill sessions, drop queued ciphertext, close sockets, tell the device to wipe.
// Close live sockets opened with particular sessions. Each socket carries the hash of the
// session token it authenticated with (set in server.ts), so ending a session ends its
// stream too, instead of waiting for the socket to send a frame.
export function closeSessionSockets(ctx: Ctx, deviceId: string, match: (tokenHash: string) => boolean, code: number, reason: string): number {
  const set = ctx.sockets.get(deviceId);
  if (!set) return 0;
  let n = 0;
  for (const ws of [...set]) {
    if (!match((ws as any).sentinelTokenHash ?? '')) continue;
    try { ws.send(JSON.stringify({ t: 'event', kind: 'session_ended', reason })); ws.close(code, reason); } catch { /* ignore */ }
    set.delete(ws);
    n++;
  }
  if (set.size === 0) ctx.sockets.delete(deviceId);
  return n;
}

export function revokeDevice(ctx: Ctx, deviceId: string, reason: string): void {
  const t = now();
  run(ctx.db, 'UPDATE devices SET revoked_at=?, revoked_reason=? WHERE id=? AND revoked_at IS NULL', t, reason, deviceId);
  run(ctx.db, 'UPDATE sessions SET revoked_at=? WHERE device_id=? AND revoked_at IS NULL', t, deviceId);
  run(ctx.db, 'DELETE FROM envelopes WHERE to_device=?', deviceId);
  run(ctx.db, 'DELETE FROM prekeys WHERE device_id=?', deviceId);
  run(ctx.db, 'DELETE FROM kyber_prekeys WHERE device_id=?', deviceId);
  const set = ctx.sockets.get(deviceId);
  if (set) {
    for (const ws of set) {
      try { ws.send(JSON.stringify({ t: 'event', kind: 'revoked', reason })); ws.close(4003, 'revoked'); } catch { /* ignore */ }
    }
    ctx.sockets.delete(deviceId);
  }
}

export function isCommander(role: string): boolean {
  return role === 'commander';
}

export function sharesGroup(ctx: Ctx, a: string, b: string): boolean {
  return !!one(ctx.db,
    'SELECT 1 FROM group_members x JOIN group_members y ON x.group_id=y.group_id WHERE x.pid=? AND y.pid=? LIMIT 1', a, b);
}

export function contactState(ctx: Ctx, a: string, b: string): string | null {
  const [x, y] = a < b ? [a, b] : [b, a];
  return one<{ state: string }>(ctx.db, 'SELECT state FROM contacts WHERE a=? AND b=?', x, y)?.state ?? null;
}

export function canCommunicate(ctx: Ctx, a: string, b: string): boolean {
  if (a === b) return false;
  return contactState(ctx, a, b) === 'accepted' || sharesGroup(ctx, a, b);
}

export function policyFor(ctx: Ctx, orgId: string) {
  return getPolicy(ctx.db, orgId);
}

// Periodic housekeeping: expired challenges, sessions, envelopes, blobs metadata, old locations.
export function sweep(ctx: Ctx): void {
  const t = now();
  run(ctx.db, 'DELETE FROM challenges WHERE expires_at<?', t);
  run(ctx.db, 'DELETE FROM sessions WHERE expires_at<?', t - 86400_000);
  run(ctx.db, 'DELETE FROM envelopes WHERE expires_at<?', t);
  run(ctx.db, 'DELETE FROM seen_msgs WHERE ts<?', t - 7 * 86400_000);
  run(ctx.db, 'DELETE FROM enrol_tokens WHERE expires_at<? AND used_at IS NULL', t - 86400_000);
  run(ctx.db, 'DELETE FROM shares WHERE expires_at<?', t);
  for (const o of all<{ id: string }>(ctx.db, 'SELECT id FROM orgs')) {
    const p = getPolicy(ctx.db, o.id);
    run(ctx.db, 'DELETE FROM locations WHERE ts<? AND pid IN (SELECT pid FROM personnel WHERE org_id=?)',
      t - p.locationRetentionHours * 3600_000, o.id);
  }
  ctx.limiter.sweep();
}
