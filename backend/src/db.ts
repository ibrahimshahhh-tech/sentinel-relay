// Relay database (SQLite via node:sqlite). The relay stores routing state, public
// keys, queued ciphertext and organisational records. It never holds message
// plaintext or private keys. Queued envelopes are deleted on acknowledgement.
import { DatabaseSync } from 'node:sqlite';
import { mkdirSync, chmodSync } from 'node:fs';
import { dirname } from 'node:path';

export type DB = DatabaseSync;

const SCHEMA = `
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS orgs (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at INTEGER NOT NULL, policy TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS admins (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), username TEXT NOT NULL UNIQUE,
  display TEXT NOT NULL, pw_hash TEXT NOT NULL, role TEXT NOT NULL, created_at INTEGER NOT NULL,
  failed INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS admin_sessions (
  id_hash TEXT PRIMARY KEY, admin_id TEXT NOT NULL REFERENCES admins(id), csrf TEXT NOT NULL,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, ip TEXT
);
CREATE TABLE IF NOT EXISTS personnel (
  pid TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), name TEXT NOT NULL, callsign TEXT NOT NULL,
  role TEXT NOT NULL, title TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'active',
  availability TEXT NOT NULL DEFAULT 'offline', checked_in INTEGER NOT NULL DEFAULT 0,
  checked_at INTEGER NOT NULL DEFAULT 0, simulated INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS groups (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id), name TEXT NOT NULL, kind TEXT NOT NULL,
  managed INTEGER NOT NULL DEFAULT 0, created_by TEXT NOT NULL, epoch INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS group_members (
  group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE, pid TEXT NOT NULL REFERENCES personnel(pid),
  role TEXT NOT NULL DEFAULT 'member', added_at INTEGER NOT NULL, PRIMARY KEY (group_id, pid)
);
CREATE TABLE IF NOT EXISTS enrol_tokens (
  token_hash TEXT PRIMARY KEY, pid TEXT NOT NULL REFERENCES personnel(pid), created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER
);
CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY, pid TEXT NOT NULL REFERENCES personnel(pid), auth_pub BLOB NOT NULL,
  identity_key BLOB NOT NULL, registration_id INTEGER NOT NULL, model TEXT, os TEXT, sdk INTEGER, patch TEXT,
  platform TEXT NOT NULL DEFAULT 'android', attest TEXT, posture TEXT, posture_at INTEGER,
  enrolled_at INTEGER NOT NULL, revoked_at INTEGER, revoked_reason TEXT, last_seen INTEGER, last_ip TEXT
);
CREATE INDEX IF NOT EXISTS devices_pid ON devices(pid);
CREATE TABLE IF NOT EXISTS signed_prekeys (
  device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, key_id INTEGER NOT NULL,
  pub BLOB NOT NULL, sig BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS kyber_last_resort (
  device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, key_id INTEGER NOT NULL,
  pub BLOB NOT NULL, sig BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS prekeys (
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE, key_id INTEGER NOT NULL, pub BLOB NOT NULL,
  PRIMARY KEY (device_id, key_id)
);
CREATE TABLE IF NOT EXISTS kyber_prekeys (
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE, key_id INTEGER NOT NULL, pub BLOB NOT NULL,
  sig BLOB NOT NULL, PRIMARY KEY (device_id, key_id)
);
CREATE TABLE IF NOT EXISTS challenges (
  nonce TEXT PRIMARY KEY, device_id TEXT NOT NULL, expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, ip TEXT, revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS sessions_device ON sessions(device_id);
CREATE TABLE IF NOT EXISTS contacts (
  a TEXT NOT NULL, b TEXT NOT NULL, state TEXT NOT NULL, requested_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY (a, b)
);
CREATE TABLE IF NOT EXISTS envelopes (
  id TEXT NOT NULL, to_device TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE, from_pid TEXT NOT NULL,
  group_id TEXT, type INTEGER NOT NULL, body BLOB NOT NULL, ts INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  PRIMARY KEY (to_device, id)
);
CREATE TABLE IF NOT EXISTS seen_msgs (
  from_device TEXT NOT NULL, id TEXT NOT NULL, ts INTEGER NOT NULL, PRIMARY KEY (from_device, id)
);
CREATE TABLE IF NOT EXISTS blobs (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, uploader TEXT NOT NULL, size INTEGER NOT NULL,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS locations (
  id INTEGER PRIMARY KEY AUTOINCREMENT, pid TEXT NOT NULL, lat REAL NOT NULL, lon REAL NOT NULL, acc REAL,
  spd REAL, hdg REAL, ts INTEGER NOT NULL, recv_ts INTEGER NOT NULL, simulated INTEGER NOT NULL DEFAULT 0,
  sos INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS locations_pid_ts ON locations(pid, ts);
CREATE TABLE IF NOT EXISTS shares (
  pid TEXT PRIMARY KEY, started_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, interval_sec INTEGER NOT NULL,
  reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS geofences (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, name TEXT NOT NULL, lat REAL NOT NULL, lon REAL NOT NULL,
  radius_m REAL NOT NULL, kind TEXT NOT NULL, created_by TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS geofence_state (
  geofence_id TEXT NOT NULL REFERENCES geofences(id) ON DELETE CASCADE, pid TEXT NOT NULL, inside INTEGER NOT NULL,
  PRIMARY KEY (geofence_id, pid)
);
CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, kind TEXT NOT NULL, severity TEXT NOT NULL, pid TEXT, device_id TEXT,
  detail TEXT NOT NULL, ts INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'open', ack_by TEXT, ack_at INTEGER,
  simulated INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS incidents_org_ts ON incidents(org_id, ts);
CREATE TABLE IF NOT EXISTS sos (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, pid TEXT NOT NULL, kind TEXT NOT NULL, started_at INTEGER NOT NULL,
  lat REAL, lon REAL, status TEXT NOT NULL DEFAULT 'active', ack_by TEXT, ack_at INTEGER, resolved_at INTEGER,
  level INTEGER NOT NULL DEFAULT 0, next_escalation INTEGER NOT NULL DEFAULT 0, note TEXT,
  simulated INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS emergency_contacts (
  pid TEXT NOT NULL, contact_pid TEXT NOT NULL, ord INTEGER NOT NULL, PRIMARY KEY (pid, contact_pid)
);
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT NOT NULL, ts INTEGER NOT NULL, actor_type TEXT NOT NULL,
  actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT, detail TEXT NOT NULL, prev_hash TEXT NOT NULL,
  hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS announcements (
  id TEXT PRIMARY KEY, org_id TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, priority TEXT NOT NULL,
  created_by TEXT NOT NULL, ts INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS access_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT, pid TEXT, ts INTEGER NOT NULL, ip TEXT, event TEXT NOT NULL,
  detail TEXT
);
CREATE INDEX IF NOT EXISTS access_pid_ts ON access_log(pid, ts);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
`;

export function openDb(path: string): DB {
  if (path !== ':memory:') {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  }
  // SQL text in this codebase is static (all values are bound parameters) and uses
  // double-quoted string literals in a few places, so that dialect option is enabled.
  const db = new DatabaseSync(path, { enableDoubleQuotedStringLiterals: true });
  db.exec(SCHEMA);
  // Safe additive migration for public @username handles.
  const cols = db.prepare('PRAGMA table_info(personnel)').all() as { name: string }[];
  if (!cols.some((c) => c.name === 'username')) {
    db.exec('ALTER TABLE personnel ADD COLUMN username TEXT');
  }
  db.exec('CREATE UNIQUE INDEX IF NOT EXISTS personnel_username ON personnel(lower(username)) WHERE username IS NOT NULL');
  if (path !== ':memory:') {
    try {
      chmodSync(path, 0o600);
    } catch {
      /* best effort */
    }
  }
  return db;
}

export const one = <T = any>(db: DB, sql: string, ...p: any[]): T | undefined => db.prepare(sql).get(...p) as T | undefined;
export const all = <T = any>(db: DB, sql: string, ...p: any[]): T[] => db.prepare(sql).all(...p) as T[];
export const run = (db: DB, sql: string, ...p: any[]) => db.prepare(sql).run(...p);

export function tx<T>(db: DB, fn: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try {
    const r = fn();
    db.exec('COMMIT');
    return r;
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }
}

export const DEFAULT_POLICY = {
  sessionTtlSec: 1800,
  enrolTokenTtlSec: 900,
  envelopeTtlSec: 30 * 86400,
  blobTtlSec: 14 * 86400,
  maxBlobBytes: 25 * 1024 * 1024,
  locationRetentionHours: 72,
  minShareIntervalSec: 5,
  defaultShareIntervalSec: 30,
  maxShareHours: 12,
  requireDeviceLock: true,
  blockCompromisedDevices: false,
  minAndroidSdk: 26,
  minPatchAgeDays: 365,
  sosEscalationSec: 45,
  defaultMessageExpirySec: 0,
  screenSecurity: true,
  genericNotifications: true,
};
export type Policy = typeof DEFAULT_POLICY;

export function getPolicy(db: DB, orgId: string): Policy {
  const r = one<{ policy: string }>(db, 'SELECT policy FROM orgs WHERE id=?', orgId);
  return { ...DEFAULT_POLICY, ...(r ? JSON.parse(r.policy) : {}) };
}
