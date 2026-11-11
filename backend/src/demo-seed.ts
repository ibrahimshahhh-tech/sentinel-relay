// Demonstration organisation content. Every person created here is flagged
// simulated=1 in the database, and that flag follows their positions, alerts and
// incidents all the way to the screens, so synthetic activity is never presented as real.
// The single exception is one real, un-enrolled "operator" slot for the presenter's phone.
import { one, all, run, tx } from './db.ts';
import { type Ctx, audit, activeDevices } from './core.ts';
import { now, newPid, randomId, randomToken, sha256hex } from './util.ts';

export const DEMO_CENTER = { lat: 46.2044, lon: 6.1432 }; // Geneva lakefront: neutral public ground for a synthetic exercise

const PEOPLE = [
  { callsign: 'CONTROL', name: 'Elena Petrova', role: 'commander', title: 'Duty Commander', unit: null },
  { callsign: 'ALPHA-1', name: 'Samuel Adeyemi', role: 'team_lead', title: 'Team Lead', unit: 'Alpha Team' },
  { callsign: 'ALPHA-2', name: 'Maya Okafor', role: 'member', title: 'Field Officer', unit: 'Alpha Team' },
  { callsign: 'ALPHA-3', name: 'Jonas Lindqvist', role: 'member', title: 'Field Officer', unit: 'Alpha Team' },
  { callsign: 'BRAVO-1', name: 'Priya Nair', role: 'team_lead', title: 'Team Lead', unit: 'Bravo Team' },
  { callsign: 'BRAVO-2', name: 'Daniel Costa', role: 'member', title: 'Field Officer', unit: 'Bravo Team' },
  { callsign: 'BRAVO-3', name: 'Hana Sato', role: 'member', title: 'Field Officer', unit: 'Bravo Team' },
  { callsign: 'MEDIC-1', name: 'Lucas Meyer', role: 'member', title: 'Response Medic', unit: 'Bravo Team' },
] as const;

export function seedDemo(ctx: Ctx, info: { lanUrl: string; caSha256: string }) {
  const org = one<any>(ctx.db, 'SELECT id, name FROM orgs ORDER BY created_at LIMIT 1');
  if (!org) return { error: 'no_organisation' };
  const t = now();
  const group = (name: string, kind: string): string => {
    const g = one<{ id: string }>(ctx.db, 'SELECT id FROM groups WHERE org_id=? AND name=? AND managed=1', org.id, name);
    if (g) return g.id;
    const id = randomId(10);
    run(ctx.db, 'INSERT INTO groups (id,org_id,name,kind,managed,created_by,created_at) VALUES (?,?,?,?,1,?,?)', id, org.id, name, kind, 'system:demo', t);
    return id;
  };
  const member = (gid: string, pid: string, role: string) =>
    run(ctx.db, 'INSERT OR IGNORE INTO group_members (group_id,pid,role,added_at) VALUES (?,?,?,?)', gid, pid, role, t);

  let created = 0;
  tx(ctx.db, () => {
    const alpha = group('Alpha Team', 'unit');
    const bravo = group('Bravo Team', 'unit');
    const net = group('Command Net', 'channel');
    const ops = group('Operations Room', 'group');
    for (const p of PEOPLE) {
      let row = one<{ pid: string }>(ctx.db, 'SELECT pid FROM personnel WHERE org_id=? AND callsign=? AND simulated=1', org.id, p.callsign);
      if (!row) {
        let pid = newPid();
        while (one(ctx.db, 'SELECT 1 FROM personnel WHERE pid=?', pid)) pid = newPid();
        run(ctx.db, 'INSERT INTO personnel (pid,org_id,name,callsign,role,title,created_at,simulated) VALUES (?,?,?,?,?,?,?,1)', pid, org.id, p.name, p.callsign, p.role, p.title, t);
        row = { pid };
        created++;
      }
      const lead = p.role !== 'member';
      if (p.unit === 'Alpha Team') member(alpha, row.pid, lead ? 'owner' : 'member');
      if (p.unit === 'Bravo Team') member(bravo, row.pid, lead ? 'owner' : 'member');
      if (p.role === 'commander') { member(alpha, row.pid, 'owner'); member(bravo, row.pid, 'owner'); }
      member(net, row.pid, lead ? 'poster' : 'member');
      if (lead) member(ops, row.pid, p.role === 'commander' ? 'owner' : 'member');
    }
    // One real slot for the presenter's own phone, placed in Alpha Team.
    let op = one<{ pid: string }>(ctx.db, 'SELECT pid FROM personnel WHERE org_id=? AND simulated=0 ORDER BY created_at LIMIT 1', org.id);
    if (!op) {
      let pid = newPid();
      while (one(ctx.db, 'SELECT 1 FROM personnel WHERE pid=?', pid)) pid = newPid();
      run(ctx.db, 'INSERT INTO personnel (pid,org_id,name,callsign,role,title,created_at,simulated) VALUES (?,?,?,?,?,?,?,0)', pid, org.id, 'Festival Operator', 'ALPHA-6', 'team_lead', 'Presenter', t);
      op = { pid };
      created++;
    }
    for (const real of all<{ pid: string }>(ctx.db, 'SELECT pid FROM personnel WHERE org_id=? AND simulated=0', org.id)) {
      if (!one(ctx.db, 'SELECT 1 FROM group_members gm JOIN groups g ON g.id=gm.group_id WHERE gm.pid=? AND g.kind="unit"', real.pid)) {
        member(alpha, real.pid, 'member');
        member(net, real.pid, 'poster');
        member(ops, real.pid, 'member');
      }
    }
    const fence = (name: string, kind: string, dLat: number, dLon: number, radius: number) => {
      if (one(ctx.db, 'SELECT 1 FROM geofences WHERE org_id=? AND name=?', org.id, name)) return;
      run(ctx.db, 'INSERT INTO geofences (id,org_id,name,lat,lon,radius_m,kind,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?)',
        randomId(6), org.id, name, DEMO_CENTER.lat + dLat, DEMO_CENTER.lon + dLon, radius, kind, 'system:demo', t);
    };
    fence('Forward Base', 'safe', 0.0035, -0.0010, 260);
    fence('Restricted Sector', 'restricted', -0.0058, 0.0105, 300);
    fence('Checkpoint North', 'checkpoint', 0.0102, 0.0068, 150);
  });
  if (created > 0) audit(ctx, org.id, 'system', 'demo', 'demo.organisation_seeded', null, { created });

  // Fresh single-use enrolment tokens for simulated personnel that have no device yet.
  const sims = all<any>(ctx.db, 'SELECT pid, name, callsign, role FROM personnel WHERE org_id=? AND simulated=1 ORDER BY callsign', org.id);
  const out = sims.map((p) => {
    let token: string | null = null;
    if (activeDevices(ctx, p.pid).length === 0) {
      token = randomToken(24);
      run(ctx.db, 'DELETE FROM enrol_tokens WHERE pid=? AND used_at IS NULL', p.pid);
      run(ctx.db, 'INSERT INTO enrol_tokens (token_hash,pid,created_by,created_at,expires_at) VALUES (?,?,?,?,?)', sha256hex(token), p.pid, 'system:demo', t, t + 600_000);
    }
    return { ...p, token };
  });
  return { orgId: org.id, center: DEMO_CENTER, lanUrl: info.lanUrl, caSha256: info.caSha256, personnel: out };
}
