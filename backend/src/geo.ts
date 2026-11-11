// Geofence evaluation for positions shared with command.
import { type Ctx, audit, adminEvent, incident, pushPid } from './core.ts';
import { one, all, run } from './db.ts';
import { haversineM, now } from './util.ts';

export function evaluateGeofences(ctx: Ctx, orgId: string, pid: string, lat: number, lon: number, simulated: boolean): void {
  for (const g of all<any>(ctx.db, 'SELECT * FROM geofences WHERE org_id=?', orgId)) {
    const inside = haversineM(lat, lon, g.lat, g.lon) <= g.radius_m ? 1 : 0;
    const prev = one<{ inside: number }>(ctx.db, 'SELECT inside FROM geofence_state WHERE geofence_id=? AND pid=?', g.id, pid);
    run(ctx.db, 'INSERT OR REPLACE INTO geofence_state (geofence_id,pid,inside) VALUES (?,?,?)', g.id, pid, inside);
    if (!prev || prev.inside === inside) continue;
    const transition = inside ? 'entered' : 'exited';
    const p = one<any>(ctx.db, 'SELECT name, callsign FROM personnel WHERE pid=?', pid);
    const ev = { geofenceId: g.id, name: g.name, kind: g.kind, pid, callsign: p?.callsign, transition, ts: now(), simulated };
    adminEvent(ctx, orgId, 'geofence', ev);
    audit(ctx, orgId, 'system', 'geofence', `geofence.${transition}`, pid, { geofence: g.name, simulated });
    // A restricted zone entry or a safe zone exit is worth an operator's attention.
    if ((g.kind === 'restricted' && inside) || (g.kind === 'safe' && !inside)) {
      incident(ctx, orgId, 'geofence_breach', 'medium', pid, null, { geofence: g.name, transition }, { simulated });
    }
    pushPid(ctx, pid, { t: 'event', kind: 'geofence', ...ev });
  }
}
