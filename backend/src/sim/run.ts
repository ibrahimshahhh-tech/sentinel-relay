// Demonstration simulator. Each simulated person is a real Sentinel client: it enrols
// through the device API, holds its own keys and exchanges genuinely end-to-end
// encrypted messages. Only the people and their movements are synthetic, and the relay
// marks everything they produce as simulated.
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import WebSocket from 'ws';
import { SentinelClient, type Incoming } from '../sdk/client.ts';

const ROOT = resolve(new URL('../..', import.meta.url).pathname);
const DATA = resolve(process.env.SENTINEL_DATA ?? join(ROOT, 'data'));
const ADMIN = `http://127.0.0.1:${process.env.SENTINEL_ADMIN_PORT ?? 8470}`;
const secret = readFileSync(join(DATA, 'demo.secret'), 'utf8').trim();
const caPem = readFileSync(join(DATA, 'pki', 'ca.pem'));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const pick = <T,>(a: T[]): T => a[Math.floor(Math.random() * a.length)];

async function sim(path: string, body: unknown = {}): Promise<any> {
  const r = await fetch(ADMIN + path, { method: 'POST', headers: { 'content-type': 'application/json', 'x-demo-secret': secret }, body: JSON.stringify(body) });
  return r.json();
}

interface Bot { callsign: string; c: SentinelClient; route: [number, number][]; seg: number; t: number; speed: number; lat: number; lon: number; override: [number, number] | null }
const bots = new Map<string, Bot>();
const state = { running: false, scenario: 'idle', chatter: false, lastEvent: 'Simulator started', bots: [] as { callsign: string; pid: string; online: boolean }[] };
let center = { lat: 46.2044, lon: 6.1432 };
let groups: Record<string, string> = {};
let realPids = new Set<string>();

// Offsets in degrees from the demo centre; each bot loops its own patrol.
const ROUTES: Record<string, [number, number][]> = {
  'CONTROL': [[0.0035, -0.0010]],
  'ALPHA-1': [[0.0030, -0.0020], [0.0062, 0.0015], [0.0085, 0.0052], [0.0050, 0.0040], [0.0020, 0.0005]],
  'ALPHA-2': [[0.0028, -0.0006], [0.0010, 0.0030], [-0.0012, 0.0058], [0.0015, 0.0070], [0.0040, 0.0030]],
  'ALPHA-3': [[0.0040, -0.0030], [0.0070, -0.0050], [0.0095, -0.0020], [0.0102, 0.0068], [0.0060, 0.0010]],
  'BRAVO-1': [[-0.0020, -0.0030], [-0.0045, 0.0000], [-0.0030, 0.0040], [-0.0005, 0.0020]],
  'BRAVO-2': [[-0.0025, 0.0010], [-0.0040, 0.0050], [-0.0020, 0.0075], [0.0000, 0.0045]],
  'BRAVO-3': [[-0.0010, -0.0055], [-0.0040, -0.0045], [-0.0060, -0.0010], [-0.0030, -0.0020]],
  'MEDIC-1': [[0.0015, -0.0015], [-0.0005, 0.0005], [0.0005, 0.0025], [0.0025, 0.0005]],
};

const REPLIES = [
  'Copy. Acknowledged.', 'Understood, proceeding.', 'Received. Will report on arrival.', 'Roger. Holding current position.',
  'Copy that. Sector is quiet.', 'Acknowledged. Moving to the next checkpoint.', 'Received, standing by for further tasking.',
];
const CHATTER: Record<string, string[]> = {
  'Alpha Team': ['Alpha moving to Checkpoint North.', 'Visual on the lakefront, nothing to report.', 'Radio check, Alpha net.', 'Loud and clear.', 'Two minutes from the next waypoint.', 'Checkpoint reached. Continuing patrol.'],
  'Bravo Team': ['Bravo holding at the south perimeter.', 'Rotating positions in five.', 'Medic is co-located with Bravo-1.', 'Copy, rotating now.', 'Perimeter secure.'],
  'Command Net': ['All units, routine status check on the hour.', 'Alpha, report position.', 'Bravo, confirm perimeter.', 'Weather advisory: light rain expected, no change to tasking.'],
};

function publish(event?: string): void {
  if (event) state.lastEvent = event;
  state.bots = [...bots.values()].map((b) => ({ callsign: b.callsign, pid: b.c.pid, online: b.c.ws?.readyState === WebSocket.OPEN }));
  void sim('/sim/api/state', state).catch(() => {});
}

async function boot(): Promise<void> {
  const seed = await sim('/sim/api/seed');
  if (seed.error) throw new Error(`Seed failed: ${seed.error}. Create the organisation in the dashboard first.`);
  center = seed.center;
  for (const p of seed.personnel) {
    const statePath = join(DATA, 'sim', `${p.pid}.json`);
    let c = p.token ? null : SentinelClient.load({ baseUrl: seed.lanUrl, caPem, statePath });
    if (!c) {
      if (!p.token) { console.log(`${p.callsign}: has a device but no local state; revoke it in the dashboard to re-enrol`); continue; }
      c = await SentinelClient.enrol({ baseUrl: seed.lanUrl, caPem, statePath, token: p.token, device: { model: 'Simulated handset', os: 'Simulator', platform: 'simulated' } });
    }
    const route = (ROUTES[p.callsign] ?? [[0, 0]]).map(([a, b]) => [center.lat + a, center.lon + b] as [number, number]);
    const bot: Bot = { callsign: p.callsign, c, route, seg: 0, t: Math.random(), speed: 2.5 + Math.random() * 2, lat: route[0][0], lon: route[0][1], override: null };
    bots.set(p.callsign, bot);
    c.on('message', (m: Incoming) => void onMessage(bot, m));
    c.on('error', () => {});
    await c.connect();
    await c.post('/v1/device/posture', { rooted: false, deviceSecure: true, hardwareBackedKeys: false, emulator: false, simulated: true }).catch(() => {});
    await c.post('/v1/checkin', { state: 'in' }).catch(() => {});
    console.log(`${p.callsign} online as ${c.pid}`);
  }
  await refreshDirectory();
  publish('Simulated personnel online');
}

async function refreshDirectory(): Promise<void> {
  const any = [...bots.values()].find((b) => b.callsign === 'CONTROL') ?? [...bots.values()][0];
  if (!any) return;
  const dir = await any.c.get('/v1/directory');
  realPids = new Set(dir.personnel.filter((p: any) => !p.simulated).map((p: any) => p.pid));
  groups = {};
  for (const b of bots.values()) for (const g of (await b.c.get('/v1/groups')).groups) groups[g.name] = g.id;
}

// A real person wrote to a simulated one: answer like a colleague would.
async function onMessage(bot: Bot, m: Incoming): Promise<void> {
  if (m.payload.k !== 'text' || !realPids.has(m.from)) { if (!realPids.size) await refreshDirectory().catch(() => {}); if (!realPids.has(m.from)) return; }
  if (m.payload.k !== 'text') return;
  await sleep(900 + Math.random() * 1200);
  try {
    if (m.group) {
      // In a group only one or two people answer, not everyone at once.
      if (Math.random() < 0.35) await bot.c.sendGroupText(m.group, pick(REPLIES));
    } else {
      await bot.c.sendRead(m.from, [m.payload.id]);
      await sleep(700);
      const body = (m.payload.body ?? '').toLowerCase();
      const reply = /status|sitrep|report/.test(body) ? `${bot.callsign} status: on patrol, nothing to report.`
        : /where|position|location/.test(body) ? `${bot.callsign} at ${bot.lat.toFixed(4)}, ${bot.lon.toFixed(4)}. Position is simulated.`
        : /hello|hi\b|hey|test/.test(body) ? `${bot.callsign} here. Reading you loud and clear.` : pick(REPLIES);
      await bot.c.sendText(m.from, reply, m.payload.pri && m.payload.pri !== 'routine' ? { pri: m.payload.pri } : {});
    }
  } catch { /* recipient offline or not reachable: nothing to do */ }
}

// ---- Movement -----------------------------------------------------------------------------------
const STEP_MS = 2000;
async function moveTick(): Promise<void> {
  if (!state.running) return;
  for (const b of bots.values()) {
    const target = b.override ?? b.route[(b.seg + 1) % b.route.length];
    const from: [number, number] = [b.lat, b.lon];
    const dLat = (target[0] - from[0]) * 111_320;
    const dLon = (target[1] - from[1]) * 111_320 * Math.cos((from[0] * Math.PI) / 180);
    const dist = Math.hypot(dLat, dLon);
    const step = b.speed * (STEP_MS / 1000);
    if (dist <= step) { b.lat = target[0]; b.lon = target[1]; if (!b.override) b.seg = (b.seg + 1) % b.route.length; }
    else { b.lat += ((target[0] - from[0]) * step) / dist; b.lon += ((target[1] - from[1]) * step) / dist; }
    const hdg = (Math.atan2(dLon, dLat) * 180) / Math.PI;
    b.c.post('/v1/location/batch', { points: [{ lat: b.lat, lon: b.lon, acc: 6, spd: dist <= step ? 0 : b.speed, hdg: (hdg + 360) % 360, ts: Date.now(), sim: true }] }).catch(() => {});
  }
}

async function chatterTick(): Promise<void> {
  if (!state.chatter) return;
  const name = pick(Object.keys(CHATTER));
  const gid = groups[name];
  if (!gid) return;
  const members = [...bots.values()].filter((b) => (name === 'Command Net' ? ['CONTROL', 'ALPHA-1', 'BRAVO-1'].includes(b.callsign) : b.callsign.startsWith(name.split(' ')[0].toUpperCase()) || b.callsign === 'CONTROL'));
  const speaker = pick(members.length ? members : [...bots.values()]);
  await speaker.c.sendGroupText(gid, pick(CHATTER[name])).catch(() => {});
}

// ---- Commands from the dashboard --------------------------------------------------------------------
async function command(cmd: string, args: any): Promise<void> {
  await refreshDirectory().catch(() => {});
  if (cmd === 'start_patrol') {
    for (const b of bots.values()) await b.c.post('/v1/location/share', { durationSec: 4 * 3600, intervalSec: 5, reason: 'duty' }).catch(() => {});
    state.running = true; state.scenario = 'patrol';
    publish('Patrol scenario started: simulated units are sharing positions');
  } else if (cmd === 'stop') {
    state.running = false; state.scenario = 'idle'; state.chatter = false;
    for (const b of bots.values()) { b.override = null; await b.c.post('/v1/location/stop').catch(() => {}); }
    publish('Scenario stopped');
  } else if (cmd === 'chatter_on' || cmd === 'chatter_off') {
    state.chatter = cmd === 'chatter_on';
    publish(state.chatter ? 'Unit radio traffic on' : 'Unit radio traffic off');
  } else if (cmd === 'trigger_sos') {
    const b = bots.get(String(args?.callsign ?? 'BRAVO-3')) ?? bots.get('BRAVO-3');
    if (!b) return;
    await b.c.post('/v1/sos', { kind: 'sos', lat: b.lat, lon: b.lon, sim: true });
    const gid = groups['Bravo Team'];
    if (gid) await b.c.sendGroupText(gid, `${b.callsign} needs assistance at my position. SOS raised.`, { pri: 'flash' }).catch(() => {});
    publish(`${b.callsign} raised a simulated SOS`);
  } else if (cmd === 'geofence_breach') {
    const b = bots.get('BRAVO-2');
    if (!b) return;
    if (!state.running) await command('start_patrol', {});
    b.override = [center.lat - 0.0058, center.lon + 0.0105]; b.speed = 14;
    publish('BRAVO-2 is heading into the Restricted Sector');
  } else if (cmd === 'message_operator') {
    const control = bots.get('CONTROL'); const lead = bots.get('ALPHA-1');
    for (const pid of realPids) {
      await control?.c.sendText(pid, 'Control to operator: welcome to the net. Confirm you are receiving.', { pri: 'priority' }).catch(() => {});
      await lead?.c.sendText(pid, 'Alpha-1 here. Good to have you on the team.').catch(() => {});
    }
    const gid = groups['Alpha Team'];
    if (gid) await lead?.c.sendGroupText(gid, 'Alpha Team, new member on the net. Check in when ready.').catch(() => {});
    publish('Simulated personnel messaged the operator');
  } else if (cmd === 'reset') {
    await command('stop', {});
    for (const b of bots.values()) { b.seg = 0; b.lat = b.route[0][0]; b.lon = b.route[0][1]; b.speed = 2.5 + Math.random() * 2; }
    publish('Simulator reset');
  }
}

function control(): void {
  const ws = new WebSocket(ADMIN.replace('http', 'ws') + '/sim/control', { headers: { 'x-demo-secret': secret } });
  ws.on('open', () => publish());
  ws.on('message', (d) => { try { const m = JSON.parse(d.toString()); void command(m.cmd, m.args).catch((e) => console.log('command failed', e.message)); } catch { /* ignore */ } });
  ws.on('close', () => setTimeout(control, 2000));
  ws.on('error', () => {});
}

await boot();
control();
setInterval(() => void moveTick(), STEP_MS);
setInterval(() => void chatterTick(), 7000);
setInterval(() => publish(), 15000);
process.on('SIGINT', () => { for (const b of bots.values()) b.c.close(); process.exit(0); });
process.on('SIGTERM', () => { for (const b of bots.values()) b.c.close(); process.exit(0); });
if (process.argv.includes('--autostart')) { await command('start_patrol', {}); await command('chatter_on', {}); }
