// API client, live event bus, session state, routing and formatting helpers.
import { useState, useEffect, useRef, useCallback } from './lib.js';

// ---- Event bus -------------------------------------------------------------------
const listeners = new Map();
export const bus = {
  on(type, fn) {
    if (!listeners.has(type)) listeners.set(type, new Set());
    listeners.get(type).add(fn);
    return () => listeners.get(type)?.delete(fn);
  },
  emit(type, data) {
    for (const fn of [...(listeners.get(type) ?? [])]) {
      try { fn(data); } catch (e) { console.error(e); }
    }
  },
};

// ---- API ---------------------------------------------------------------------------
export class ApiError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

export const session = { csrf: '', me: null };

export async function api(method, path, body) {
  const headers = {};
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (method !== 'GET') headers['x-csrf'] = session.csrf;
  let r;
  try {
    r = await fetch('/admin/api' + path, { method, headers, credentials: 'same-origin', body: body !== undefined ? JSON.stringify(body) : undefined });
  } catch {
    throw new ApiError(0, 'network');
  }
  let j = null;
  try { j = await r.json(); } catch { /* empty body */ }
  if (!r.ok) {
    const code = j?.error ?? `http_${r.status}`;
    if (r.status === 401 && code === 'unauthenticated' && session.me) bus.emit('signed_out');
    throw new ApiError(r.status, code);
  }
  return j;
}
export const get = (p) => api('GET', p);
export const post = (p, b = {}) => api('POST', p, b);
export const put = (p, b = {}) => api('PUT', p, b);
export const del = (p) => api('DELETE', p);

export function can(perm) {
  const p = session.me?.perms;
  return p === '*' || (Array.isArray(p) && p.includes(perm));
}

const ERRORS = {
  network: 'The relay did not answer. Check that it is running.',
  unauthenticated: 'Your session has ended. Sign in again.',
  invalid_credentials: 'The username or password is not correct, or the account is locked.',
  rate_limited: 'Too many attempts. Wait a few minutes and try again.',
  bad_setup_code: 'The setup code is not correct.',
  already_bootstrapped: 'This relay has already been set up. Sign in instead.',
  csrf: 'The session token is out of date. Reload the page.',
  origin: 'The request was refused because of its origin.',
  insufficient_role: 'Your role does not allow this action.',
  invalid_field: 'One of the fields is not valid.',
  username_taken: 'That username is already in use.',
  cannot_disable_self: 'You cannot disable your own account.',
  personnel_inactive: 'This person is suspended. Reactivate them before issuing a token.',
  private_group: 'This is a private group created by personnel. Command cannot modify it.',
  not_found: 'That record no longer exists.',
  already_running: 'A red team run is already in progress.',
  redteam_suite_not_installed: 'The red team suite is not installed on this relay.',
  simulator_not_running: 'The simulator is not running.',
  unknown_policy_key: 'The relay does not recognise one of the policy settings.',
  internal: 'The relay reported an internal error.',
};
export const errText = (e) => (e instanceof ApiError ? (ERRORS[e.code] ?? `Request failed (${e.code}).`) : String(e?.message ?? e));

// ---- Toasts --------------------------------------------------------------------------
export const toast = (text, kind = 'ok') => bus.emit('toast', { text, kind, id: Math.random() });
export async function attempt(fn, okText) {
  try {
    const r = await fn();
    if (okText) toast(okText);
    return r ?? true;
  } catch (e) {
    toast(errText(e), 'error');
    return false;
  }
}

// ---- Live stream ---------------------------------------------------------------------
const STREAM_EVENTS = ['audit', 'incident', 'sos', 'sos_escalated', 'sos_note', 'presence', 'location', 'share', 'geofence', 'device', 'demo', 'redteam'];
let es = null;
export const stream = { state: 'idle' };
export const sosNotes = new Map(); // SOS id -> notes received while this page is open

function setStream(state) {
  if (stream.state === state) return;
  stream.state = state;
  bus.emit('stream_state', state);
}
export function openStream() {
  closeStream();
  setStream('connecting');
  es = new EventSource('/admin/api/stream');
  es.onopen = () => setStream('live');
  es.onerror = () => {
    setStream('reconnecting');
    // EventSource retries by itself unless the browser gave up on the connection,
    // in which case it is reopened here. If the session is gone, /me tells us.
    const dead = es?.readyState === EventSource.CLOSED;
    get('/me').then(() => { if (dead && session.me) setTimeout(openStream, 2000); }).catch((e) => {
      if (dead && session.me && e.status !== 401) setTimeout(openStream, 5000);
    });
  };
  for (const type of STREAM_EVENTS) {
    es.addEventListener(type, (ev) => {
      let data = null;
      try { data = JSON.parse(ev.data); } catch { return; }
      if (type === 'sos_note' && data?.id) {
        const list = sosNotes.get(data.id) ?? [];
        list.push({ note: String(data.note ?? ''), ts: Date.now() });
        sosNotes.set(data.id, list);
      }
      bus.emit(type, data);
      bus.emit('*', { type, data });
    });
  }
}
export function closeStream() {
  if (es) es.close();
  es = null;
  setStream('idle');
}

// ---- Hooks -----------------------------------------------------------------------------
// Loads data, and reloads it (debounced) whenever one of the named live events arrives.
export function useLive(loader, events = [], deps = []) {
  const [state, set] = useState({ data: null, error: null, loading: true });
  const ref = useRef(loader);
  ref.current = loader;
  const alive = useRef(true);
  const reload = useCallback(() => ref.current().then(
    (data) => { if (alive.current) set({ data, error: null, loading: false }); return data; },
    (error) => { if (alive.current) set((s) => ({ ...s, error, loading: false })); },
  ), []);
  useEffect(() => {
    alive.current = true;
    reload();
    let t = null;
    const kick = () => { if (!t) t = setTimeout(() => { t = null; reload(); }, 350); };
    const offs = events.map((ev) => bus.on(ev, kick));
    offs.push(bus.on('stream_state', (s) => { if (s === 'live') kick(); }));
    return () => { alive.current = false; offs.forEach((f) => f()); clearTimeout(t); };
  }, deps);
  return { ...state, reload };
}

export function useBus(type, fn, deps = []) {
  const ref = useRef(fn);
  ref.current = fn;
  useEffect(() => bus.on(type, (d) => ref.current(d)), deps);
}

export function useTick(ms = 1000) {
  const [, set] = useState(0);
  useEffect(() => {
    const t = setInterval(() => set((n) => n + 1), ms);
    return () => clearInterval(t);
  }, [ms]);
}

// ---- Routing -----------------------------------------------------------------------------
export function navigate(to) {
  if (to !== location.pathname + location.search) history.pushState(null, '', to);
  bus.emit('route');
}
export function useRoute() {
  const [, set] = useState(0);
  useEffect(() => {
    const on = () => set((n) => n + 1);
    window.addEventListener('popstate', on);
    const off = bus.on('route', on);
    return () => { window.removeEventListener('popstate', on); off(); };
  }, []);
  return { path: location.pathname.replace(/\/+$/, '') || '/', query: new URLSearchParams(location.search) };
}

// ---- Formatting ----------------------------------------------------------------------------
const pad = (n) => String(n).padStart(2, '0');
export function fmtTime(ts) {
  if (!ts) return '';
  const d = new Date(ts);
  const today = new Date();
  const same = d.toDateString() === today.toDateString();
  const hm = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  return same ? hm : `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${hm}`;
}
export function fmtDate(ts) {
  if (!ts) return '';
  const d = new Date(ts);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
export function ago(ts, now = Date.now()) {
  if (!ts) return 'never';
  const s = Math.max(0, Math.round((now - ts) / 1000));
  if (s < 5) return 'just now';
  if (s < 60) return `${s} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}
export function clock(ms) {
  const s = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(s / 3600);
  return (h ? `${h}:` : '') + `${pad(Math.floor((s % 3600) / 60))}:${pad(s % 60)}`;
}
export function duration(sec) {
  if (!Number.isFinite(sec)) return '';
  if (sec === 0) return '0 seconds';
  const parts = [];
  const d = Math.floor(sec / 86400); const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60); const s = Math.round(sec % 60);
  if (d) parts.push(`${d} day${d === 1 ? '' : 's'}`);
  if (h) parts.push(`${h} hour${h === 1 ? '' : 's'}`);
  if (m) parts.push(`${m} minute${m === 1 ? '' : 's'}`);
  if (s) parts.push(`${s} second${s === 1 ? '' : 's'}`);
  return parts.slice(0, 2).join(' ');
}
export const words = (s) => String(s ?? '').replace(/[_.]/g, ' ');
export const sentence = (s) => { const w = words(s); return w.charAt(0).toUpperCase() + w.slice(1); };
export const coord = (lat, lon) => (lat == null || lon == null ? 'No position' : `${Number(lat).toFixed(5)}, ${Number(lon).toFixed(5)}`);
export function detailText(d) {
  if (!d || typeof d !== 'object') return '';
  return Object.entries(d).filter(([, v]) => v !== null && v !== '' && !(Array.isArray(v) && v.length === 0))
    .map(([k, v]) => `${words(k)}: ${Array.isArray(v) ? v.join(', ') : typeof v === 'number' && !Number.isInteger(v) ? v.toFixed(5) : String(v)}`).join('; ');
}
