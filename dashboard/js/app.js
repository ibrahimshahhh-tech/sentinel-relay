// Application shell: first-run setup, sign-in, navigation rail, global alarm banner.
import { html, render, useState, useEffect } from './lib.js';
import { api, get, post, session, bus, can, openStream, closeStream, stream, useLive, useBus, useTick, useRoute, navigate, errText, attempt, clock, sosNotes, coord } from './core.js';
import { Icon, Button, Field, Toasts, Confirm, SimTag, Tag } from './ui.js';
import { Overview } from './screens/overview.js';
import { LiveMap } from './screens/map.js';
import { Personnel } from './screens/personnel.js';
import { Groups } from './screens/groups.js';
import { Devices } from './screens/devices.js';
import { Incidents } from './screens/incidents.js';
import { Sos } from './screens/sos.js';
import { Announcements } from './screens/announcements.js';
import { Policy } from './screens/policy.js';
import { Audit } from './screens/audit.js';
import { Admins } from './screens/admins.js';
import { Security } from './screens/security.js';
import { Demo } from './screens/demo.js';

const NAV = [
  { group: 'Operations', items: [
    { path: '/', label: 'Overview', icon: 'overview', screen: Overview },
    { path: '/map', label: 'Live map', icon: 'map', screen: LiveMap },
    { path: '/sos', label: 'SOS', icon: 'sos', screen: Sos, badge: 'activeSos', alert: true },
    { path: '/incidents', label: 'Incidents', icon: 'incident', screen: Incidents, badge: 'openIncidents' },
    { path: '/announcements', label: 'Announcements', icon: 'announce', screen: Announcements },
  ] },
  { group: 'Organisation', items: [
    { path: '/personnel', label: 'Personnel', icon: 'people', screen: Personnel },
    { path: '/units', label: 'Units and channels', icon: 'units', screen: Groups },
    { path: '/devices', label: 'Devices', icon: 'device', screen: Devices },
  ] },
  { group: 'Assurance', items: [
    { path: '/security', label: 'Security', icon: 'security', screen: Security },
    { path: '/audit', label: 'Audit log', icon: 'audit', screen: Audit, perm: 'audit' },
  ] },
  { group: 'Administration', admin: true, items: [
    { path: '/policy', label: 'Policy', icon: 'policy', screen: Policy },
    { path: '/admins', label: 'Administrators', icon: 'admins', screen: Admins, perm: 'admins' },
  ] },
  { group: 'Presentation', items: [
    { path: '/demo', label: 'Demonstration', icon: 'demo', screen: Demo },
  ] },
];
const ROLE_LABEL = { owner: 'Owner', security_officer: 'Security officer', dispatcher: 'Dispatcher', observer: 'Observer' };

const Brand = () => html`<div class="brand">
  <svg width="28" height="28" viewBox="0 0 32 32" aria-hidden="true"><rect width="32" height="32" rx="7" fill="var(--raise)"/><path d="M23 9H12.5a3.5 3.5 0 0 0 0 7h7a3.5 3.5 0 0 1 0 7H9" fill="none" stroke="var(--accent)" stroke-width="2.6" stroke-linecap="round"/></svg>
  <div><b>Sentinel</b><span>Command</span></div>
</div>`;

// ---- Setup and sign-in -----------------------------------------------------------------
function AuthFrame({ title, lead, children }) {
  return html`<div class="auth">
    <div class="auth-card">
      <${Brand} />
      <h1>${title}</h1>
      <p class="auth-lead">${lead}</p>
      ${children}
    </div>
    <p class="auth-foot">Loopback administration plane. This page is served on 127.0.0.1 only and is not reachable from the device network.</p>
  </div>`;
}

function Setup({ onDone }) {
  const [f, setF] = useState({ setupCode: '', orgName: '', display: '', username: '', password: '', confirm: '' });
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const on = (k) => (e) => setF({ ...f, [k]: e.target.value });
  const submit = async (e) => {
    e.preventDefault();
    if (!/^[a-z0-9._-]{3,40}$/.test(f.username.toLowerCase())) return setErr('Username: 3 to 40 characters, letters, digits, dot, dash or underscore.');
    if (f.password.length < 12) return setErr('The password needs at least 12 characters.');
    if (f.password !== f.confirm) return setErr('The two passwords do not match.');
    setBusy(true); setErr('');
    try {
      await post('/bootstrap', { setupCode: f.setupCode.trim(), orgName: f.orgName.trim(), username: f.username.trim(), display: f.display.trim() || f.username.trim(), password: f.password });
      const r = await post('/login', { username: f.username.trim(), password: f.password });
      session.csrf = r.csrf;
      onDone();
    } catch (e2) { setErr(errText(e2)); setBusy(false); }
  };
  return html`<${AuthFrame} title="Set up this relay" lead="Create the organisation and its first owner account. The one-time setup code was printed in the relay console when it first started.">
    <form onSubmit=${submit} class="form">
      <${Field} label="Setup code"><input class="mono" required minlength="8" maxlength="64" autocomplete="off" value=${f.setupCode} onInput=${on('setupCode')} /><//>
      <${Field} label="Organisation name"><input required maxlength="80" value=${f.orgName} onInput=${on('orgName')} /><//>
      <div class="form-row">
        <${Field} label="Your name"><input maxlength="60" value=${f.display} onInput=${on('display')} /><//>
        <${Field} label="Username"><input required minlength="3" maxlength="40" autocomplete="username" value=${f.username} onInput=${on('username')} /><//>
      </div>
      <div class="form-row">
        <${Field} label="Password" hint="At least 12 characters."><input type="password" required minlength="12" maxlength="200" autocomplete="new-password" value=${f.password} onInput=${on('password')} /><//>
        <${Field} label="Confirm password"><input type="password" required autocomplete="new-password" value=${f.confirm} onInput=${on('confirm')} /><//>
      </div>
      ${err && html`<div class="form-error" role="alert">${err}</div>`}
      <button class="btn btn-primary btn-block" disabled=${busy}>Create organisation</button>
    </form>
  <//>`;
}

function Login({ onDone }) {
  const [username, setU] = useState('');
  const [password, setP] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true); setErr('');
    try {
      const r = await post('/login', { username: username.trim(), password });
      session.csrf = r.csrf;
      onDone();
    } catch (e2) { setErr(errText(e2)); setBusy(false); }
  };
  return html`<${AuthFrame} title="Sign in" lead="Command dashboard for administrators of this relay.">
    <form onSubmit=${submit} class="form">
      <${Field} label="Username"><input required maxlength="40" autocomplete="username" value=${username} onInput=${(e) => setU(e.target.value)} /><//>
      <${Field} label="Password"><input type="password" required maxlength="200" autocomplete="current-password" value=${password} onInput=${(e) => setP(e.target.value)} /><//>
      ${err && html`<div class="form-error" role="alert">${err}</div>`}
      <button class="btn btn-primary btn-block" disabled=${busy}>Sign in</button>
    </form>
  <//>`;
}

// ---- Global SOS alarm banner --------------------------------------------------------------
function SosBanner({ list, reload }) {
  useTick(1000);
  const [resolving, setResolving] = useState(null);
  const [, bump] = useState(0);
  useBus('sos_note', () => bump((n) => n + 1));
  const active = list.filter((s) => s.status === 'active' || s.status === 'acknowledged')
    .sort((a, b) => (a.status === 'active' ? 0 : 1) - (b.status === 'active' ? 0 : 1) || a.started_at - b.started_at);
  if (active.length === 0) return null;
  const allow = can('sos');
  return html`<div class="alarm" role="alert">
    ${active.map((s) => {
      const duress = s.kind === 'duress';
      const note = sosNotes.get(s.id)?.at(-1);
      return html`<div key=${s.id} class=${`alarm-row${duress ? ' duress' : ''}${s.status === 'acknowledged' ? ' acked' : ''}`}>
        <div class="alarm-kind"><${Icon} name="sos" size=${20} /><b>${duress ? 'DURESS' : 'SOS'}</b></div>
        <div class="alarm-who">
          <strong>${s.callsign}</strong> <span>${s.name}</span> ${s.simulated && html`<${SimTag} />`}
          <small>
            ${duress ? 'Silent alert. The device shows nothing, and the person is not told when command responds.' : s.status === 'acknowledged' ? `Acknowledged by ${s.ack_by}. The person has been told help is coming.` : 'Waiting for acknowledgement.'}
            ${note && html` <em>Note: ${note.note}.</em>`}
          </small>
        </div>
        <div class="alarm-meta">
          <div><span>Elapsed</span><b class="mono">${clock(Date.now() - s.started_at)}</b></div>
          <div><span>Escalation</span><b>Level ${s.level}</b></div>
          <div class="alarm-pos"><span>Last position</span><b class="mono">${coord(s.lastLat, s.lastLon)}</b></div>
        </div>
        <div class="alarm-actions">
          <${Button} small icon="locate" kind="alarm" onClick=${() => navigate(`/map?focus=${s.pid}`)}>Show on map<//>
          ${s.status === 'active' && html`<${Button} small kind="alarm-solid" disabled=${!allow} title=${allow ? '' : 'Your role cannot respond to SOS alerts'}
            onClick=${() => attempt(async () => { await post(`/sos/${s.id}/ack`); reload(); }, 'Acknowledged')}>Acknowledge<//>`}
          <${Button} small kind="alarm" disabled=${!allow} onClick=${() => setResolving(s)}>Resolve<//>
        </div>
      </div>`;
    })}
    ${resolving && html`<${ResolveSos} sos=${resolving} onClose=${() => setResolving(null)} onDone=${reload} />`}
  </div>`;
}

export function ResolveSos({ sos, onClose, onDone }) {
  return html`<${Confirm} title=${`Resolve ${sos.kind === 'duress' ? 'duress alert' : 'SOS'} from ${sos.callsign}`} confirmLabel="Resolve"
    body=${html`<p>Resolving ends the alert and stops the emergency location share. ${sos.kind === 'duress' ? 'Nothing is shown on the device.' : 'The person is told the alert was resolved.'}</p>`}
    field=${{ label: 'Resolution note', placeholder: 'What happened, and how it ended', max: 300, hint: 'Stored with the alert and kept in the audit trail.' }}
    onClose=${onClose}
    onConfirm=${(note) => attempt(async () => { await post(`/sos/${sos.id}/resolve`, note ? { note } : {}); onDone?.(); }, 'Resolved')} />`;
}

// ---- Shell -----------------------------------------------------------------------------------
function Shell({ onSignedOut }) {
  const route = useRoute();
  const [present, setPresent] = useState(() => { try { return localStorage.getItem('sentinel.present') === '1'; } catch { return false; } });
  const [streamState, setStreamState] = useState(stream.state);
  useBus('stream_state', setStreamState);
  // The stream can open between first render and the subscription above.
  useEffect(() => { setStreamState(stream.state); }, []);
  useBus('present', (v) => setPresent(v));
  useEffect(() => {
    document.documentElement.classList.toggle('present', present);
    try { localStorage.setItem('sentinel.present', present ? '1' : '0'); } catch { /* private mode */ }
  }, [present]);

  const ov = useLive(() => get('/overview'), ['sos', 'incident', 'device', 'presence', 'share', 'demo']);
  useEffect(() => { const t = setInterval(ov.reload, 30000); return () => clearInterval(t); }, []);
  const sos = useLive(() => get('/sos'), ['sos', 'sos_escalated']);
  // Keeps the last known position of an active alert fresh without reloading on every fix.
  useEffect(() => { const t = setInterval(sos.reload, 10000); return () => clearInterval(t); }, []);
  const counts = ov.data ?? {};

  const flat = NAV.flatMap((g) => g.items);
  const current = flat.find((i) => i.path === route.path);
  const allowed = current && (!current.perm || can(current.perm));
  const Screen = current?.screen;
  const me = session.me;

  const signOut = async () => { try { await post('/logout'); } catch { /* already gone */ } onSignedOut(); };

  return html`<div class="shell">
    <nav class="rail" aria-label="Main">
      <${Brand} />
      <div class="rail-org" title=${me.org?.name}>${me.org?.name}</div>
      <div class="rail-nav">
        ${NAV.filter((g) => !(present && g.admin)).map((g) => {
          const items = g.items.filter((i) => !i.perm || can(i.perm));
          if (items.length === 0) return null;
          return html`<div class="rail-group" key=${g.group}>
            <h6>${g.group}</h6>
            ${items.map((i) => {
              const n = i.badge ? counts[i.badge] : 0;
              return html`<a key=${i.path} href=${i.path} class=${route.path === i.path ? 'on' : ''} aria-current=${route.path === i.path ? 'page' : null}
                onClick=${(e) => { if (e.metaKey || e.ctrlKey) return; e.preventDefault(); navigate(i.path); }}>
                <${Icon} name=${i.icon} /><span>${i.label}</span>
                ${n > 0 && html`<em class=${i.alert ? 'badge badge-alert' : 'badge'}>${n}</em>`}
              </a>`;
            })}
          </div>`;
        })}
      </div>
      <div class="rail-foot">
        <div class=${`link-state link-${streamState}`} title="State of the live event stream from the relay">
          <i></i>${streamState === 'live' ? 'Live updates on' : streamState === 'idle' ? 'Stream closed' : streamState === 'connecting' ? 'Connecting to relay' : 'Reconnecting to relay'}
        </div>
        ${!present && html`<div class="rail-user">
          <div><b>${me.admin.display}</b><span>${ROLE_LABEL[me.admin.role] ?? me.admin.role}</span></div>
          <button type="button" class="icon-btn" title="Sign out" aria-label="Sign out" onClick=${signOut}><${Icon} name="out" /></button>
        </div>`}
        ${present && html`<button type="button" class="rail-exit" onClick=${() => setPresent(false)}><${Icon} name="screen" size=${15} />Leave presentation mode</button>`}
      </div>
    </nav>
    <div class="main">
      ${counts.simulatedPersonnel > 0 && html`<div class="ribbon">
        <b>DEMONSTRATION DATA</b>
        <span>${counts.simulatedPersonnel} simulated personnel are present in this organisation. Everything they produce carries a <${SimTag} /> tag.</span>
      </div>`}
      <${SosBanner} list=${sos.data?.sos ?? []} reload=${sos.reload} />
      <main class=${`content${route.path === '/map' ? ' content-flush' : ''}`}>
        ${Screen && allowed ? html`<${Screen} key=${route.path} route=${route} overview=${ov} sos=${sos} present=${present} setPresent=${setPresent} />`
          : html`<div class="empty"><strong>${current ? 'Your role cannot open this view' : 'There is no such view'}</strong>
              <p><a href="/" onClick=${(e) => { e.preventDefault(); navigate('/'); }}>Go to the overview</a></p></div>`}
      </main>
    </div>
  </div>`;
}

function App() {
  const [phase, setPhase] = useState('boot');
  const [bootError, setBootError] = useState('');
  const boot = async () => {
    try {
      const st = await get('/state');
      if (!st.bootstrapped) return setPhase('setup');
      try {
        const me = await get('/me');
        session.me = me;
        session.csrf = me.csrf;
        openStream();
        setPhase('app');
      } catch (e) {
        if (e.status === 401) setPhase('login');
        else throw e;
      }
    } catch (e) { setBootError(errText(e)); setPhase('error'); }
  };
  useEffect(() => { boot(); }, []);
  useBus('signed_out', () => { session.me = null; closeStream(); setPhase('login'); });
  const signedOut = () => { session.me = null; session.csrf = ''; closeStream(); setPhase('login'); };

  return html`
    ${phase === 'boot' && html`<div class="boot">Sentinel Command</div>`}
    ${phase === 'error' && html`<div class="boot"><div>${bootError}</div><${Button} icon="refresh" onClick=${() => { setPhase('boot'); boot(); }}>Try again<//></div>`}
    ${phase === 'setup' && html`<${Setup} onDone=${boot} />`}
    ${phase === 'login' && html`<${Login} onDone=${boot} />`}
    ${phase === 'app' && html`<${Shell} onSignedOut=${signedOut} />`}
    <${Toasts} />`;
}

void api; void Tag;
render(html`<${App} />`, document.getElementById('app'));
