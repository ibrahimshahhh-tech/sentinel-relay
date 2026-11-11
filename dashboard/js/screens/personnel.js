// Personnel directory, enrolment and device recovery tokens.
import { html, useState, useMemo, useEffect } from '../lib.js';
import { get, post, put, can, useLive, useTick, attempt, toast, errText, ago, clock, sentence, navigate } from '../core.js';
import { PageHead, Button, Modal, Field, SimTag, Tag, Dot, Empty, LoadState, Confirm, Note, Mono, Segmented } from '../ui.js';

const ROLES = [['member', 'Member'], ['team_lead', 'Team lead'], ['commander', 'Commander']];

function qrSvg(text) {
  const qr = window.qrcode(0, 'M');
  qr.addData(text);
  qr.make();
  const n = qr.getModuleCount();
  let d = '';
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (qr.isDark(r, c)) d += `M${c + 4} ${r + 4}h1v1h-1z`;
  return { size: n + 8, d };
}

function TokenModal({ person, result, onClose, onReissue }) {
  useTick(500);
  const qr = useMemo(() => qrSvg(result.uri), [result.uri]);
  const left = result.expiresAt - Date.now();
  const expired = left <= 0;
  const copy = async (text, what) => {
    try { await navigator.clipboard.writeText(text); toast(`${what} copied`); } catch { toast('Copying is not available in this browser. Select the text instead.', 'error'); }
  };
  return html`<${Modal} wide title=${`${result.replacesExistingDevice ? 'Device recovery' : 'Enrolment'} token for ${person.callsign}`} onClose=${onClose}
    footer=${html`<${Button} icon="refresh" onClick=${onReissue}>Issue a new token<//><${Button} kind="primary" onClick=${onClose}>Done<//>`}>
    ${result.replacesExistingDevice && html`<${Note} tone="warn" icon="sos">
      <strong>This replaces an enrolled device.</strong> ${person.callsign} already has an active device. When this token is used, that device is revoked and wiped,
      a new identity key is created, and every contact is told to verify the new safety number. Use this only for a lost, broken or replaced handset.
    <//>`}
    <div class="token">
      <div class=${`qr${expired ? ' qr-expired' : ''}`}>
        <svg viewBox=${`0 0 ${qr.size} ${qr.size}`} role="img" aria-label="Enrolment QR code" shape-rendering="crispEdges"><rect width=${qr.size} height=${qr.size} fill="#fff" /><path d=${qr.d} fill="#000" /></svg>
        ${expired && html`<div class="qr-over">Expired</div>`}
      </div>
      <div class="token-side">
        <div class=${`countdown${expired ? ' expired' : left < 60000 ? ' soon' : ''}`}>
          <span>${expired ? 'This token has expired' : 'Expires in'}</span>
          ${!expired && html`<b class="mono">${clock(left)}</b>`}
        </div>
        <p class="muted">Scan with the Sentinel app on the handset. The code carries the relay address, the fingerprint of its certificate authority and a single-use token.</p>
        <${Field} label="Token"><div class="copy-row"><input class="mono" readonly value=${result.token} onFocus=${(e) => e.target.select()} /><${Button} small onClick=${() => copy(result.token, 'Token')}>Copy<//></div><//>
        <${Field} label="Enrolment link"><div class="copy-row"><input class="mono" readonly value=${result.uri} onFocus=${(e) => e.target.select()} /><${Button} small onClick=${() => copy(result.uri, 'Link')}>Copy<//></div><//>
        <p class="muted small">The token is shown once and stored only as a hash. It works one time. Issuing a new one cancels this one.</p>
      </div>
    </div>
  <//>`;
}

function PersonForm({ person, onClose, onSaved }) {
  const [f, setF] = useState({ name: person?.name ?? '', callsign: person?.callsign ?? '', role: person?.role ?? 'member', title: person?.title ?? '' });
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const on = (k) => (e) => setF({ ...f, [k]: e.target.value });
  const save = async () => {
    if (!person && (!f.name.trim() || !f.callsign.trim())) return setErr('Name and callsign are required.');
    setBusy(true); setErr('');
    try {
      if (person) await put(`/personnel/${person.pid}`, { role: f.role, title: f.title });
      else await post('/personnel', { name: f.name.trim(), callsign: f.callsign.trim(), role: f.role, title: f.title.trim() });
      toast(person ? 'Saved' : 'Person created');
      onSaved(); onClose();
    } catch (e) { setErr(errText(e)); setBusy(false); }
  };
  return html`<${Modal} title=${person ? `Edit ${person.callsign}` : 'Create person'} onClose=${onClose}
    footer=${html`<${Button} onClick=${onClose}>Cancel<//><${Button} kind="primary" busy=${busy} onClick=${save}>${person ? 'Save changes' : 'Create person'}<//>`}>
    <div class="form">
      ${!person && html`<div class="form-row">
        <${Field} label="Full name"><input maxlength="80" value=${f.name} onInput=${on('name')} /><//>
        <${Field} label="Callsign" hint="Stored in capitals."><input class="mono upper" maxlength="24" value=${f.callsign} onInput=${on('callsign')} /><//>
      </div>`}
      <div class="form-row">
        <${Field} label="Role" hint=${f.role === 'commander' ? 'Commanders see every shared position and receive escalated SOS alerts.' : f.role === 'team_lead' ? 'Team leads are notified of SOS alerts in their units.' : ''}>
          <select value=${f.role} onChange=${on('role')}>${ROLES.map(([v, l]) => html`<option value=${v}>${l}</option>`)}</select>
        <//>
        <${Field} label="Title"><input maxlength="60" value=${f.title} onInput=${on('title')} placeholder="For example: Field officer" /><//>
      </div>
      ${!person && html`<p class="muted small">A personnel ID is generated by the relay. The person has no device until an enrolment token is issued and used.</p>`}
      ${err && html`<div class="form-error" role="alert">${err}</div>`}
    </div>
  <//>`;
}

export function Personnel() {
  const q = useLive(() => get('/personnel'), ['presence', 'device', 'share']);
  const [filter, setFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [editing, setEditing] = useState(null); // person or 'new'
  const [suspending, setSuspending] = useState(null);
  const [token, setToken] = useState(null); // { person, result }
  const allow = can('personnel');
  useEffect(() => { const t = setInterval(q.reload, 20000); return () => clearInterval(t); }, []);

  const issue = async (p) => {
    const result = await attempt(() => post(`/personnel/${p.pid}/enrol-token`));
    if (result) { setToken({ person: p, result }); q.reload(); }
  };
  const setStatus = (p, status) => attempt(async () => { await put(`/personnel/${p.pid}`, { status }); q.reload(); }, status === 'active' ? 'Reactivated' : 'Suspended');

  return html`
    <${PageHead} title="Personnel" sub="Directory of people in the organisation, their roles and their enrolled devices.">
      <${Button} kind="primary" icon="plus" disabled=${!allow} title=${allow ? '' : 'Your role cannot manage personnel'} onClick=${() => setEditing('new')}>Create person<//>
    <//>
    <${LoadState} q=${q}>${() => {
      const all = q.data.personnel;
      const counts = { all: all.length, active: all.filter((p) => p.status === 'active').length, suspended: all.filter((p) => p.status === 'suspended').length, unenrolled: all.filter((p) => !p.device).length };
      const s = search.trim().toLowerCase();
      const rows = all.filter((p) => (filter === 'all' || (filter === 'unenrolled' ? !p.device : p.status === filter))
        && (!s || `${p.callsign} ${p.name} ${p.pid} ${p.title}`.toLowerCase().includes(s)));
      return html`
        <div class="toolbar">
          <${Segmented} value=${filter} onChange=${setFilter} options=${[
            { value: 'all', label: 'All', count: counts.all }, { value: 'active', label: 'Active', count: counts.active },
            { value: 'suspended', label: 'Suspended', count: counts.suspended }, { value: 'unenrolled', label: 'No device', count: counts.unenrolled }]} />
          <input class="search" type="search" placeholder="Search callsign, name or ID" value=${search} onInput=${(e) => setSearch(e.target.value)} />
        </div>
        <section class="panel panel-flush">
          ${rows.length === 0 ? html`<${Empty} title=${all.length === 0 ? 'No personnel yet' : 'Nobody matches'}>${all.length === 0 ? 'Create a person, then issue an enrolment token to connect their handset.' : 'Change the filter or the search text.'}<//>` : html`
          <table class="table">
            <thead><tr><th>Callsign</th><th>Name</th><th>Role</th><th>Units</th><th>Device</th><th>Status</th><th class="right">Actions</th></tr></thead>
            <tbody>
              ${rows.map((p) => html`<tr key=${p.pid} class=${p.status === 'suspended' ? 'dim' : ''}>
                <td><b>${p.callsign}</b> ${p.simulated && html`<${SimTag} />`}<div class="sub mono">${p.pid}</div></td>
                <td class="nowrap">${p.name}<div class="sub">${p.title || 'No title'}</div></td>
                <td>${sentence(p.role)}</td>
                <td>${p.units.length === 0 ? html`<span class="muted">None</span>` : p.units.map((u) => html`<span class="chip" key=${u.id}>${u.name}${u.role !== 'member' ? `, ${u.role}` : ''}</span>`)}</td>
                <td>${p.device ? html`<${Dot} tone=${p.device.online ? 'ok' : 'muted'} label=${p.device.online ? 'Online' : `Seen ${ago(p.device.lastSeen)}`} /><div class="sub">${p.device.model ?? 'Unknown model'}</div>`
                  : html`<span class="muted">${p.pendingToken ? 'Token issued, not used yet' : 'Not enrolled'}</span>`}
                  ${p.device && p.pendingToken && html`<div class="sub warn-text">Recovery token pending</div>`}</td>
                <td>${p.status === 'active' ? html`<${Tag} tone="ok">Active<//>` : html`<${Tag} tone="warn">Suspended<//>`}
                  ${p.sharing && html` <${Tag} tone="neutral" title="Sharing location with command now">Sharing<//>`}</td>
                <td class="right actions">
                  <${Button} small icon="key" disabled=${!allow || p.status !== 'active'} title=${p.status !== 'active' ? 'Reactivate before issuing a token' : p.device ? 'Issue a recovery token that replaces the current device' : 'Issue an enrolment token'}
                    onClick=${() => issue(p)}>${p.device ? 'Recover device' : 'Enrol'}<//>
                  <${Button} small icon="edit" title="Edit role and title" disabled=${!allow} onClick=${() => setEditing(p)}>Edit<//>
                  ${p.status === 'active'
                    ? html`<${Button} small disabled=${!allow} onClick=${() => setSuspending(p)}>Suspend<//>`
                    : html`<${Button} small disabled=${!allow} onClick=${() => setStatus(p, 'active')}>Reactivate<//>`}
                </td>
              </tr>`)}
            </tbody>
          </table>`}
        </section>`;
    }}<//>
    ${editing && html`<${PersonForm} person=${editing === 'new' ? null : editing} onClose=${() => setEditing(null)} onSaved=${q.reload} />`}
    ${suspending && html`<${Confirm} title=${`Suspend ${suspending.callsign}`} danger confirmLabel="Suspend" onClose=${() => setSuspending(null)}
      body=${html`<p>Suspending ${suspending.name} ends every session on their devices immediately and closes their live connections. Their devices stay enrolled and they can be reactivated later.</p>`}
      onConfirm=${() => setStatus(suspending, 'suspended')} />`}
    ${token && html`<${TokenModal} person=${token.person} result=${token.result} onClose=${() => setToken(null)} onReissue=${() => issue(token.person)} />`}`;
}

void Mono; void navigate;
