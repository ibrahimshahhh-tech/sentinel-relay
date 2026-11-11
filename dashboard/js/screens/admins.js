import { html, useState } from '../lib.js';
import { get, post, useLive, attempt, toast, errText, fmtDate, session } from '../core.js';
import { PageHead, Button, Modal, Field, Tag, LoadState, Confirm, Icon } from '../ui.js';

const ROLE = {
  owner: { label: 'Owner', about: 'Full control, including policy and other administrators.' },
  security_officer: { label: 'Security officer', about: 'Devices, incidents, SOS, audit and security testing.' },
  dispatcher: { label: 'Dispatcher', about: 'SOS, announcements, units and geofences.' },
  observer: { label: 'Observer', about: 'Read only.' },
};
const PERMS = [
  ['view', 'See the overview, map, directory and inventories'],
  ['sos', 'Acknowledge and resolve SOS alerts'],
  ['incidents', 'Acknowledge and resolve incidents'],
  ['announce', 'Publish announcements'],
  ['groups', 'Create units and channels, change membership'],
  ['geofences', 'Create and delete geofences'],
  ['personnel', 'Create, edit and suspend personnel, issue enrolment tokens'],
  ['devices', 'Revoke devices, end sessions, read access history'],
  ['audit', 'Read and verify the audit log'],
  ['security', 'Run the red team suite'],
  ['policy', 'Change organisation policy'],
  ['admins', 'Create and disable administrators'],
  ['demo', 'Control the demonstration simulator'],
];

function CreateAdmin({ roles, onClose, onSaved }) {
  const [f, setF] = useState({ display: '', username: '', role: 'observer', password: '' });
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const on = (k) => (e) => setF({ ...f, [k]: e.target.value });
  const save = async () => {
    if (!/^[a-z0-9._-]{3,40}$/.test(f.username.trim().toLowerCase())) return setErr('Username: 3 to 40 characters, letters, digits, dot, dash or underscore.');
    if (f.password.length < 12) return setErr('The password needs at least 12 characters.');
    setBusy(true); setErr('');
    try {
      await post('/admins', { username: f.username.trim(), display: f.display.trim() || f.username.trim(), role: f.role, password: f.password });
      toast('Administrator created');
      onSaved(); onClose();
    } catch (e) { setErr(errText(e)); setBusy(false); }
  };
  return html`<${Modal} title="Create administrator" onClose=${onClose}
    footer=${html`<${Button} onClick=${onClose}>Cancel<//><${Button} kind="primary" busy=${busy} onClick=${save}>Create administrator<//>`}>
    <div class="form">
      <div class="form-row">
        <${Field} label="Name"><input maxlength="60" value=${f.display} onInput=${on('display')} /><//>
        <${Field} label="Username"><input maxlength="40" autocomplete="off" value=${f.username} onInput=${on('username')} /><//>
      </div>
      <${Field} label="Role" hint=${ROLE[f.role]?.about}>
        <select value=${f.role} onChange=${on('role')}>${roles.map((r) => html`<option value=${r}>${ROLE[r]?.label ?? r}</option>`)}</select>
      <//>
      <${Field} label="Initial password" hint="At least 12 characters. Hand it over in person.">
        <input type="password" maxlength="200" autocomplete="new-password" value=${f.password} onInput=${on('password')} />
      <//>
      ${err && html`<div class="form-error" role="alert">${err}</div>`}
    </div>
  <//>`;
}

export function Admins() {
  const q = useLive(() => get('/admins'), []);
  const [creating, setCreating] = useState(false);
  const [disabling, setDisabling] = useState(null);
  return html`
    <${PageHead} title="Administrators" sub="Accounts that can sign in to this dashboard, and what each role is allowed to do.">
      <${Button} kind="primary" icon="plus" onClick=${() => setCreating(true)}>Create administrator<//>
    <//>
    <${LoadState} q=${q}>${() => {
      const roles = Object.keys(q.data.roles);
      const has = (role, perm) => q.data.roles[role] === '*' || q.data.roles[role]?.includes(perm);
      const known = new Set(PERMS.map(([p]) => p));
      const extra = [...new Set(roles.flatMap((r) => (Array.isArray(q.data.roles[r]) ? q.data.roles[r] : [])))].filter((p) => !known.has(p));
      return html`
        <section class="panel panel-flush">
          <table class="table">
            <thead><tr><th>Name</th><th>Username</th><th>Role</th><th>Created</th><th>State</th><th class="right">Actions</th></tr></thead>
            <tbody>${q.data.admins.map((a) => {
              const me = a.username === session.me.admin.username;
              const locked = a.locked_until > Date.now();
              return html`<tr key=${a.id} class=${a.disabled ? 'dim' : ''}>
                <td><b>${a.display}</b>${me && html` <${Tag} tone="neutral">You<//>`}</td>
                <td class="mono">${a.username}</td>
                <td>${ROLE[a.role]?.label ?? a.role}<div class="sub">${ROLE[a.role]?.about}</div></td>
                <td class="nowrap">${fmtDate(a.created_at)}</td>
                <td>${a.disabled ? html`<${Tag} tone="warn">Disabled<//>` : locked ? html`<${Tag} tone="warn" title="Five failed sign-ins. Unlocks by itself.">Locked until ${fmtDate(a.locked_until).slice(11)}<//>` : html`<${Tag} tone="ok">Active<//>`}</td>
                <td class="right actions">${!a.disabled && html`<${Button} small disabled=${me} title=${me ? 'You cannot disable your own account' : ''} onClick=${() => setDisabling(a)}>Disable<//>`}</td>
              </tr>`;
            })}</tbody>
          </table>
        </section>

        <h2 class="section-title">What each role can do</h2>
        <section class="panel panel-flush">
          <table class="table matrix">
            <thead><tr><th>Permission</th>${roles.map((r) => html`<th key=${r} class="center">${ROLE[r]?.label ?? r}</th>`)}</tr></thead>
            <tbody>
              ${[...PERMS, ...extra.map((p) => [p, p])].map(([p, text]) => html`<tr key=${p}>
                <td>${text}</td>
                ${roles.map((r) => html`<td key=${r} class="center">${has(r, p) ? html`<span class="yes" aria-label="Allowed"><${Icon} name="check" size=${16} /></span>` : html`<span class="no" aria-label="Not allowed"></span>`}</td>`)}
              </tr>`)}
            </tbody>
          </table>
        </section>
        <p class="foot-note">No role can read message content. The relay has no route that returns it.</p>
        ${creating && html`<${CreateAdmin} roles=${roles} onClose=${() => setCreating(false)} onSaved=${q.reload} />`}
        ${disabling && html`<${Confirm} title=${`Disable ${disabling.display}`} danger confirmLabel="Disable account" onClose=${() => setDisabling(null)}
          body=${html`<p>${disabling.username} is signed out everywhere and can no longer sign in. This version of the relay has no way to re-enable an account, so create a new one if access is needed again.</p>`}
          onConfirm=${() => attempt(async () => { await post(`/admins/${disabling.id}/disable`); q.reload(); }, 'Account disabled')} />`}`;
    }}<//>`;
}
