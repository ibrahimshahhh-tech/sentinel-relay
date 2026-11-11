// Units, channels and groups managed by command.
import { html, useState } from '../lib.js';
import { get, post, del, can, useLive, attempt, toast, errText, fmtDate } from '../core.js';
import { PageHead, Button, Modal, Field, SimTag, Tag, Empty, LoadState, Confirm, Note, E2eeStatement, Icon } from '../ui.js';

const KINDS = [
  { kind: 'unit', label: 'Units', one: 'Unit', about: 'Operational teams. Unit members see each other on the map, and unit owners and posters are alerted to SOS.' },
  { kind: 'channel', label: 'Channels', one: 'Channel', about: 'Broadcast channels. Owners and posters send, members read.' },
  { kind: 'group', label: 'Groups', one: 'Group', about: 'Group conversations where every member can send.' },
];
const ROLES = [['member', 'Member'], ['poster', 'Poster'], ['owner', 'Owner']];

function CreateGroup({ onClose, onCreated }) {
  const [name, setName] = useState('');
  const [kind, setKind] = useState('unit');
  const [err, setErr] = useState('');
  const save = async () => {
    if (!name.trim()) return setErr('Give it a name.');
    try {
      const r = await post('/groups', { name: name.trim(), kind });
      toast('Created');
      onCreated(r.id); onClose();
    } catch (e) { setErr(errText(e)); }
  };
  return html`<${Modal} title="Create unit, channel or group" onClose=${onClose}
    footer=${html`<${Button} onClick=${onClose}>Cancel<//><${Button} kind="primary" onClick=${save}>Create<//>`}>
    <div class="form">
      <${Field} label="Name"><input maxlength="60" value=${name} onInput=${(e) => setName(e.target.value)} onKeyDown=${(e) => { if (e.key === 'Enter') save(); }} /><//>
      <${Field} label="Kind" hint=${KINDS.find((k) => k.kind === kind).about}>
        <select value=${kind} onChange=${(e) => setKind(e.target.value)}>${KINDS.map((k) => html`<option value=${k.kind}>${k.one}</option>`)}</select>
      <//>
      ${err && html`<div class="form-error" role="alert">${err}</div>`}
    </div>
  <//>`;
}

export function Groups() {
  const q = useLive(() => get('/groups'), ['audit']);
  const people = useLive(() => get('/personnel'), []);
  const [sel, setSel] = useState(null);
  const [creating, setCreating] = useState(false);
  const [deleting, setDeleting] = useState(null);
  const [removing, setRemoving] = useState(null);
  const [add, setAdd] = useState({ pid: '', role: 'member' });
  const allow = can('groups');

  return html`
    <${PageHead} title="Units and channels" sub="Structures that command creates and maintains for the organisation.">
      <${Button} kind="primary" icon="plus" disabled=${!allow} title=${allow ? '' : 'Your role cannot manage units'} onClick=${() => setCreating(true)}>Create<//>
    <//>
    <${LoadState} q=${q}>${() => {
      const groups = q.data.groups;
      const g = groups.find((x) => x.id === sel) ?? groups[0] ?? null;
      const editable = g && !!g.managed && allow;
      const candidates = (people.data?.personnel ?? []).filter((p) => p.status === 'active' && !g?.members.some((m) => m.pid === p.pid));
      const simPids = new Set((people.data?.personnel ?? []).filter((p) => p.simulated).map((p) => p.pid));
      const change = (body, ok) => attempt(async () => { await post(`/groups/${g.id}/members`, body); q.reload(); }, ok);
      return html`
        <div class="split">
          <aside class="panel panel-flush split-list">
            ${groups.length === 0 && html`<${Empty} title="Nothing here yet">Create a unit to place personnel in teams.<//>`}
            ${KINDS.map((k) => {
              const list = groups.filter((x) => x.kind === k.kind);
              if (list.length === 0) return null;
              return html`<div key=${k.kind}>
                <h6 class="list-head">${k.label}<span>${list.length}</span></h6>
                ${list.map((x) => html`<button type="button" key=${x.id} class=${`list-item${g?.id === x.id ? ' on' : ''}`} onClick=${() => { setSel(x.id); setAdd({ pid: '', role: 'member' }); }}>
                  <span><b>${x.name}</b>${!x.managed && html` <${Tag} tone="neutral">Private<//>`}</span>
                  <small>${x.members.length} member${x.members.length === 1 ? '' : 's'}</small>
                </button>`)}
              </div>`;
            })}
          </aside>

          <div class="split-main">
            <${Note}>
              Every membership change is announced to the members inside the conversation and written to the audit log. Nobody can be added silently.
              Private groups created by personnel cannot be modified from command.
            <//>
            ${g && html`<section class="panel panel-flush">
              <header class="panel-head panel-head-pad">
                <div><h2>${g.name}</h2><p class="muted">${KINDS.find((k) => k.kind === g.kind)?.one ?? g.kind}, created ${fmtDate(g.created_at)} by ${g.created_by}. Key epoch ${g.epoch}.</p></div>
                ${g.managed ? html`<${Button} small icon="trash" kind="danger-quiet" disabled=${!allow} onClick=${() => setDeleting(g)}>Delete<//>` : html`<${Tag} tone="neutral">Private, read only<//>`}
              </header>
              ${!g.managed && html`<div class="panel-pad"><${Note} icon="lock">This group was created by personnel on their own devices. Command can see that it exists and who is in it, and cannot add, remove or delete.<//></div>`}
              ${g.members.length === 0 ? html`<${Empty} title="No members">Add people below.<//>` : html`
                <table class="table">
                  <thead><tr><th>Callsign</th><th>Name</th><th>Role in ${KINDS.find((k) => k.kind === g.kind)?.one.toLowerCase() ?? 'group'}</th><th class="right">Actions</th></tr></thead>
                  <tbody>
                    ${g.members.map((m) => html`<tr key=${m.pid}>
                      <td><b>${m.callsign}</b> ${simPids.has(m.pid) && html`<${SimTag} />`}<div class="sub mono">${m.pid}</div></td>
                      <td>${m.name}</td>
                      <td>
                        <select class="select-sm" value=${m.role} disabled=${!editable} aria-label=${`Role of ${m.callsign}`}
                          onChange=${(e) => change({ add: [{ pid: m.pid, role: e.target.value }] }, 'Role changed')}>
                          ${ROLES.map(([v, l]) => html`<option value=${v}>${l}</option>`)}
                        </select>
                      </td>
                      <td class="right actions"><${Button} small disabled=${!editable} onClick=${() => setRemoving(m)}>Remove<//></td>
                    </tr>`)}
                  </tbody>
                </table>`}
              ${g.managed ? html`<div class="add-row">
                <select value=${add.pid} disabled=${!editable} onChange=${(e) => setAdd({ ...add, pid: e.target.value })} aria-label="Person to add">
                  <option value="">Add a person</option>
                  ${candidates.map((p) => html`<option value=${p.pid}>${p.callsign}, ${p.name}${p.simulated ? ' (SIM)' : ''}</option>`)}
                </select>
                <select value=${add.role} disabled=${!editable} onChange=${(e) => setAdd({ ...add, role: e.target.value })} aria-label="Role">
                  ${ROLES.map(([v, l]) => html`<option value=${v}>${l}</option>`)}
                </select>
                <${Button} icon="plus" disabled=${!editable || !add.pid} onClick=${async () => { if (await change({ add: [add] }, 'Member added')) setAdd({ pid: '', role: 'member' }); }}>Add member<//>
              </div>` : null}
            </section>`}
            <${E2eeStatement} />
          </div>
        </div>
        ${deleting && html`<${Confirm} title=${`Delete ${deleting.name}`} danger confirmLabel="Delete" onClose=${() => setDeleting(null)}
          body=${html`<p>This removes the ${deleting.kind} and its ${deleting.members.length} memberships. Members are notified on their devices. Message history already on devices is not touched.</p>`}
          onConfirm=${() => attempt(async () => { await del(`/groups/${deleting.id}`); setSel(null); q.reload(); }, 'Deleted')} />`}
        ${removing && html`<${Confirm} title=${`Remove ${removing.callsign}`} confirmLabel="Remove member" onClose=${() => setRemoving(null)}
          body=${html`<p>Remove ${removing.name} from ${g.name}? The remaining members are told, and their devices rotate the group key so ${removing.callsign} cannot read new messages.</p>`}
          onConfirm=${() => change({ remove: [removing.pid] }, 'Member removed')} />`}`;
    }}<//>
    ${creating && html`<${CreateGroup} onClose=${() => setCreating(false)} onCreated=${(id) => { setSel(id); q.reload(); }} />`}`;
}

void Icon;
