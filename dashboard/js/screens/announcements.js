import { html, useState } from '../lib.js';
import { get, post, can, useLive, toast, errText, fmtDate } from '../core.js';
import { PageHead, Button, Field, Tag, Empty, LoadState, Note } from '../ui.js';

const PRIORITIES = [
  { value: 'routine', label: 'Routine', tone: 'neutral', about: 'Delivered quietly.' },
  { value: 'priority', label: 'Priority', tone: 'ok', about: 'Normal notification.' },
  { value: 'immediate', label: 'Immediate', tone: 'warn', about: 'Prominent notification.' },
  { value: 'flash', label: 'Flash', tone: 'alert', about: 'Highest precedence. Interrupts the recipient.' },
];
const pr = (v) => PRIORITIES.find((p) => p.value === v) ?? PRIORITIES[0];

export function Announcements() {
  const q = useLive(() => get('/announcements'), []);
  const [f, setF] = useState({ title: '', body: '', priority: 'routine' });
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const allow = can('announce');
  const publish = async () => {
    if (!f.title.trim() || !f.body.trim()) return setErr('A title and a message are both required.');
    setBusy(true); setErr('');
    try {
      await post('/announcements', { title: f.title.trim(), body: f.body.trim(), priority: f.priority });
      toast('Published');
      setF({ title: '', body: '', priority: 'routine' });
      q.reload();
    } catch (e) { setErr(errText(e)); }
    setBusy(false);
  };

  return html`
    <${PageHead} title="Announcements" sub="Broadcasts from command to every enrolled device in the organisation." />
    <div class="grid-compose">
      <section class="panel">
        <header class="panel-head"><h2>Compose</h2></header>
        <${Note} tone="warn" icon="info">
          <strong>Not end-to-end encrypted.</strong> Announcements are organisational broadcasts. They are protected in transit by TLS and stored on the relay in readable form.
          Do not put anything here that belongs in an encrypted conversation. Devices label them the same way.
        <//>
        <div class="form">
          <${Field} label="Title"><input maxlength="120" disabled=${!allow} value=${f.title} onInput=${(e) => setF({ ...f, title: e.target.value })} /><//>
          <${Field} label="Message" hint=${`${f.body.length} of 2000 characters`}>
            <textarea rows="7" maxlength="2000" disabled=${!allow} value=${f.body} onInput=${(e) => setF({ ...f, body: e.target.value })}></textarea>
          <//>
          <div class="field">
            <span class="field-label">Precedence</span>
            <div class="choices">
              ${PRIORITIES.map((p) => html`<label key=${p.value} class=${`choice choice-${p.tone}${f.priority === p.value ? ' on' : ''}`}>
                <input type="radio" name="priority" value=${p.value} disabled=${!allow} checked=${f.priority === p.value} onChange=${() => setF({ ...f, priority: p.value })} />
                <b>${p.label}</b><small>${p.about}</small>
              </label>`)}
            </div>
          </div>
          ${err && html`<div class="form-error" role="alert">${err}</div>`}
          <div class="btn-row">
            <${Button} kind="primary" icon="announce" busy=${busy} disabled=${!allow} title=${allow ? '' : 'Your role cannot publish announcements'} onClick=${publish}>Publish to all devices<//>
          </div>
        </div>
      </section>

      <section class="panel">
        <header class="panel-head"><h2>History</h2><span class="muted">${q.data?.announcements.length ?? 0} published</span></header>
        <${LoadState} q=${q}>${() => (q.data.announcements.length === 0 ? html`<${Empty} title="Nothing published yet">Announcements you publish are kept here.<//>` : html`
          <ul class="ann-list">
            ${q.data.announcements.map((a) => html`<li key=${a.id}>
              <header><${Tag} tone=${pr(a.priority).tone}>${pr(a.priority).label}<//><b>${a.title}</b></header>
              <p>${a.body}</p>
              <small class="muted">${fmtDate(a.ts)}, published by ${a.created_by}. TLS in transit, not end-to-end encrypted.</small>
            </li>`)}
          </ul>`)}<//>
      </section>
    </div>`;
}
