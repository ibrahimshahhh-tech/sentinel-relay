import { html, useState } from '../lib.js';
import { get, post, can, useLive, attempt, ago, fmtTime, sentence, detailText, navigate } from '../core.js';
import { PageHead, Button, SimTag, Tag, Empty, LoadState, Segmented, Severity, Mono } from '../ui.js';

const SEVS = ['critical', 'high', 'medium', 'low'];
const STATUS_TONE = { open: 'warn', acknowledged: 'neutral', resolved: 'ok' };

export function Incidents() {
  const q = useLive(() => get('/incidents'), ['incident']);
  const [status, setStatus] = useState('open');
  const [sev, setSev] = useState('all');
  const allow = can('incidents');
  const act = (i, action) => attempt(async () => { await post(`/incidents/${i.id}/${action}`); q.reload(); }, action === 'ack' ? 'Acknowledged' : 'Resolved');

  return html`
    <${PageHead} title="Incidents" sub="Security and safety events raised by the relay: alerts, device findings, geofence breaches and suspicious access." />
    <${LoadState} q=${q}>${() => {
      const all = q.data.incidents;
      const n = (s) => all.filter((i) => i.status === s).length;
      const rows = all.filter((i) => (status === 'all' || i.status === status) && (sev === 'all' || i.severity === sev));
      return html`
        <div class="toolbar">
          <${Segmented} value=${status} onChange=${setStatus} options=${[
            { value: 'open', label: 'Open', count: n('open') }, { value: 'acknowledged', label: 'Acknowledged', count: n('acknowledged') },
            { value: 'resolved', label: 'Resolved', count: n('resolved') }, { value: 'all', label: 'All', count: all.length }]} />
          <label class="inline-select">Severity
            <select value=${sev} onChange=${(e) => setSev(e.target.value)}>
              <option value="all">Any</option>${SEVS.map((s) => html`<option value=${s}>${sentence(s)}</option>`)}
            </select>
          </label>
        </div>
        <section class="panel panel-flush">
          ${rows.length === 0 ? html`<${Empty} title=${status === 'open' ? 'No open incidents' : 'No incidents match'}>${all.length === 0 ? 'The relay has not raised any incident yet.' : 'Change the filters to see others.'}<//>` : html`
          <table class="table">
            <thead><tr><th>Severity</th><th>Incident</th><th>Person</th><th>Raised</th><th>Status</th><th class="right">Actions</th></tr></thead>
            <tbody>
              ${rows.map((i) => html`<tr key=${i.id} class=${i.severity === 'critical' && i.status === 'open' ? 'row-critical' : ''}>
                <td><${Severity} level=${i.severity} /></td>
                <td><b>${sentence(i.kind)}</b> ${i.simulated && html`<${SimTag} />`}<div class="sub">${detailText(i.detail) || 'No further detail'}</div></td>
                <td>${i.callsign ? html`<a href=${`/map?focus=${i.pid}`} onClick=${(e) => { e.preventDefault(); navigate(`/map?focus=${i.pid}`); }}>${i.callsign}</a><div class="sub">${i.name}</div>` : html`<span class="muted">None</span>`}</td>
                <td class="nowrap">${fmtTime(i.ts)}<div class="sub">${ago(i.ts)}</div></td>
                <td><${Tag} tone=${STATUS_TONE[i.status]}>${sentence(i.status)}<//>${i.ack_by && html`<div class="sub">by ${i.ack_by}, ${ago(i.ack_at)}</div>`}</td>
                <td class="right actions">
                  ${i.status === 'open' && html`<${Button} small disabled=${!allow} onClick=${() => act(i, 'ack')}>Acknowledge<//>`}
                  ${i.status !== 'resolved' && html`<${Button} small icon="check" disabled=${!allow} onClick=${() => act(i, 'resolve')}>Resolve<//>`}
                </td>
              </tr>`)}
            </tbody>
          </table>`}
        </section>
        <p class="foot-note">The list holds the 300 most recent incidents. Acknowledging and resolving are recorded in the audit log with your username.</p>`;
    }}<//>`;
}

void Mono;
