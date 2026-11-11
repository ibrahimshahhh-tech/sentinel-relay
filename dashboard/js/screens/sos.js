import { html, useState } from '../lib.js';
import { post, can, useBus, useTick, attempt, fmtDate, fmtTime, clock, coord, navigate, sosNotes, sentence } from '../core.js';
import { PageHead, Button, SimTag, Tag, Empty, LoadState, Note, Icon } from '../ui.js';
import { ResolveSos } from '../app.js';

const STATUS_TONE = { active: 'alert', acknowledged: 'warn', resolved: 'ok', cancelled: 'neutral' };

export function Sos({ sos }) {
  useTick(1000);
  const [resolving, setResolving] = useState(null);
  const [, bump] = useState(0);
  useBus('sos_note', () => bump((n) => n + 1));
  const allow = can('sos');

  return html`
    <${PageHead} title="SOS" sub="Emergency alerts raised from devices. An alert opens a high-rate location share and escalates until command acknowledges it." />
    <${LoadState} q=${sos}>${() => {
      const all = sos.data.sos;
      const active = all.filter((s) => s.status === 'active' || s.status === 'acknowledged');
      const past = all.filter((s) => s.status === 'resolved' || s.status === 'cancelled');
      return html`
        ${active.length === 0 ? html`<section class="panel"><${Empty} title="No active alerts">When someone raises an SOS it appears here and as a banner on every screen.<//></section>` : html`
          <div class="sos-cards">
            ${active.map((s) => {
              const duress = s.kind === 'duress';
              const notes = sosNotes.get(s.id) ?? [];
              return html`<section key=${s.id} class=${`sos-card${duress ? ' duress' : ''}${s.status === 'acknowledged' ? ' acked' : ''}`}>
                <header>
                  <div class="sos-kind"><${Icon} name="sos" size=${18} />${duress ? 'Duress alert' : 'SOS'}</div>
                  <${Tag} tone=${STATUS_TONE[s.status]}>${sentence(s.status)}<//>
                </header>
                <h2>${s.callsign} ${s.simulated && html`<${SimTag} />`}</h2>
                <p class="muted">${s.name}</p>
                <dl class="kv">
                  <div><dt>Elapsed</dt><dd class="mono big">${clock(Date.now() - s.started_at)}</dd></div>
                  <div><dt>Escalation</dt><dd>Level ${s.level} of 3. ${s.level === 0 ? 'Emergency contacts and unit leads notified.' : 'Every commander notified.'}</dd></div>
                  <div><dt>Raised</dt><dd>${fmtTime(s.started_at)}</dd></div>
                  <div><dt>Last position</dt><dd class="mono">${coord(s.lastLat, s.lastLon)}</dd></div>
                  ${s.ack_by && html`<div><dt>Acknowledged</dt><dd>by ${s.ack_by} at ${fmtTime(s.ack_at)}</dd></div>`}
                </dl>
                ${duress && html`<${Note} tone="alert" icon="lock">Duress is silent. The device shows nothing, cancelling on the device has no effect, and the person is not told when command responds.<//>`}
                ${notes.map((n) => html`<p class="sos-note" key=${n.ts}><span class="mono">${fmtTime(n.ts)}</span> ${sentence(n.note)}.</p>`)}
                <div class="btn-row">
                  <${Button} icon="locate" onClick=${() => navigate(`/map?focus=${s.pid}`)}>Show on map<//>
                  ${s.status === 'active' && html`<${Button} kind="danger" disabled=${!allow} onClick=${() => attempt(async () => { await post(`/sos/${s.id}/ack`); sos.reload(); }, 'Acknowledged')}>Acknowledge<//>`}
                  <${Button} disabled=${!allow} onClick=${() => setResolving(s)}>Resolve with note<//>
                </div>
              </section>`;
            })}
          </div>`}

        <h2 class="section-title">History</h2>
        <section class="panel panel-flush">
          ${past.length === 0 ? html`<${Empty} title="No past alerts" />` : html`
          <table class="table">
            <thead><tr><th>Kind</th><th>Person</th><th>Raised</th><th>Outcome</th><th>Duration</th><th>Level reached</th><th>Note</th></tr></thead>
            <tbody>${past.map((s) => html`<tr key=${s.id}>
              <td><${Tag} tone=${s.kind === 'duress' ? 'alert-soft' : 'neutral'}>${s.kind === 'duress' ? 'Duress' : 'SOS'}<//></td>
              <td><b>${s.callsign}</b> ${s.simulated && html`<${SimTag} />`}<div class="sub">${s.name}</div></td>
              <td class="nowrap">${fmtDate(s.started_at)}</td>
              <td><${Tag} tone=${STATUS_TONE[s.status]}>${s.status === 'cancelled' ? 'Cancelled on device' : 'Resolved'}<//>${s.ack_by && html`<div class="sub">acknowledged by ${s.ack_by}</div>`}</td>
              <td class="mono">${s.resolved_at ? clock(s.resolved_at - s.started_at) : ''}</td>
              <td>${s.level}</td>
              <td class="muted">${s.note ?? ''}</td>
            </tr>`)}</tbody>
          </table>`}
        </section>
        ${resolving && html`<${ResolveSos} sos=${resolving} onClose=${() => setResolving(null)} onDone=${sos.reload} />`}`;
    }}<//>`;
}
