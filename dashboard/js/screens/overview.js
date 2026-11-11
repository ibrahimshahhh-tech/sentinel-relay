import { html, useState } from '../lib.js';
import { get, can, useLive, useBus, useTick, navigate, fmtTime, ago, clock, sentence, duration, detailText, session } from '../core.js';
import { PageHead, SimTag, Severity, Empty, E2eeStatement, Tag, Mono, Icon } from '../ui.js';

const go = (path) => (e) => { e.preventDefault(); navigate(path); };

function Stat({ label, value, hint, tone, to }) {
  return html`<a class=${`stat${tone ? ' stat-' + tone : ''}`} href=${to} onClick=${go(to)}>
    <span>${label}</span><b>${value ?? '0'}</b><small>${hint}</small>
  </a>`;
}

export function Overview({ overview, sos }) {
  useTick(1000);
  const o = overview.data ?? {};
  const inc = useLive(() => get('/incidents'), ['incident']);
  const hasAudit = can('audit');
  const audit = useLive(() => (hasAudit ? get('/audit') : Promise.resolve({ entries: [] })), hasAudit ? ['audit'] : []);
  // Roles without audit access still see activity that arrives while the page is open.
  const [liveAudit, setLiveAudit] = useState([]);
  useBus('audit', (e) => { if (!hasAudit) setLiveAudit((l) => [e, ...l].slice(0, 12)); });

  const active = (sos.data?.sos ?? []).filter((s) => s.status === 'active' || s.status === 'acknowledged');
  const open = (inc.data?.incidents ?? []).filter((i) => i.status === 'open').slice(0, 7);
  const activity = hasAudit ? (audit.data?.entries ?? []).slice(0, 12) : liveAudit;
  const server = session.me?.server;

  return html`
    <${PageHead} title="Overview" sub=${`${session.me?.org?.name ?? ''}. Relay up for ${duration(Math.floor((o.uptimeSec ?? 0) / 60) * 60) || 'under a minute'}.`}>
      ${server && html`<div class="head-meta"><span>Device endpoint</span><${Mono}>${server.lanUrl}<//></div>`}
    <//>

    <section class="stats">
      <${Stat} label="Active SOS" value=${o.activeSos} tone=${o.activeSos > 0 ? 'alert' : ''} hint="Active or acknowledged" to="/sos" />
      <${Stat} label="Open incidents" value=${o.openIncidents} tone=${o.openIncidents > 0 ? 'warn' : ''} hint="Awaiting acknowledgement" to="/incidents" />
      <${Stat} label="Personnel" value=${o.personnel} hint=${`${o.onDuty ?? 0} checked in for duty`} to="/personnel" />
      <${Stat} label="Devices online" value=${`${o.online ?? 0} / ${o.enrolledDevices ?? 0}`} hint="Connected of enrolled" to="/devices" />
      <${Stat} label="Sharing location" value=${o.sharing} hint="Active, time-boxed shares" to="/map" />
      <${Stat} label="Units" value=${o.units} hint="Managed by command" to="/units" />
    </section>

    <div class="grid-2">
      <section class="panel">
        <header class="panel-head"><h2>Active SOS</h2><a href="/sos" onClick=${go('/sos')}>All alerts</a></header>
        ${active.length === 0 ? html`<${Empty} title="No active SOS">Alerts raised from a device appear here and across every screen.<//>` : html`
          <ul class="rows">
            ${active.map((s) => html`<li key=${s.id} class="row row-alert">
              <${Tag} tone="alert">${s.kind === 'duress' ? 'Duress' : 'SOS'}<//>
              <div class="row-main"><b>${s.callsign}</b> <span class="muted">${s.name}</span> ${s.simulated && html`<${SimTag} />`}
                <small>${s.status === 'acknowledged' ? `Acknowledged by ${s.ack_by}` : 'Not acknowledged'}, escalation level ${s.level}</small></div>
              <${Mono}>${clock(Date.now() - s.started_at)}<//>
              <a class="row-link" href=${`/map?focus=${s.pid}`} onClick=${go(`/map?focus=${s.pid}`)} title="Show on map"><${Icon} name="locate" size=${16} /></a>
            </li>`)}
          </ul>`}
      </section>

      <section class="panel">
        <header class="panel-head"><h2>Open incidents</h2><a href="/incidents" onClick=${go('/incidents')}>All incidents</a></header>
        ${open.length === 0 ? html`<${Empty} title="No open incidents">Security and safety events that need an operator are listed here.<//>` : html`
          <ul class="rows">
            ${open.map((i) => html`<li key=${i.id} class="row">
              <${Severity} level=${i.severity} />
              <div class="row-main"><b>${sentence(i.kind)}</b> ${i.callsign && html`<span class="muted">${i.callsign}</span>`} ${i.simulated && html`<${SimTag} />`}
                <small>${detailText(i.detail)}</small></div>
              <span class="muted nowrap">${ago(i.ts)}</span>
            </li>`)}
          </ul>`}
      </section>
    </div>

    <div class="grid-2 grid-2-wide">
      <section class="panel">
        <header class="panel-head"><h2>Recent activity</h2>${hasAudit && html`<a href="/audit" onClick=${go('/audit')}>Audit log</a>`}</header>
        ${activity.length === 0 ? html`<${Empty} title="No activity yet">${hasAudit ? 'Every state change is recorded in the audit log.' : 'Your role sees activity that arrives while this page is open.'}<//>` : html`
          <table class="table table-tight">
            <tbody>
              ${activity.map((e) => html`<tr key=${e.seq ?? e.ts + e.action}>
                <td class="mono muted nowrap">${fmtTime(e.ts)}</td>
                <td><${Mono}>${e.action}<//></td>
                <td class="muted">${e.actor_type ?? e.actorType}: ${e.actor}</td>
                <td class="mono muted ellipsis">${e.target ?? ''}</td>
              </tr>`)}
            </tbody>
          </table>`}
      </section>

      <section class="panel">
        <header class="panel-head"><h2>Message traffic</h2></header>
        <dl class="kv kv-big">
          <div><dt>Relayed in the last 24 hours</dt><dd>${o.relayedLast24h ?? 0}</dd></div>
          <div><dt>Encrypted envelopes queued for delivery</dt><dd>${o.queuedEnvelopes ?? 0}</dd></div>
        </dl>
        <${E2eeStatement} />
      </section>
    </div>`;
}
