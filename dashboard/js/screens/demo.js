// Demonstration control: drives the simulator and the presentation mode.
import { html, useState, useEffect } from '../lib.js';
import { get, post, can, useLive, useBus, attempt, sentence, fmtTime, navigate } from '../core.js';
import { PageHead, Button, Tag, Dot, Note, SimTag, Mono, LoadState } from '../ui.js';

export function Demo({ overview, present, setPresent }) {
  const q = useLive(() => get('/demo/state'), ['presence']);
  const people = useLive(() => get('/personnel'), ['device']);
  const [state, setState] = useState({});
  const [callsign, setCallsign] = useState('');
  const [sent, setSent] = useState([]);
  useEffect(() => { if (q.data?.state && typeof q.data.state === 'object') setState(q.data.state); }, [q.data]);
  useBus('demo', (s) => { if (s && typeof s === 'object') setState(s); q.reload(); });
  useEffect(() => { const t = setInterval(q.reload, 5000); return () => clearInterval(t); }, []);

  const allow = can('demo');
  const controllers = q.data?.controllers ?? 0;
  const up = controllers > 0;
  const bots = Array.isArray(state.bots) ? state.bots.filter((b) => b && typeof b === 'object') : [];
  const sims = (people.data?.personnel ?? []).filter((p) => p.simulated);
  const targets = bots.length > 0 ? bots.map((b) => b.callsign).filter(Boolean) : sims.map((p) => p.callsign);
  const target = callsign || targets[0] || '';
  const send = async (cmd, label, body = {}) => {
    const ok = await attempt(() => post(`/demo/${cmd}`, body), `Sent: ${label}`);
    if (ok) setSent((l) => [{ cmd, label, at: Date.now() }, ...l].slice(0, 8));
  };
  const off = !allow || !up;
  const lastEvent = state.lastEvent;

  return html`
    <${PageHead} title="Demonstration" sub="Controls for the scripted exercise. Everything the simulator produces is flagged as simulated on every screen.">
      <${Button} icon="screen" kind=${present ? 'primary' : 'default'} onClick=${() => setPresent(!present)}>${present ? 'Leave presentation mode' : 'Presentation mode'}<//>
    <//>

    <${LoadState} q=${q}>${() => html`
      ${!up && html`<section class="panel sim-down">
        <h2>Simulator not running</h2>
        <p>The relay has no simulator connected, so the controls below are switched off. Start it in a terminal on this machine:</p>
        <pre class="cmd">cd backend && npm run sim</pre>
        <p class="muted">This page notices by itself when the simulator connects.</p>
      </section>`}

      <div class="grid-2">
        <section class="panel">
          <header class="panel-head"><h2>Simulator</h2><${Dot} tone=${up ? 'ok' : 'muted'} label=${up ? `Connected (${controllers})` : 'Not connected'} /></header>
          <dl class="kv">
            <div><dt>Patrol</dt><dd>${state.running === undefined ? 'Not reported' : state.running ? html`<${Tag} tone="ok">Running<//>` : html`<${Tag}>Stopped<//>`}</dd></div>
            <div><dt>Scenario</dt><dd>${state.scenario ? sentence(String(state.scenario)) : 'None'}</dd></div>
            <div><dt>Radio chatter</dt><dd>${state.chatter === undefined ? 'Not reported' : state.chatter ? 'On. Simulated personnel exchange encrypted messages.' : 'Off'}</dd></div>
            <div><dt>Last event</dt><dd>${lastEvent ? (typeof lastEvent === 'string' ? lastEvent : (lastEvent.text ?? JSON.stringify(lastEvent))) : 'None'}</dd></div>
            <div><dt>Simulated personnel</dt><dd>${overview.data?.simulatedPersonnel ?? 0} in the directory</dd></div>
          </dl>
          ${bots.length > 0 && html`<ul class="bots">
            ${bots.map((b) => html`<li key=${b.pid ?? b.callsign}><${Dot} tone=${b.online ? 'ok' : 'muted'} label=${b.callsign ?? 'Unnamed'} /> <${SimTag} /> <${Mono}>${b.pid ?? ''}<//></li>`)}
          </ul>`}
        </section>

        <section class="panel">
          <header class="panel-head"><h2>Presentation mode</h2><${Tag} tone=${present ? 'ok' : 'neutral'}>${present ? 'On' : 'Off'}<//></header>
          <p>For projecting. Enlarges all type, and hides the administration section and the account controls in the navigation rail. The demonstration ribbon and every SIM tag stay visible.</p>
          <div class="btn-row">
            <${Button} icon="screen" kind=${present ? 'default' : 'primary'} onClick=${() => setPresent(!present)}>${present ? 'Leave presentation mode' : 'Enter presentation mode'}<//>
            <${Button} icon="map" onClick=${() => navigate('/map')}>Open live map<//>
          </div>
        </section>
      </div>

      <h2 class="section-title">Scenario controls</h2>
      ${!allow && html`<${Note} icon="lock">Your role cannot control the simulator.<//>`}
      <div class="demo-grid">
        <div class="demo-card">
          <b>Patrol</b><p>Simulated teams walk their routes around the demonstration area and share positions.</p>
          <div class="btn-row"><${Button} icon="play" kind="primary" disabled=${off} onClick=${() => send('start_patrol', 'Start patrol')}>Start patrol<//>
            <${Button} icon="stop" disabled=${off} onClick=${() => send('stop', 'Stop')}>Stop<//></div>
        </div>
        <div class="demo-card">
          <b>Radio chatter</b><p>Simulated personnel exchange end-to-end encrypted messages. Command sees counts only.</p>
          <div class="btn-row"><${Button} disabled=${off} onClick=${() => send('chatter_on', 'Chatter on')}>Chatter on<//>
            <${Button} disabled=${off} onClick=${() => send('chatter_off', 'Chatter off')}>Chatter off<//></div>
        </div>
        <div class="demo-card">
          <b>Trigger SOS</b><p>One simulated person raises an SOS. The alarm banner appears on every screen.</p>
          <div class="btn-row">
            <select value=${target} disabled=${off || targets.length === 0} onChange=${(e) => setCallsign(e.target.value)} aria-label="Callsign">
              ${targets.length === 0 && html`<option value="">No simulated personnel</option>`}
              ${targets.map((c) => html`<option value=${c}>${c}</option>`)}
            </select>
            <${Button} kind="danger" icon="sos" disabled=${off || !target} onClick=${() => send('trigger_sos', `SOS from ${target}`, { callsign: target })}>Trigger SOS<//>
          </div>
        </div>
        <div class="demo-card">
          <b>Geofence breach</b><p>A simulated person walks into the restricted sector and raises an incident.</p>
          <div class="btn-row"><${Button} disabled=${off} onClick=${() => send('geofence_breach', 'Geofence breach')}>Trigger breach<//></div>
        </div>
        <div class="demo-card">
          <b>Message the operator</b><p>A simulated teammate sends an encrypted message to the presenter's real handset.</p>
          <div class="btn-row"><${Button} disabled=${off} onClick=${() => send('message_operator', 'Message operator')}>Send message<//></div>
        </div>
        <div class="demo-card">
          <b>Reset</b><p>Stops the scenario, resolves simulated alerts and returns the teams to their start positions.</p>
          <div class="btn-row"><${Button} icon="refresh" disabled=${off} onClick=${() => send('reset', 'Reset')}>Reset demonstration<//></div>
        </div>
      </div>

      ${sent.length > 0 && html`
        <h2 class="section-title">Commands sent from this page</h2>
        <section class="panel panel-flush"><table class="table table-tight"><tbody>
          ${sent.map((s) => html`<tr key=${s.at}><td class="mono muted nowrap">${fmtTime(s.at)}</td><td>${s.label}</td><td class="mono muted">${s.cmd}</td><td class="muted">Accepted by the relay and forwarded to the simulator</td></tr>`)}
        </tbody></table></section>`}
    `}<//>`;
}
