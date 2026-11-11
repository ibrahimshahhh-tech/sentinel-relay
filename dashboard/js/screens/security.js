// Security scorecard produced by the red team suite, plus the live attack feed of a run.
import { html, useState, useEffect, useRef } from '../lib.js';
import { get, post, can, bus, useLive, useBus, toast, errText, fmtDate, fmtTime, sentence } from '../core.js';
import { PageHead, Button, Tag, Empty, LoadState, Note, Severity, Segmented, Icon, Mono } from '../ui.js';

// The feed lives outside the component so it survives moving between screens during a run.
const run = { active: false, total: 0, items: [], startedAt: 0, finished: null };
bus.on('redteam', (e) => {
  if (!e || typeof e !== 'object') return;
  if (e.type === 'start') Object.assign(run, { active: true, total: Number(e.total) || 0, items: [], startedAt: Date.now(), finished: null });
  else if (e.type === 'test') { run.active = true; run.items.push({ ...e, at: Date.now() }); }
  else if (e.type === 'done') { run.active = false; run.finished = { code: e.code, at: Date.now() }; }
  bus.emit('redteam_view');
});

const OUTCOME = {
  pass: { text: 'blocked', cls: 'blocked' },
  fail: { text: 'SUCCEEDED', cls: 'succeeded' },
  error: { text: 'test error', cls: 'neutral' },
  skipped: { text: 'skipped', cls: 'neutral' },
};
const RESULT_TONE = { pass: 'ok', fail: 'alert', error: 'warn', skipped: 'neutral' };
const RESULT_LABEL = { pass: 'Blocked', fail: 'Attack succeeded', error: 'Test error', skipped: 'Skipped' };
const STATUS_TONE = { open: 'alert', fixed: 'ok', accepted: 'warn' };
const when = (v) => { const t = typeof v === 'number' ? v : Date.parse(v); return Number.isFinite(t) ? fmtDate(t) : String(v); };

function Feed() {
  const [, bump] = useState(0);
  useBus('redteam_view', () => bump((n) => n + 1));
  const box = useRef(null);
  useEffect(() => { if (box.current) box.current.scrollTop = box.current.scrollHeight; });
  if (!run.active && run.items.length === 0 && !run.finished) return null;
  const done = run.items.length;
  const breaches = run.items.filter((i) => i.result === 'fail').length;
  return html`<section class="panel feed-panel">
    <header class="panel-head">
      <h2>${run.active ? 'Red team run in progress' : 'Last run in this session'}</h2>
      <span class="muted">${done}${run.total ? ` of ${run.total}` : ''} attacks, ${breaches} succeeded${run.finished ? `, finished ${fmtTime(run.finished.at)}${run.finished.code ? ` with exit code ${run.finished.code}` : ''}` : ''}</span>
    </header>
    ${run.total > 0 && html`<div class="progress" role="progressbar" aria-valuemin="0" aria-valuemax=${run.total} aria-valuenow=${done}><i style=${`width:${Math.min(100, (done / run.total) * 100)}%`}></i></div>`}
    <div class="feed" ref=${box}>
      ${run.items.length === 0 && html`<p class="muted">Waiting for the first attack. The suite boots its own isolated relay first.</p>`}
      ${run.items.map((i, n) => {
        const o = OUTCOME[i.result] ?? { text: String(i.result), cls: 'neutral' };
        return html`<div key=${n} class=${`feed-row feed-${o.cls}`}>
          <span class="mono muted">${fmtTime(i.at)}</span>
          <span class="feed-attack">ATTACK</span>
          <span class="feed-title"><b>${i.title ?? i.id}</b>${i.category && html`<small>${i.category}</small>`}${i.detail && html`<small class="feed-detail">${i.detail}</small>`}</span>
          <span class=${`feed-outcome feed-outcome-${o.cls}`}>${o.text}</span>
        </div>`;
      })}
    </div>
  </section>`;
}

function Finding({ f }) {
  const [open, setOpen] = useState(f.status === 'open');
  return html`<li class=${`finding${open ? ' open' : ''}`}>
    <button type="button" class="finding-head" onClick=${() => setOpen(!open)} aria-expanded=${open}>
      <${Icon} name=${open ? 'down' : 'chevron'} size=${15} />
      <${Severity} level=${f.severity} />
      <span class="finding-title"><b>${f.title}</b><small><${Mono}>${f.id}<//> ${f.component}</small></span>
      <${Tag} tone=${STATUS_TONE[f.status] ?? 'neutral'}>${sentence(f.status)}<//>
    </button>
    ${open && html`<dl class="kv finding-body">
      ${f.impact && html`<div><dt>Impact</dt><dd>${f.impact}</dd></div>`}
      ${f.remediation && html`<div><dt>Remediation</dt><dd>${f.remediation}</dd></div>`}
      ${f.fix && html`<div><dt>Fix applied</dt><dd>${f.fix}</dd></div>`}
      ${f.testCase && html`<div><dt>Test case</dt><dd class="mono">${f.testCase}</dd></div>`}
      ${f.discovered && html`<div><dt>Discovered</dt><dd>${f.discovered}</dd></div>`}
      ${f.retest && html`<div><dt>Retest</dt><dd>${RESULT_LABEL[f.retest.result] ?? f.retest.result ?? 'Not retested'}${f.retest.at ? `, ${when(f.retest.at)}` : ''}</dd></div>`}
    </dl>`}
  </li>`;
}

export function Security() {
  const q = useLive(() => get('/security/scorecard'), []);
  const [filter, setFilter] = useState('all');
  const [notInstalled, setNotInstalled] = useState(false);
  const [starting, setStarting] = useState(false);
  const [, bump] = useState(0);
  useBus('redteam_view', () => { bump((n) => n + 1); if (!run.active) q.reload(); });
  const allow = can('security');
  const running = run.active || q.data?.running;

  const start = async () => {
    setStarting(true);
    try {
      await post('/security/run');
      Object.assign(run, { active: true, total: 0, items: [], startedAt: Date.now(), finished: null });
      bus.emit('redteam_view');
    } catch (e) {
      if (e.status === 501) setNotInstalled(true);
      else if (e.code === 'already_running') { run.active = true; toast('A run is already in progress. Its results will appear here.'); bus.emit('redteam_view'); }
      else toast(errText(e), 'error');
    }
    setStarting(false);
  };

  return html`
    <${PageHead} title="Security" sub="Results of the red team suite: scripted attacks against an isolated copy of this relay, and the findings they produced.">
      <${Button} kind="primary" icon="play" busy=${starting} disabled=${!allow || running} title=${!allow ? 'Your role cannot run the red team suite' : running ? 'A run is in progress' : ''} onClick=${start}>
        ${running ? 'Run in progress' : 'Run red team suite'}
      <//>
    <//>
    ${notInstalled && html`<${Note} tone="warn">
      <strong>The red team suite is not installed on this relay.</strong> The relay looked for <${Mono}>redteam/run.ts<//> in the project folder and did not find it, so nothing was run.
    <//>`}
    <${Feed} />
    <${LoadState} q=${q}>${() => {
      const d = q.data;
      if (!d.available) {
        return html`<section class="panel"><${Empty} title="No scorecard yet">
          The red team suite has not produced a result on this relay. No score is shown because none has been measured.
          ${allow ? ' Run the suite to generate one.' : ''}
        <//></section>`;
      }
      const s = d.summary ?? {};
      const tests = Array.isArray(d.tests) ? d.tests : [];
      const findings = Array.isArray(d.findings) ? d.findings : [];
      const shown = tests.filter((t) => filter === 'all' || t.result === filter);
      const cats = [...new Set(shown.map((t) => t.category ?? 'Other'))];
      const n = (r) => tests.filter((t) => t.result === r).length;
      return html`
        <section class="score">
          <div class="score-main">
            <span>Posture</span>
            <b>${s.posture ?? 'Not stated'}</b>
            <small>${d.generatedAt ? `Generated ${when(d.generatedAt)}` : 'Generation time not recorded'}${d.target ? `, target ${d.target}` : ''}</small>
          </div>
          <div><span>Score</span><b>${s.score ?? 'n/a'}</b><small>as computed by the suite</small></div>
          <div><span>Attacks blocked</span><b>${s.passed ?? n('pass')}<i> of ${s.total ?? tests.length}</i></b><small>${s.skipped ?? n('skipped')} skipped, ${s.errored ?? n('error')} errored</small></div>
          <div class=${(s.failed ?? n('fail')) > 0 ? 'bad' : ''}><span>Attacks succeeded</span><b>${s.failed ?? n('fail')}</b><small>each one is a finding</small></div>
          <div class=${(s.openFindings ?? 0) > 0 ? 'bad' : ''}><span>Open findings</span><b>${s.openFindings ?? findings.filter((f) => f.status === 'open').length}</b><small>${s.fixedFindings ?? findings.filter((f) => f.status === 'fixed').length} fixed and retested</small></div>
        </section>

        <h2 class="section-title">Findings <span class="muted">${findings.length}</span></h2>
        ${findings.length === 0 ? html`<section class="panel"><${Empty} title="No findings recorded">The suite did not record any finding in this scorecard.<//></section>`
          : html`<ul class="finding-list">${findings.map((f) => html`<${Finding} key=${f.id} f=${f} />`)}</ul>`}

        <div class="section-row">
          <h2 class="section-title">Test cases <span class="muted">${tests.length}</span></h2>
          <${Segmented} value=${filter} onChange=${setFilter} options=${[
            { value: 'all', label: 'All', count: tests.length }, { value: 'pass', label: 'Blocked', count: n('pass') },
            { value: 'fail', label: 'Succeeded', count: n('fail') }, { value: 'error', label: 'Errors', count: n('error') }, { value: 'skipped', label: 'Skipped', count: n('skipped') }]} />
        </div>
        <section class="panel panel-flush">
          ${shown.length === 0 ? html`<${Empty} title="No test cases match" />` : html`
          <table class="table table-tight">
            <thead><tr><th>ID</th><th>Attack</th><th>Standard</th><th>Outcome</th><th>Detail</th><th class="right">Time</th></tr></thead>
            <tbody>
              ${cats.map((c) => html`
                <tr class="group-row" key=${'c' + c}><td colspan="6">${c}</td></tr>
                ${shown.filter((t) => (t.category ?? 'Other') === c).map((t) => html`<tr key=${t.id}>
                  <td class="mono nowrap">${t.id}</td>
                  <td>${t.title}</td>
                  <td class="muted">${t.standard ?? ''}</td>
                  <td><${Tag} tone=${RESULT_TONE[t.result] ?? 'neutral'}>${RESULT_LABEL[t.result] ?? t.result}<//></td>
                  <td class="muted">${t.detail ?? ''}</td>
                  <td class="mono right muted nowrap">${t.durationMs != null ? `${t.durationMs} ms` : ''}</td>
                </tr>`)}`)}
            </tbody>
          </table>`}
        </section>
        <p class="foot-note">Outcome wording: an attack that was blocked is a passing test. An attack that succeeded is a failing test and a security finding.</p>`;
    }}<//>`;
}
