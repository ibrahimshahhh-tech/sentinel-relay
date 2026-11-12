import { html, useState, useEffect } from '../lib.js';
import { get, useBus, attempt, errText, fmtDate, detailText } from '../core.js';
import { PageHead, Button, Tag, Empty, Note, Mono } from '../ui.js';

const ACTOR_TONE = { admin: 'ok', device: 'neutral', system: 'warn' };

export function Audit() {
  const [entries, setEntries] = useState(null);
  const [error, setError] = useState(null);
  const [more, setMore] = useState(true);
  const [fresh, setFresh] = useState(0);
  const [verify, setVerify] = useState(null);
  const [verifying, setVerifying] = useState(false);
  const [busy, setBusy] = useState(false);

  const loadFirst = () => get('/audit').then((r) => { setEntries(r.entries); setMore(r.entries.length === 200); setFresh(0); setError(null); }, setError);
  useEffect(() => { loadFirst(); }, []);
  useBus('audit', () => setFresh((n) => n + 1));

  const older = async () => {
    setBusy(true);
    const r = await attempt(() => get(`/audit?before=${entries.at(-1).seq}`));
    if (r) { setEntries([...entries, ...r.entries]); setMore(r.entries.length === 200); }
    setBusy(false);
  };
  const runVerify = async () => {
    setVerifying(true);
    try { setVerify({ ...(await get('/audit/verify')), at: Date.now() }); } catch (e) { setVerify({ failed: errText(e) }); }
    setVerifying(false);
  };

  return html`
    <${PageHead} title="Audit log" sub="Every state change by administrators, devices and the relay itself. Each entry carries the hash of the one before it.">
      <${Button} icon="refresh" onClick=${loadFirst}>Refresh<//>
      <${Button} kind="primary" icon="link" busy=${verifying} onClick=${runVerify}>Verify chain<//>
    <//>

    ${verify && (verify.failed ? html`<${Note} tone="warn">Verification could not run. ${verify.failed}<//>`
      : verify.ok ? html`<${Note} tone="ok" icon="check"><strong>Chain intact.</strong> ${verify.entries} entries were recomputed from the first to the last and every hash matches. Checked at ${fmtDate(verify.at)}.${verify.head ? html` Head: entry ${verify.head.seq}, hash <span class="mono">${verify.head.hash.slice(0, 16)}</span>. Note it somewhere off this laptop to catch later deletion.` : ''}<//>`
      : verify.reason === 'truncated_or_rewritten_head' ? html`<${Note} tone="alert" icon="sos"><strong>Newest entries missing.</strong> The relay recorded entry ${verify.brokenAt} as the end of the log, and it is no longer there with the same hash. Entries were deleted or rewritten after they were written. ${verify.entries} entries remain.<//>`
      : html`<${Note} tone="alert" icon="sos"><strong>Chain broken at entry ${verify.brokenAt}.</strong> ${verify.entries} entries were checked. The stored hash of entry ${verify.brokenAt} does not match its content or its predecessor, which means the log was altered after it was written.<//>`)}

    ${fresh > 0 && html`<button type="button" class="fresh" onClick=${loadFirst}>${fresh} new ${fresh === 1 ? 'entry' : 'entries'} since this page loaded. Show them.</button>`}

    <section class="panel panel-flush">
      ${error && !entries ? html`<${Empty} title="Could not load the audit log">${errText(error)}<//>`
        : !entries ? html`<div class="empty"><span class="spinner"></span></div>`
        : entries.length === 0 ? html`<${Empty} title="The audit log is empty" />` : html`
        <table class="table table-tight">
          <thead><tr><th class="right">Seq</th><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th><th>Hash</th></tr></thead>
          <tbody>
            ${entries.map((e) => html`<tr key=${e.seq} class=${verify && verify.ok === false && e.seq === verify.brokenAt ? 'row-critical' : ''}>
              <td class="mono right muted">${e.seq}</td>
              <td class="mono nowrap">${fmtDate(e.ts)}:${String(new Date(e.ts).getSeconds()).padStart(2, '0')}</td>
              <td class="nowrap"><${Tag} tone=${ACTOR_TONE[e.actor_type]}>${e.actor_type}<//> ${e.actor}</td>
              <td><${Mono}>${e.action}<//></td>
              <td class="mono muted">${e.target ?? ''}</td>
              <td class="muted">${detailText(e.detail)}</td>
              <td class="mono muted" title=${e.hash}>${e.hash.slice(0, 12)}</td>
            </tr>`)}
          </tbody>
        </table>`}
    </section>
    ${entries && entries.length > 0 && html`<div class="pager">
      <span class="muted">Showing ${entries.length} entries, sequence ${entries.at(-1).seq} to ${entries[0].seq}.</span>
      ${more ? html`<${Button} busy=${busy} onClick=${older}>Load older entries<//>` : html`<span class="muted">This is the start of the log.</span>`}
    </div>`}`;
}
