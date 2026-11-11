// Device inventory: attestation, posture, sessions, revocation, access history.
import { html, useState, useEffect } from '../lib.js';
import { get, post, can, useLive, attempt, ago, fmtDate, fmtTime, sentence } from '../core.js';
import { PageHead, Button, SimTag, Tag, Dot, Empty, LoadState, Confirm, Note, Mono, Segmented, Severity, Icon } from '../ui.js';

const ATTEST = {
  verified: { tone: 'ok', label: 'Verified', text: 'Hardware-backed key, certificate chain ends at a Google attestation root.' },
  software_only: { tone: 'warn', label: 'Software only', text: 'The key was attested by software, not by secure hardware.' },
  untrusted_root: { tone: 'warn', label: 'Untrusted root', text: 'The certificate chain does not end at a known attestation root.' },
  invalid: { tone: 'alert-soft', label: 'Invalid', text: 'The attestation could not be verified.' },
  not_provided: { tone: 'neutral', label: 'Not provided', text: 'The device did not send an attestation at enrolment.' },
};
const VERDICT = { ok: { tone: 'ok', label: 'Healthy' }, warn: { tone: 'warn', label: 'Findings' }, blocked: { tone: 'alert-soft', label: 'Blocked by policy' } };
const yn = (v) => (v === undefined || v === null ? 'Not reported' : v ? 'Yes' : 'No');
const patchLevel = (n) => (n ? String(n).replace(/^(\d{4})(\d{2})(\d{2})?$/, (_m, y, mo, d) => `${y}-${mo}${d ? '-' + d : ''}`) : 'Not reported');

function Detail({ d, allow, onRevoke, onEnd }) {
  const a = d.attestation ?? { status: 'not_provided' };
  const at = ATTEST[a.status] ?? { tone: 'neutral', label: a.status, text: '' };
  return html`<tr class="detail-row"><td colspan="8">
    <div class="detail">
      <div>
        <h3>Key attestation <${Tag} tone=${at.tone}>${at.label}<//></h3>
        <p class="muted small">${at.text}${a.reason ? ` Reason: ${a.reason}.` : ''} Checked at enrolment only. Certificate revocation is not consulted because the relay runs offline.</p>
        <dl class="kv">
          <div><dt>Status</dt><dd>${at.label}</dd></div>
          <div><dt>Security level</dt><dd>${a.securityLevel ?? 'Not reported'}</dd></div>
          <div><dt>Verified boot state</dt><dd>${a.verifiedBootState ? sentence(a.verifiedBootState) : 'Not reported'}</dd></div>
          <div><dt>Bootloader locked</dt><dd>${yn(a.deviceLocked)}</dd></div>
          <div><dt>Attested patch level</dt><dd>${patchLevel(a.osPatchLevel)}</dd></div>
          <div><dt>Reported patch level</dt><dd>${d.patch ?? 'Not reported'}</dd></div>
        </dl>
      </div>
      <div>
        <h3>Posture ${d.verdict ? html`<${Tag} tone=${VERDICT[d.verdict.level]?.tone}>${VERDICT[d.verdict.level]?.label ?? d.verdict.level}<//>` : html`<${Tag}>No report<//>`}</h3>
        <p class="muted small">Self-reported by the app${d.postureAt ? `, last ${ago(d.postureAt)}` : ''}. A fully compromised device can lie, so treat this as a signal and attestation as the evidence.</p>
        ${!d.verdict ? html`<p class="muted">This device has not sent a posture report.</p>`
          : d.verdict.findings.length === 0 ? html`<p>No findings.</p>`
          : html`<ul class="findings">${d.verdict.findings.map((f) => html`<li key=${f.code}><${Severity} level=${f.severity} /><span>${f.text}</span></li>`)}</ul>`}
      </div>
      <div>
        <h3>Identity and sessions</h3>
        <dl class="kv">
          <div><dt>Identity fingerprint</dt><dd class="mono">${d.identityFingerprint.replace(/(.{4})/g, '$1 ').trim()}</dd></div>
          <div><dt>Device ID</dt><dd class="mono">${d.id}</dd></div>
          <div><dt>Active sessions</dt><dd>${d.sessions}</dd></div>
          <div><dt>One-time prekeys left</dt><dd>${d.preKeys}</dd></div>
          <div><dt>Enrolled</dt><dd>${fmtDate(d.enrolledAt)}</dd></div>
          <div><dt>Last address</dt><dd class="mono">${d.lastIp ?? 'Unknown'}</dd></div>
          ${d.revokedAt && html`<div><dt>Revoked</dt><dd>${fmtDate(d.revokedAt)}, ${sentence(d.revokedReason ?? '')}</dd></div>`}
        </dl>
        ${!d.revokedAt && html`<div class="btn-row">
          <${Button} small disabled=${!allow || d.sessions === 0} title=${d.sessions === 0 ? 'No active sessions' : ''} onClick=${onEnd}>End sessions<//>
          <${Button} small kind="danger" icon="trash" disabled=${!allow} onClick=${onRevoke}>Revoke device<//>
        </div>`}
      </div>
    </div>
  </td></tr>`;
}

function AccessHistory({ devices }) {
  const [pid, setPid] = useState('');
  const q = useLive(() => get('/access' + (pid ? `?pid=${pid}` : '')), ['device', 'presence'], [pid]);
  const people = [...new Map(devices.map((d) => [d.pid, d])).values()].sort((a, b) => a.callsign.localeCompare(b.callsign));
  const callsign = (p) => devices.find((d) => d.pid === p)?.callsign ?? p;
  return html`
    <div class="toolbar">
      <select value=${pid} onChange=${(e) => setPid(e.target.value)} aria-label="Filter by person">
        <option value="">All personnel</option>
        ${people.map((d) => html`<option value=${d.pid}>${d.callsign}, ${d.name}</option>`)}
      </select>
      <span class="muted">Most recent 200 events: enrolments, sign-ins, failures and revocations.</span>
    </div>
    <section class="panel panel-flush">
      <${LoadState} q=${q}>${() => (q.data.access.length === 0 ? html`<${Empty} title="No access events">Sign-ins and enrolments appear here.<//>` : html`
        <table class="table table-tight">
          <thead><tr><th>Time</th><th>Person</th><th>Event</th><th>Address</th><th>Device</th><th>Detail</th></tr></thead>
          <tbody>${q.data.access.map((a) => html`<tr key=${a.id}>
            <td class="mono nowrap">${fmtTime(a.ts)}</td>
            <td>${a.pid ? html`<b>${a.callsign ?? callsign(a.pid)}</b>` : html`<span class="muted">Unknown</span>`}</td>
            <td><${Tag} tone=${/fail|revok|denied/.test(a.event) ? 'warn' : 'neutral'}>${sentence(a.event)}<//></td>
            <td class="mono">${a.ip ?? ''}</td>
            <td class="mono muted">${a.device_id ?? ''}</td>
            <td class="muted">${a.detail ?? ''}</td>
          </tr>`)}</tbody>
        </table>`)}<//>
    </section>`;
}

export function Devices() {
  const q = useLive(() => get('/devices'), ['device', 'presence']);
  const [tab, setTab] = useState('inventory');
  const [open, setOpen] = useState(null);
  const [revoking, setRevoking] = useState(null);
  const [ending, setEnding] = useState(null);
  const [showRevoked, setShowRevoked] = useState(false);
  const allow = can('devices');
  useEffect(() => { const t = setInterval(q.reload, 20000); return () => clearInterval(t); }, []);

  return html`
    <${PageHead} title="Devices" sub="Every enrolled handset, what it proved at enrolment and what it reports about itself.">
      <${Segmented} value=${tab} onChange=${setTab} options=${[{ value: 'inventory', label: 'Inventory' }, { value: 'access', label: 'Access history' }]} />
    <//>
    <${LoadState} q=${q}>${() => {
      const all = q.data.devices;
      if (tab === 'access') return allow ? html`<${AccessHistory} devices=${all} />` : html`<${Empty} title="Your role cannot read access history" />`;
      const revoked = all.filter((d) => d.revokedAt).length;
      const rows = all.filter((d) => showRevoked || !d.revokedAt);
      return html`
        <div class="toolbar">
          <span class="muted">${all.length - revoked} active, ${all.filter((d) => d.online).length} online, ${revoked} revoked</span>
          <label class="check"><input type="checkbox" checked=${showRevoked} onChange=${(e) => setShowRevoked(e.target.checked)} />Show revoked devices</label>
        </div>
        <section class="panel panel-flush">
          ${rows.length === 0 ? html`<${Empty} title="No devices enrolled">Issue an enrolment token from the personnel directory to connect a handset.<//>` : html`
          <table class="table">
            <thead><tr><th></th><th>Person</th><th>Device</th><th>Attestation</th><th>Posture</th><th>Connection</th><th>Identity fingerprint</th><th>Patch</th></tr></thead>
            <tbody>
              ${rows.map((d) => {
                const at = ATTEST[d.attestation?.status ?? 'not_provided'] ?? { tone: 'neutral', label: d.attestation?.status };
                const worst = d.verdict?.findings.length ?? 0;
                return html`
                <tr key=${d.id} class=${`clickable${d.revokedAt ? ' dim' : ''}${open === d.id ? ' open' : ''}`} onClick=${() => setOpen(open === d.id ? null : d.id)}>
                  <td class="chev"><${Icon} name=${open === d.id ? 'down' : 'chevron'} size=${15} /></td>
                  <td><b>${d.callsign}</b> ${d.simulated && html`<${SimTag} />`}<div class="sub">${d.name}</div></td>
                  <td>${d.model ?? 'Unknown model'}<div class="sub">${d.platform}${d.os ? `, ${d.os}` : ''}${d.sdk ? `, API ${d.sdk}` : ''}</div></td>
                  <td><${Tag} tone=${at.tone}>${at.label}<//>${d.attestation?.securityLevel && html`<div class="sub">${d.attestation.securityLevel}, boot ${d.attestation.verifiedBootState ?? 'unknown'}</div>`}</td>
                  <td>${d.verdict ? html`<${Tag} tone=${VERDICT[d.verdict.level]?.tone}>${VERDICT[d.verdict.level]?.label}<//><div class="sub">${worst} finding${worst === 1 ? '' : 's'}</div>` : html`<span class="muted">No report</span>`}</td>
                  <td>${d.revokedAt ? html`<${Tag} tone="alert-soft">Revoked<//><div class="sub">${sentence(d.revokedReason ?? '')}</div>`
                    : html`<${Dot} tone=${d.online ? 'ok' : 'muted'} label=${d.online ? 'Online' : 'Offline'} /><div class="sub">${d.online ? `${d.sessions} session${d.sessions === 1 ? '' : 's'}` : `Seen ${ago(d.lastSeen)}`}</div>`}</td>
                  <td><${Mono}>${d.identityFingerprint.replace(/(.{4})/g, '$1 ').trim()}<//></td>
                  <td>${d.patch ?? html`<span class="muted">Unknown</span>`}</td>
                </tr>
                ${open === d.id && html`<${Detail} d=${d} allow=${allow} onRevoke=${() => setRevoking(d)} onEnd=${() => setEnding(d)} />`}`;
              })}
            </tbody>
          </table>`}
        </section>
        <${Note}>Attestation is verified by the relay and is evidence about the key and boot state at enrolment. Posture is reported by the app and is shown as a signal. Both are stated as what they are.<//>`;
    }}<//>
    ${revoking && html`<${Confirm} title=${`Revoke device of ${revoking.callsign}`} danger confirmLabel="Revoke device" onClose=${() => setRevoking(null)}
      body=${html`<p>This ends every session, deletes queued messages for the device, and tells the app to wipe its keys and data. ${revoking.name} will need a new enrolment token to return. This cannot be undone.</p>`}
      field=${{ label: 'Reason', placeholder: 'For example: handset lost', max: 120, hint: 'Recorded in the audit log and shown in the inventory.' }}
      onConfirm=${(reason) => attempt(async () => { await post(`/devices/${revoking.id}/revoke`, reason ? { reason } : {}); q.reload(); }, 'Device revoked')} />`}
    ${ending && html`<${Confirm} title=${`End sessions for ${ending.callsign}`} confirmLabel="End sessions" onClose=${() => setEnding(null)}
      body=${html`<p>The device is disconnected and must authenticate again with its hardware-bound key. It stays enrolled and loses no data.</p>`}
      onConfirm=${() => attempt(async () => { await post(`/devices/${ending.id}/end-sessions`); q.reload(); }, 'Sessions ended')} />`}`;
}
