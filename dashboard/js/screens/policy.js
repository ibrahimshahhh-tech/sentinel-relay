// Organisation policy editor. Every key of the relay's policy is editable here.
import { html, useState, useEffect } from '../lib.js';
import { get, put, can, session, toast, errText, duration, words } from '../core.js';
import { PageHead, Button, Note, Empty } from '../ui.js';

const ANDROID = { 26: '8.0', 27: '8.1', 28: '9', 29: '10', 30: '11', 31: '12', 32: '12L', 33: '13', 34: '14', 35: '15', 36: '16' };
const EXPIRY = [[0, 'Off, messages are kept until deleted'], [300, '5 minutes'], [3600, '1 hour'], [28800, '8 hours'], [86400, '1 day'], [604800, '1 week'], [2592000, '30 days']];

// kind: num (with unit and scale to the stored value), bool, select
const SECTIONS = [
  { title: 'Sessions and enrolment', keys: {
    sessionTtlSec: { label: 'Device session length', help: 'How long a device stays signed in before it must prove its hardware key again.', kind: 'num', unit: 'minutes', scale: 60, min: 5, max: 1440 },
    enrolTokenTtlSec: { label: 'Enrolment token lifetime', help: 'How long an enrolment or recovery QR code stays valid after it is issued.', kind: 'num', unit: 'minutes', scale: 60, min: 1, max: 10080 },
  } },
  { title: 'Device requirements', keys: {
    requireDeviceLock: { label: 'Require a screen lock', help: 'A device without a PIN, password or biometric lock is reported as a high severity finding.', kind: 'bool' },
    blockCompromisedDevices: { label: 'Block compromised devices', help: 'When on, a device with a high or critical posture finding (root, tampering, debugger) is marked blocked instead of warned.', kind: 'bool' },
    minAndroidSdk: { label: 'Oldest supported Android', help: 'Devices below this API level are reported as unsupported.', kind: 'num', unit: 'API level', scale: 1, min: 1, max: 200, note: (v) => (ANDROID[v] ? `Android ${ANDROID[v]}` : '') },
    minPatchAgeDays: { label: 'Oldest accepted security patch', help: 'A device whose security patch level is older than this is reported.', kind: 'num', unit: 'days old', scale: 1, min: 0, max: 3650 },
  } },
  { title: 'Messages and attachments', keys: {
    defaultMessageExpirySec: { label: 'Disappearing messages by default', help: 'Default timer applied to new conversations on devices. People can still choose another timer.', kind: 'select', options: EXPIRY },
    envelopeTtlSec: { label: 'Undelivered message retention', help: 'How long the relay keeps an encrypted message for a device that is offline. After this it is deleted unread.', kind: 'num', unit: 'days', scale: 86400, min: 1, max: 365 },
    blobTtlSec: { label: 'Attachment retention', help: 'How long encrypted attachments stay on the relay for download.', kind: 'num', unit: 'days', scale: 86400, min: 1, max: 365 },
    maxBlobBytes: { label: 'Largest attachment', help: 'Upload size limit for one encrypted attachment.', kind: 'num', unit: 'MB', scale: 1048576, min: 1, max: 900 },
  } },
  { title: 'Location sharing', keys: {
    maxShareHours: { label: 'Longest location share', help: 'The longest period a person can choose when they share their location with command.', kind: 'num', unit: 'hours', scale: 1, min: 1, max: 168 },
    defaultShareIntervalSec: { label: 'Default update interval', help: 'How often a sharing device reports its position unless the person picks another rate.', kind: 'num', unit: 'seconds', scale: 1, min: 1, max: 3600 },
    minShareIntervalSec: { label: 'Fastest update interval', help: 'Devices cannot report more often than this.', kind: 'num', unit: 'seconds', scale: 1, min: 1, max: 3600 },
    locationRetentionHours: { label: 'Position history retention', help: 'Shared positions older than this are deleted from the relay.', kind: 'num', unit: 'hours', scale: 1, min: 1, max: 8760 },
  } },
  { title: 'Emergency', keys: {
    sosEscalationSec: { label: 'SOS escalation interval', help: 'If nobody acknowledges an SOS within this time it escalates one level, up to level 3. From level 1 every commander is alerted.', kind: 'num', unit: 'seconds', scale: 1, min: 10, max: 3600 },
  } },
  { title: 'Privacy on the device', keys: {
    screenSecurity: { label: 'Block screenshots and screen recording', help: 'The app hides its content from screenshots, recordings and the recent apps view.', kind: 'bool' },
    genericNotifications: { label: 'Hide content in notifications', help: 'Notifications say that a message arrived, without the sender or the text.', kind: 'bool' },
  } },
];
const KNOWN = new Set(SECTIONS.flatMap((s) => Object.keys(s.keys)));

function Control({ k, meta, value, onChange, disabled, error }) {
  if (meta.kind === 'bool') {
    return html`<label class="switch"><input type="checkbox" checked=${!!value} disabled=${disabled} onChange=${(e) => onChange(e.target.checked)} /><i></i><span>${value ? 'On' : 'Off'}</span></label>`;
  }
  if (meta.kind === 'select') {
    const opts = meta.options.some(([v]) => v === value) ? meta.options : [...meta.options, [value, duration(value)]];
    return html`<select value=${value} disabled=${disabled} onChange=${(e) => onChange(Number(e.target.value))}>${opts.map(([v, l]) => html`<option value=${v}>${l}</option>`)}</select>`;
  }
  const shown = Number.isFinite(value) ? Math.round((value / meta.scale) * 100) / 100 : '';
  return html`<div class=${`num${error ? ' num-error' : ''}`}>
    <input type="number" id=${`pol-${k}`} min=${meta.min} max=${meta.max} step="1" value=${shown} disabled=${disabled}
      onInput=${(e) => onChange(e.target.value === '' ? NaN : Math.round(Number(e.target.value) * meta.scale))} />
    <span>${meta.unit}</span>
  </div>`;
}

export function Policy() {
  const [saved, setSaved] = useState(session.me.policy);
  const [draft, setDraft] = useState(session.me.policy);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const allow = can('policy');
  useEffect(() => { get('/me').then((me) => { session.me = me; setSaved(me.policy); setDraft(me.policy); }).catch(() => {}); }, []);

  const changed = Object.keys(draft).filter((k) => draft[k] !== saved[k]);
  const problems = {};
  for (const s of SECTIONS) for (const [k, m] of Object.entries(s.keys)) {
    if (m.kind !== 'num' || !(k in draft)) continue;
    const v = draft[k] / m.scale;
    if (!Number.isFinite(v) || v < m.min || v > m.max) problems[k] = `Enter ${m.min} to ${m.max} ${m.unit}.`;
  }
  if (!problems.minShareIntervalSec && !problems.defaultShareIntervalSec && draft.defaultShareIntervalSec < draft.minShareIntervalSec) problems.defaultShareIntervalSec = 'The default cannot be faster than the fastest allowed interval.';
  const invalid = Object.keys(problems).length > 0;

  const save = async () => {
    setBusy(true); setErr('');
    try {
      const body = Object.fromEntries(changed.map((k) => [k, draft[k]]));
      const r = await put('/org/policy', body);
      session.me.policy = r.policy;
      setSaved(r.policy); setDraft(r.policy);
      toast(`Policy saved. ${changed.length} setting${changed.length === 1 ? '' : 's'} changed and pushed to devices.`);
    } catch (e) { setErr(errText(e)); }
    setBusy(false);
  };
  const extra = Object.keys(draft).filter((k) => !KNOWN.has(k));

  return html`
    <${PageHead} title="Policy" sub="Rules the relay enforces and pushes to every device. Changes take effect immediately and are audited.">
      ${changed.length > 0 && html`<span class="muted">${changed.length} unsaved change${changed.length === 1 ? '' : 's'}</span>`}
      <${Button} disabled=${changed.length === 0 || busy} onClick=${() => { setDraft(saved); setErr(''); }}>Discard<//>
      <${Button} kind="primary" icon="check" busy=${busy} disabled=${!allow || changed.length === 0 || invalid} title=${allow ? '' : 'Only an owner can change policy'} onClick=${save}>Save policy<//>
    <//>
    ${!allow && html`<${Note} icon="lock">Your role can read the policy. Only an owner can change it.<//>`}
    ${err && html`<div class="form-error" role="alert">${err}</div>`}
    <div class="policy">
      ${SECTIONS.map((s) => html`<section class="panel" key=${s.title}>
        <header class="panel-head"><h2>${s.title}</h2></header>
        ${Object.entries(s.keys).filter(([k]) => k in draft).map(([k, m]) => html`<div key=${k} class=${`setting${draft[k] !== saved[k] ? ' changed' : ''}`}>
          <div class="setting-text">
            <b>${m.label}</b>
            <p>${m.help}</p>
            ${problems[k] ? html`<p class="setting-error">${problems[k]}</p>`
              : m.kind === 'num' && html`<p class="setting-now">${m.note?.(draft[k]) || (/Sec$/.test(k) && draft[k] >= 60 ? `Equals ${duration(draft[k])}.` : '')}</p>`}
          </div>
          <${Control} k=${k} meta=${m} value=${draft[k]} disabled=${!allow} error=${problems[k]} onChange=${(v) => setDraft({ ...draft, [k]: v })} />
        </div>`)}
      </section>`)}
      ${extra.length > 0 && html`<section class="panel">
        <header class="panel-head"><h2>Other settings</h2></header>
        ${extra.map((k) => html`<div key=${k} class=${`setting${draft[k] !== saved[k] ? ' changed' : ''}`}>
          <div class="setting-text"><b>${words(k)}</b><p>This setting is reported by the relay and has no description in this version of the dashboard.</p></div>
          <${Control} k=${k} meta=${typeof draft[k] === 'boolean' ? { kind: 'bool' } : { kind: 'num', unit: '', scale: 1, min: 0, max: 1e9 }} value=${draft[k]} disabled=${!allow} onChange=${(v) => setDraft({ ...draft, [k]: v })} />
        </div>`)}
      </section>`}
    </div>`;
}

void Empty;
