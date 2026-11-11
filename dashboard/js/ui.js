// Shared interface pieces: icons, buttons, dialogs, tags, tables.
import { html, useState, useEffect, useRef } from './lib.js';
import { bus, errText } from './core.js';

// Line icons, 24 px grid, 1.6 stroke, round joins.
const P = {
  overview: 'M4 5h7v6H4zM13 5h7v9h-7zM4 13h7v6H4zM13 16h7v3h-7z',
  map: 'M9 4 3.5 6v14L9 18l6 2 5.5-2V4L15 6 9 4zM9 4v14M15 6v14',
  sos: 'M12 3.5 21 19.5H3L12 3.5zM12 10v4.5M12 17v.2',
  incident: 'M12 3.5l7 2.6v5.4c0 4.3-2.9 7.6-7 9-4.1-1.4-7-4.7-7-9V6.1l7-2.6zM12 8.5v4.2M12 15.6v.2',
  announce: 'M4 10v4h3l6 4V6l-6 4H4zM16.5 9.5a3.5 3.5 0 0 1 0 5M18.8 7a7 7 0 0 1 0 10',
  people: 'M9 11a3.2 3.2 0 1 0 0-6.4A3.2 3.2 0 0 0 9 11zM3.5 19.5c.4-3.2 2.6-5 5.5-5s5.100 1.800 5.500 5M16 5a3 3 0 0 1 0 5.800M17.500 14.800c1.800.500 2.800 2 3 4.200',
  units: 'M12 4v4M6 16v-3h12v3M12 8v5M4 16h4v4H4zM10 16h4v4h-4zM16 16h4v4h-4zM10 4h4v4h-4z',
  device: 'M8 3.5h8a1.500 1.500 0 0 1 1.500 1.500v14a1.500 1.500 0 0 1-1.500 1.500H8A1.500 1.500 0 0 1 6.500 19V5A1.500 1.500 0 0 1 8 3.500zM11 17.500h2',
  policy: 'M5 7h9M18 7h1M5 12h2M11 12h8M5 17h7M16 17h3M16 5v4M9 10v4M14 15v4',
  audit: 'M7 3.500h8l3.500 3.500v13.500H7zM15 3.500V7h3.500M10 11.500h5.500M10 14.500h5.500M10 17.500h3',
  admins: 'M12 11.500a3.500 3.500 0 1 0 0-7 3.500 3.500 0 0 0 0 7zM5.500 20c.500-3.600 3-5.500 6.500-5.500s6 1.900 6.500 5.500',
  security: 'M12 3.500l7 2.600v5.400c0 4.300-2.900 7.600-7 9-4.100-1.400-7-4.700-7-9V6.100l7-2.600zM9 12l2.200 2.200L15.200 10',
  demo: 'M4 5.500h16v10.500H4zM9 20h6M12 16v4M10.500 8.800v4l3.500-2z',
  plus: 'M12 5v14M5 12h14',
  close: 'M6 6l12 12M18 6 6 18',
  check: 'M5 12.500l4.500 4.500L19 7.500',
  chevron: 'M9 6l6 6-6 6',
  down: 'M6 9l6 6 6-6',
  out: 'M14 4h4.500v16H14M10 8l-4 4 4 4M6 12h9.500',
  refresh: 'M19.500 12a7.500 7.500 0 1 1-2.300-5.400M19.500 4.500v4h-4',
  trash: 'M5 7h14M10 7V4.500h4V7M7 7l.800 12.500h8.400L17 7M10.500 10.500v6M13.500 10.500v6',
  key: 'M8 18.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zM10.5 12.5 19 4M15.5 7.5l2.5 2.5',
  lock: 'M7 10.500h10v9H7zM9 10.500V8a3 3 0 0 1 6 0v2.500',
  locate: 'M12 8.500a3.500 3.500 0 1 0 0 7 3.500 3.500 0 0 0 0-7zM12 3v3M12 18v3M3 12h3M18 12h3',
  play: 'M8 5.500v13l10.500-6.500z',
  stop: 'M7 7h10v10H7z',
  edit: 'M5 19h3.500L19 8.500 15.500 5 5 15.500V19zM13.500 7l3.500 3.500',
  info: 'M12 20.500a8.500 8.500 0 1 0 0-17 8.500 8.500 0 0 0 0 17zM12 11v5.500M12 7.800v.200',
  screen: 'M4 5h16v11H4zM8.500 20h7M4 9.500l5-4.500M20 11.500 15.500 16',
  link: 'M10 14a4 4 0 0 0 5.700 0l3-3a4 4 0 0 0-5.700-5.700L12 6.300M14 10a4 4 0 0 0-5.700 0l-3 3a4 4 0 0 0 5.700 5.700l1-1',
  filter: 'M4 6h16l-6 7v5.500l-4 1.500v-7L4 6z',
  history: 'M4.500 12a7.500 7.500 0 1 0 2.300-5.400M4.500 4.500v4h4M12 8v4.500l3 1.800',
};
export const Icon = ({ name, size = 18 }) => html`
  <svg class="icon" width=${size} height=${size} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d=${P[name] ?? ''} />
  </svg>`;

export function Button({ icon, kind = 'default', small, busy, children, ...rest }) {
  return html`<button type="button" class=${`btn btn-${kind}${small ? ' btn-sm' : ''}`} disabled=${rest.disabled || busy} ...${rest}>
    ${icon && html`<${Icon} name=${icon} size=${small ? 15 : 16} />`}${children && html`<span>${children}</span>`}
  </button>`;
}

export const SimTag = () => html`<span class="tag tag-sim" title="Simulated demonstration data, not a real person or device">SIM</span>`;
export const RealTag = () => html`<span class="tag tag-real" title="Reported by a real enrolled device">Device</span>`;
export const Tag = ({ tone = 'neutral', children, title }) => html`<span class=${`tag tag-${tone}`} title=${title}>${children}</span>`;
export const Dot = ({ tone = 'muted', label }) => html`<span class="dotline"><i class=${`dot dot-${tone}`}></i>${label}</span>`;

const SEV_TONE = { critical: 'alert', high: 'alert-soft', medium: 'warn', low: 'neutral', info: 'neutral' };
export const Severity = ({ level }) => html`<${Tag} tone=${SEV_TONE[level] ?? 'neutral'}>${level}<//>`;

export function PageHead({ title, sub, children }) {
  return html`<header class="page-head">
    <div><h1>${title}</h1>${sub && html`<p>${sub}</p>`}</div>
    <div class="page-actions">${children}</div>
  </header>`;
}

export const Note = ({ icon = 'info', tone = '', children }) => html`
  <div class=${`note ${tone ? 'note-' + tone : ''}`}><${Icon} name=${icon} size=${16} /><div>${children}</div></div>`;

export const Empty = ({ title, children }) => html`<div class="empty"><strong>${title}</strong>${children && html`<p>${children}</p>`}</div>`;

export function LoadState({ q, children }) {
  if (q.loading && !q.data) return html`<div class="empty"><span class="spinner"></span></div>`;
  if (q.error && !q.data) return html`<${Empty} title="Could not load this view">${errText(q.error)}<//>`;
  return children();
}

export function Modal({ title, onClose, children, footer, wide, tone }) {
  const ref = useRef(null);
  useEffect(() => {
    const on = (e) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', on);
    const first = ref.current?.querySelector('input:not([type=hidden]), select, textarea');
    (first ?? ref.current?.querySelector('button.btn-primary, button.btn-danger'))?.focus();
    return () => window.removeEventListener('keydown', on);
  }, []);
  return html`<div class="overlay" onMouseDown=${(e) => { if (e.target === e.currentTarget) onClose(); }}>
    <div class=${`modal${wide ? ' modal-wide' : ''}${tone ? ' modal-' + tone : ''}`} role="dialog" aria-modal="true" aria-label=${title} ref=${ref}>
      <header><h2>${title}</h2><button type="button" class="icon-btn" aria-label="Close" onClick=${onClose}><${Icon} name="close" /></button></header>
      <div class="modal-body">${children}</div>
      ${footer && html`<footer>${footer}</footer>`}
    </div>
  </div>`;
}

// A confirm dialog with an optional text field (used for revoke reason, SOS note).
export function Confirm({ title, body, confirmLabel, danger, field, onConfirm, onClose }) {
  const [value, setValue] = useState(field?.value ?? '');
  const [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true);
    const ok = await onConfirm(value.trim());
    setBusy(false);
    if (ok !== false) onClose();
  };
  return html`<${Modal} title=${title} onClose=${onClose} tone=${danger ? 'danger' : ''}
    footer=${html`<${Button} onClick=${onClose}>Cancel<//><${Button} kind=${danger ? 'danger' : 'primary'} busy=${busy} onClick=${go}>${confirmLabel}<//>`}>
    <div class="confirm-body">${body}</div>
    ${field && html`<${Field} label=${field.label} hint=${field.hint}>
      <input type="text" maxlength=${field.max ?? 120} placeholder=${field.placeholder ?? ''} value=${value} onInput=${(e) => setValue(e.target.value)}
        onKeyDown=${(e) => { if (e.key === 'Enter') go(); }} />
    <//>`}
  <//>`;
}

export const Field = ({ label, hint, error, children }) => html`
  <label class=${`field${error ? ' field-error' : ''}`}>
    <span class="field-label">${label}</span>
    ${children}
    ${(error || hint) && html`<span class="field-hint">${error || hint}</span>`}
  </label>`;

export function Segmented({ value, options, onChange }) {
  return html`<div class="segmented" role="tablist">
    ${options.map((o) => html`<button type="button" role="tab" aria-selected=${o.value === value} class=${o.value === value ? 'on' : ''} onClick=${() => onChange(o.value)}>
      ${o.label}${o.count != null && html`<em>${o.count}</em>`}
    </button>`)}
  </div>`;
}

export function Toasts() {
  const [items, set] = useState([]);
  useEffect(() => bus.on('toast', (t) => {
    set((l) => [...l.slice(-3), t]);
    setTimeout(() => set((l) => l.filter((x) => x.id !== t.id)), t.kind === 'error' ? 6500 : 3200);
  }), []);
  return html`<div class="toasts" aria-live="polite">
    ${items.map((t) => html`<div key=${t.id} class=${`toast toast-${t.kind}`}><${Icon} name=${t.kind === 'error' ? 'info' : 'check'} size=${16} />${t.text}</div>`)}
  </div>`;
}

export const Mono = ({ children, title }) => html`<span class="mono" title=${title}>${children}</span>`;

// The standing statement about what command can and cannot see.
export const E2eeStatement = () => html`<${Note} icon="lock">
  <strong>Command cannot read conversations.</strong> Direct and group messages are end-to-end encrypted between devices.
  The relay holds ciphertext only until delivery, and this dashboard shows counts, never content.
<//>`;
