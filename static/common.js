// Shared helpers. Data only ever reaches the page as text nodes and
// attributes set through h(); HTML strings are never built.
'use strict';

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const TOOL_NAMES = { opengrep: 'OpenGrep', trivy: 'Trivy', 'trivy-config': 'Trivy configuration', trufflehog: 'TruffleHog', snyk: 'Snyk' };
const SCAN_TYPES = [
  ['sats', 'Code analysis', 'OpenGrep finds insecure code patterns'],
  ['sbom', 'Dependencies', 'Trivy finds packages with known vulnerabilities'],
  ['secret', 'Secrets', 'TruffleHog finds passwords, keys and tokens'],
  ['config', 'Configuration', 'Trivy finds unsafe settings in Docker, Terraform and Kubernetes files'],
  ['snyk', 'Snyk', 'Sends code to Snyk for code and dependency analysis'],
];
const FP_STATUS = {
  PENDING_OPERATOR: ['Waiting for operator', 'tag-warn'],
  PENDING_ADMIN: ['Waiting for admin', 'tag-warn'],
  APPROVED_FP: ['Accepted', 'tag-ok'],
  OPERATOR_REJECTED: ['Rejected', 'tag-bad'],
  ADMIN_REJECTED: ['Rejected', 'tag-bad'],
  REVERTED_TO_TP: ['Reverted', 'tag-info'],
};

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith('on')) el.addEventListener(key.slice(2), value);
    else if (key === 'class') el.className = value;
    else if (key in el && typeof value !== 'string') el[key] = value;
    else el.setAttribute(key, value === true ? '' : value);
  }
  el.append(...children.flat(Infinity).filter(c => c !== null && c !== undefined && c !== false));
  return el;
}

const $ = id => document.getElementById(id);
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

// Runs the function once typing has paused.
function debounce(action, wait = 250) {
  let timer = null;
  return () => { clearTimeout(timer); timer = setTimeout(action, wait); };
}
// Filters in the address, as in #sbom?repository=owner/name
const hashParams = () => new URLSearchParams(location.hash.split('?')[1] || '');

async function api(path, { method = 'GET', body } = {}) {
  const headers = { Accept: 'application/json' };
  if (method !== 'GET') headers['X-CSRF-Token'] = document.querySelector('meta[name="csrf-token"]').content;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let response;
  try {
    response = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch (e) {
    throw new Error('The server cannot be reached');
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (data.code === 'AUTH_REQUIRED') location.assign('/auth/login');
    if (data.code === 'PASSWORD_CHANGE_REQUIRED') location.assign('/auth/change-password');
    throw new Error(data.message || 'The request failed');
  }
  return data;
}

function toast(message, bad) {
  let box = $('toasts');
  if (!box) document.body.append(box = h('div', { id: 'toasts', class: 'toasts', role: 'status', 'aria-live': 'polite' }));
  const item = h('div', { class: 'toast' + (bad ? ' toast-bad' : '') }, message);
  box.append(item);
  setTimeout(() => item.remove(), bad ? 8000 : 4500);
}

// Runs an action with its button disabled, and reports failures.
async function busy(button, action) {
  if (button) button.disabled = true;
  try { return await action(); } catch (e) { toast(e.message, true); return undefined; } finally { if (button) button.disabled = false; }
}

// Shows a dialog. `onSubmit` may throw to keep it open with a message.
function openDialog({ title, body, submit, danger, onSubmit, wide, extra }) {
  const error = h('div', { class: 'notice notice-bad', role: 'alert', hidden: true });
  const button = submit && h('button', { class: 'btn ' + (danger ? 'btn-danger' : 'btn-primary'), type: 'submit' }, submit);
  const dialog = h('dialog', { class: wide ? 'wide' : '' });
  const form = h('form', {
    onsubmit: async event => {
      event.preventDefault();
      if (!onSubmit) return;
      button.disabled = true;
      error.hidden = true;
      try { await onSubmit(new FormData(form)); dialog.close(); } catch (e) { error.textContent = e.message; error.hidden = false; }
      button.disabled = false;
    },
  },
  h('div', { class: 'dialog-head' }, title),
  h('div', { class: 'dialog-body' }, body, error),
  h('div', { class: 'dialog-foot' }, extra ? extra(dialog) : null,
    h('button', { class: 'btn', type: 'button', onclick: () => dialog.close() }, submit ? 'Cancel' : 'Close'), button));
  dialog.append(form);
  dialog.addEventListener('close', () => dialog.remove());
  document.body.append(dialog);
  dialog.showModal();
  return dialog;
}

function field(label, input, help) {
  return h('label', { class: 'field' }, h('span', {}, label), input, help && h('small', {}, help));
}

function checkbox(name, label, help, props) {
  return h('label', { class: 'check' }, h('input', { type: 'checkbox', name, ...props }),
    h('span', {}, label, help && h('small', {}, help)));
}

function select(name, options, current, props) {
  return h('select', { name, ...props }, options.map(([value, label]) =>
    h('option', { value, selected: value === current }, label)));
}

function formatDate(value) {
  if (!value) return 'Never';
  const iso = /(Z|[+-]\d\d:\d\d)$/.test(value) ? value : value + 'Z';
  const date = new Date(iso);
  return isNaN(date) ? String(value) : date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

const titleCase = text => text.charAt(0).toUpperCase() + text.slice(1).toLowerCase();
const severityDot = level => h('span', { class: `dot sev-${level.toLowerCase()}` });
const severityLabel = level => h('span', { class: 'sev' }, severityDot(level), titleCase(level));

function severityCounts(counts) {
  const present = SEVERITIES.filter(s => counts[s]);
  if (!present.length) return h('span', { class: 'muted' }, 'None');
  return h('span', { class: 'counts' }, present.map(s =>
    h('span', { title: `${counts[s]} ${s.toLowerCase()}` }, severityDot(s), `${counts[s]} ${s.toLowerCase()}`)));
}

function scanStatus(scan) {
  if (scan.scan_status === 'pending') return h('span', { class: 'tag' }, 'Queued');
  if (scan.scan_status === 'running') return h('span', { class: 'tag tag-info' }, 'Running');
  if (scan.scan_status === 'failed') return h('span', { class: 'tag tag-bad', title: scan.error || '' }, 'Failed');
  if (scan.incomplete) return h('span', { class: 'tag tag-warn', title: 'Some scanners did not finish' }, 'Incomplete');
  return h('span', { class: 'tag tag-ok' }, 'Completed');
}

function fpStatus(status) {
  const [label, style] = FP_STATUS[status] || [status, ''];
  return h('span', { class: `tag ${style}` }, label);
}

// Whether the code really uses a package: see modules/usage.py
const USE = { used: 'Used in the code', unknown: 'Not known', not_found: 'No use found' };
const useTag = use => use === 'not_found' && h('span', { class: 'tag', title: 'No import of this package was found in the code. Check it before you rely on this.' }, USE.not_found);
const useText = (use, where) => use === 'used' ? ['Yes, imported in ', h('span', { class: 'mono' }, where)] : use === 'not_found' ? 'No import found in the code' : 'Not known';

// Attack data: see modules/exploits.py
const percent = p => (p >= 0.01 ? `${Math.round(p * 100)}%` : 'below 1%');
const attackTag = v => (v.exploited ? h('span', { class: 'tag tag-bad', title: `Used in real attacks, listed by CISA since ${v.exploited}` }, 'Used in attacks')
  : v.epss >= 0.1 && h('span', { class: 'tag tag-warn', title: 'Probability of an attack within 30 days (EPSS)' }, `Attack likely, ${percent(v.epss)}`));

const emptyState = (title, text) => h('div', { class: 'empty' }, h('strong', {}, title), text);

function table(headings, rows) {
  return h('div', { class: 'table-wrap' }, h('table', {},
    h('thead', {}, h('tr', {}, headings.map(t => t instanceof Node ? h('th', {}, t) : h('th', {}, t)))),
    h('tbody', {}, rows)));
}

function attachTooltip(target, value, label) {
  const show = event => {
    hideTooltip();
    const tip = h('div', { class: 'tooltip', id: 'tooltip' }, h('strong', {}, value), label);
    document.body.append(tip);
    const box = target.getBoundingClientRect();
    const x = event.clientX || box.left + box.width / 2;
    const y = event.clientY || box.top;
    tip.style.left = Math.min(x + 12, innerWidth - tip.offsetWidth - 8) + 'px';
    tip.style.top = Math.max(8, y - tip.offsetHeight - 10) + 'px';
  };
  target.addEventListener('pointermove', show);
  target.addEventListener('focus', show);
  target.addEventListener('pointerleave', hideTooltip);
  target.addEventListener('blur', hideTooltip);
}
function hideTooltip() { const tip = $('tooltip'); if (tip) tip.remove(); }

document.addEventListener('DOMContentLoaded', () => {
  const themeButton = $('theme-toggle');
  if (themeButton) {
    themeButton.addEventListener('click', () => {
      const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
      document.documentElement.dataset.theme = next;
      try { localStorage.setItem('theme', next); } catch (e) { /* storage disabled */ }
    });
  }
  const logout = $('logout');
  if (logout) {
    logout.addEventListener('click', () => busy(logout, async () => {
      const result = await api('/auth/logout', { method: 'POST' });
      location.assign(result.redirect);
    }));
  }
});
