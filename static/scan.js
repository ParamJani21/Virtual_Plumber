// Scan result page.
'use strict';

const CATEGORY_NAMES = { code: 'Code', dependencies: 'Dependencies', secrets: 'Secrets', config: 'Configuration' };
const PAGE_SIZE = 100;

function findingBody(f) {
  const facts = [];
  const add = (name, value) => { if (value) facts.push(h('dt', {}, name), h('dd', {}, value)); };
  add('Location', h('span', { class: 'mono' }, f.file + (f.line ? `:${f.line}` : '')));
  for (const d of Object.values(f.details || {})) {
    if (!d || !d.package) continue;
    add('Package', `${d.package} ${d.installed || ''}`);
    add('Fixed in', d.fixed || 'No fix available');
    add('Advisory', d.cve);
    add('Used for', d.dev && 'Development only');
    add('Really used', d.use && h('span', {}, useText(d.use, d.used_in)));
    break;
  }
  add('CWE', (f.cwe || []).join(', '));
  add('Found by', (f.sources || []).map(s => TOOL_NAMES[s] || s).join(', '));
  if (f.details && f.details.trufflehog && f.details.trufflehog.verified) add('Verified', 'This credential works. Revoke it now.');
  return h('div', { class: 'body' }, h('dl', { class: 'facts' }, facts),
    f.snippet && h('pre', {}, f.snippet), f.message && h('p', { class: 'prose' }, f.message));
}

async function renderScan() {
  const view = $('view');
  const id = document.body.dataset.scanId;
  document.querySelector('.nav a[data-view="history"]').setAttribute('aria-current', 'page');
  let scan;
  try { scan = await api(`/api/history/${encodeURIComponent(id)}`); } catch (e) {
    view.replaceChildren(h('div', { class: 'notice notice-bad' }, e.message, ' ', h('a', { href: '/dashboard#history' }, 'Back to scans')));
    return;
  }

  const selected = new Set();
  let limit = PAGE_SIZE;
  const search = h('input', { type: 'search', placeholder: 'Search title, file or package', 'aria-label': 'Search findings' });
  const severity = select('severity', [['', 'All severities'], ...SEVERITIES.map(s => [s, titleCase(s)])], '', { 'aria-label': 'Severity' });
  const category = select('category', [['', 'All categories'], ...Object.entries(CATEGORY_NAMES)], '', { 'aria-label': 'Category' });
  const state = select('state', [['open', 'Open'], ...(scan.baseline ? [['new', 'Added by this pull request']] : []), ['suppressed', 'Accepted false positives'], ['', 'All']], 'open', { 'aria-label': 'State' });
  const list = h('div', {});
  const request = h('button', { class: 'btn', type: 'button', disabled: true, onclick: () => openDialog({
    title: `Report ${plural(selected.size, 'finding')} as false positive`, submit: 'Submit',
    body: field('Why is this not a problem?', h('textarea', { name: 'reason', required: true, minlength: '10', maxlength: '2000' }),
      document.body.dataset.role === 'admin' ? 'As an administrator your decision applies immediately.' : 'Reviewers see this explanation.'),
    onSubmit: async form => {
      const result = await api('/api/fp/requests', { method: 'POST', body: { scan_id: id, finding_ids: [...selected], reason: form.get('reason') } });
      toast(result.message);
      renderScan();
    },
  }) }, 'Report false positive');

  const row = f => {
    const closed = f.suppressed || ['PENDING_OPERATOR', 'PENDING_ADMIN', 'APPROVED_FP'].includes(f.fp_status);
    const details = h('details', { class: 'finding' + (f.suppressed ? ' suppressed' : '') },
      h('summary', {},
        h('input', { type: 'checkbox', disabled: closed, checked: selected.has(f.id), 'aria-label': `Select ${f.title}`,
          onclick: e => e.stopPropagation(),
          onchange: e => { e.target.checked ? selected.add(f.id) : selected.delete(f.id); request.disabled = !selected.size; } }),
        severityLabel(f.severity),
        h('span', {}, h('span', { class: 'title' }, f.title), scan.baseline && f.new && [' ', h('span', { class: 'tag tag-info' }, 'New')], h('div', { class: 'muted small mono break' }, f.file + (f.line ? `:${f.line}` : ''))),
        f.fp_status ? fpStatus(f.fp_status) : f.suppressed ? fpStatus('APPROVED_FP') : h('span', { class: 'muted small' }, CATEGORY_NAMES[f.category] || '')));
    details.addEventListener('toggle', () => { if (details.open && details.children.length === 1) details.append(findingBody(f)); });
    return details;
  };
  const draw = () => {
    const text = search.value.toLowerCase();
    const shown = scan.findings.filter(f => (!severity.value || f.severity === severity.value)
      && (!category.value || f.category === category.value)
      && (!state.value || (f.suppressed === (state.value === 'suppressed') && (state.value !== 'new' || f.new)))
      && `${f.title} ${f.file} ${JSON.stringify(f.details || '')}`.toLowerCase().includes(text));
    list.replaceChildren(...(shown.length ? shown.slice(0, limit).map(row)
      : [emptyState(scan.findings.length ? 'No matching findings' : 'No findings', scan.findings.length ? 'Change the filters to see more.' : scan.incomplete ? 'Some scanners did not finish, so this result is not complete.' : 'The scanners reported nothing.')]));
    if (shown.length > limit) list.append(h('div', { class: 'panel-body' }, h('button', { class: 'btn', type: 'button', onclick: () => { limit += PAGE_SIZE; draw(); } }, `Show more (${shown.length - limit})`)));
  };
  const refilter = () => { limit = PAGE_SIZE; draw(); };
  search.addEventListener('input', refilter);
  for (const control of [severity, category, state]) control.addEventListener('change', refilter);
  draw();

  const exportReport = () => openDialog({
    title: 'Export report', submit: 'Download',
    body: h('div', { class: 'form' }, h('p', { class: 'muted' }, 'An HTML file to share or print. Accepted false positives are left out.'),
      Object.entries(CATEGORY_NAMES).map(([key, name]) => checkbox('category', name, null, { value: key, checked: true }))),
    onSubmit: async form => {
      const wanted = form.getAll('category');
      if (!wanted.length) throw new Error('Select at least one category');
      location.assign(`/api/export-report?${new URLSearchParams({ scan_id: id, categories: wanted.join(',') })}`);
    },
  });

  const problems = Object.entries(scan.tools).filter(([, t]) => ['failed', 'skipped', 'partial'].includes(t.status));
  view.replaceChildren(h('div', { class: 'stack' },
    h('div', {}, h('a', { href: '/dashboard#history', class: 'small' }, 'Back to scans'),
      h('div', { class: 'page-head' }, h('div', {}, h('h1', { class: 'break' }, scan.repository),
        h('p', { class: 'break' }, [scan.is_pr_scan ? `Pull request #${scan.pr_number}: ${scan.pr_title || ''}` : scan.branch, scan.commit && scan.commit.slice(0, 10), formatDate(scan.timestamp)].filter(Boolean).join(' · '))),
      h('div', { class: 'actions' }, scan.packages > 0 && h('a', { class: 'btn', href: `/dashboard#sbom?${new URLSearchParams({ repository: scan.repository })}` }, plural(scan.packages, 'package')), request, h('button', { class: 'btn btn-primary', type: 'button', onclick: exportReport }, 'Export report')))),
    problems.length > 0 && h('div', { class: 'notice' }, 'Incomplete scan. ', problems.map(([tool, t]) => `${TOOL_NAMES[tool] || tool}: ${t.error}. `).join('')),
    scan.baseline && h('div', { class: 'notice' }, `This pull request adds ${plural(scan.findings.filter(f => f.new && !f.suppressed).length, 'finding')}. The others were already in the target branch and do not fail the check.`),
    h('div', { class: 'stats' }, SEVERITIES.map(s => h('div', { class: 'panel stat' }, h('div', { class: 'label' }, severityDot(s), titleCase(s)), h('div', { class: 'value' }, String(scan.severity[s])))),
      h('div', { class: 'panel stat' }, h('div', { class: 'label' }, 'Accepted false positives'), h('div', { class: 'value' }, String(scan.suppressed)))),
    h('div', {}, h('div', { class: 'filters' }, search, severity, category, state), h('section', { class: 'panel' }, list))));
}

document.addEventListener('DOMContentLoaded', renderScan);
