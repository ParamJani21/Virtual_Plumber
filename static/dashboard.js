// Dashboard views, selected by the URL hash. Every permission is enforced by
// the server; hiding a control here is only a convenience.
'use strict';

const role = document.body.dataset.role;
const canScan = role === 'admin' || role === 'operator';
const WEEKDAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];
const ISOLATION = {
  full: 'Full: scanners cannot see the app, other files or other programs',
  partial: 'Partial: scanners cannot see the app\'s files. Install the package "bubblewrap" for full isolation.',
  none: 'Not available on this system. Run the dashboard on a machine of its own.',
  off: 'Turned off in .env',
};
let currentView = null;
let renderId = 0;
let refreshTimer = null;

function pageHead(title, text, ...actions) {
  return h('div', { class: 'page-head' }, h('div', {}, h('h1', {}, title), h('p', {}, text)),
    h('div', { class: 'actions' }, actions));
}
const panel = (title, body, ...aside) => h('section', { class: 'panel' },
  title && h('div', { class: 'panel-head' }, h('h2', {}, title), aside), body);

// ---------------------------------------------------------------- Overview

function stat(label, value, note, severity) {
  return h('div', { class: 'panel stat' },
    h('div', { class: 'label' }, severity && severityDot(severity), label),
    h('div', { class: 'value' }, String(value)), note && h('div', { class: 'note' }, note));
}

function trendChart(days) {
  const NS = 'http://www.w3.org/2000/svg';
  const s = (tag, attrs, text) => {
    const el = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    if (text !== undefined) el.textContent = text;
    return el;
  };
  const W = 560, H = 190, left = 34, bottom = 24, top = 10;
  const max = Math.max(...days.map(d => d.findings), 1);
  const magnitude = 10 ** Math.floor(Math.log10(max));
  const ceiling = [1, 2, 5, 10].map(m => m * magnitude).find(m => m >= max);
  const y = value => top + (H - top - bottom) * (1 - value / ceiling);
  const svg = s('svg', { class: 'trend', viewBox: `0 0 ${W} ${H}`, role: 'group', 'aria-label': 'Findings reported per day' });
  const ticks = ceiling % 2 === 0 ? [ceiling / 2, ceiling] : [ceiling];
  for (const tick of ticks) {
    svg.append(s('line', { class: 'grid', x1: left, x2: W, y1: y(tick), y2: y(tick) }),
      s('text', { x: left - 6, y: y(tick) + 4, 'text-anchor': 'end' }, tick));
  }
  const step = (W - left) / days.length;
  days.forEach((day, i) => {
    const x = left + i * step, width = Math.min(24, step - 8), bx = x + (step - width) / 2;
    const label = new Date(day.date + 'T00:00:00').toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
    const group = s('g', { tabindex: 0, role: 'img', 'aria-label': `${label}: ${plural(day.findings, 'finding')} in ${plural(day.scans, 'scan')}` });
    if (day.findings) {
      const t = y(day.findings), b = y(0), r = Math.min(4, b - t);
      group.append(s('path', { class: 'bar', d: `M${bx},${b}V${t + r}q0,${-r} ${r},${-r}H${bx + width - r}q${r},0 ${r},${r}V${b}Z` }));
    }
    group.append(s('rect', { class: 'hit', x, y: top, width: step, height: H - top - bottom }));
    attachTooltip(group, plural(day.findings, 'finding'), `${label} · ${plural(day.scans, 'scan')}`);
    svg.append(group);
    if (i % 3 === 0) svg.append(s('text', { x: x + step / 2, y: H - 6, 'text-anchor': 'middle' }, label));
  });
  svg.append(s('line', { class: 'axis', x1: left, x2: W, y1: y(0), y2: y(0) }));
  return svg;
}

function repositoryBars(rows) {
  const total = row => SEVERITIES.reduce((sum, s) => sum + row.severity[s], 0);
  const max = Math.max(...rows.map(total));
  return h('div', { class: 'bars' },
    h('div', { class: 'legend' }, SEVERITIES.map(s => h('span', {}, severityDot(s), titleCase(s)))),
    rows.map(row => {
      const track = h('div', { class: 'bar-track' });
      for (const s of SEVERITIES.filter(level => row.severity[level])) {
        const segment = h('div', { class: `bar-seg sev-${s.toLowerCase()}`, tabindex: '0', role: 'img', 'aria-label': `${row.repository}: ${row.severity[s]} ${s.toLowerCase()}` });
        segment.style.width = 100 * row.severity[s] / max + '%';
        attachTooltip(segment, `${row.severity[s]} ${s.toLowerCase()}`, row.repository);
        track.append(segment);
      }
      return h('div', { class: 'bar-row' }, h('span', { class: 'break' }, row.repository), track, h('span', { class: 'num' }, String(total(row))));
    }));
}

function scanRows(scans, selection) {
  return scans.map(scan => h('tr', {},
    selection && h('td', {}, h('input', {
      type: 'checkbox', 'aria-label': `Select scan of ${scan.repository}`, checked: selection.has(scan.scan_id),
      disabled: ['pending', 'running'].includes(scan.scan_status),
      onchange: e => { e.target.checked ? selection.add(scan.scan_id) : selection.delete(scan.scan_id); selection.changed(); },
    })),
    h('td', { class: 'break' }, scan.scan_status === 'completed'
      ? h('a', { href: `/scan-detail/${encodeURIComponent(scan.scan_id)}` }, scan.repository) : scan.repository,
    h('div', { class: 'muted small' }, scan.is_pr_scan ? `Pull request #${scan.pr_number} · ${scan.pr_title || scan.branch}` : scan.branch || 'Unknown branch'),
    scan.error && h('div', { class: 'small muted' }, scan.error)),
    h('td', {}, scanStatus(scan)),
    h('td', {}, scan.scan_status === 'completed' ? severityCounts(scan.severity) : h('span', { class: 'muted' }, '–')),
    h('td', { class: 'nowrap muted' }, formatDate(scan.timestamp))));
}

async function overview() {
  const d = await api('/api/overview');
  const active = d.scans_active ? `${d.scans_active} in progress` : 'None in progress';
  return h('div', {},
    pageHead('Overview', 'Open findings from the latest scan of every branch. Pull requests are not included.'),
    h('div', { class: 'stack' },
      h('div', { class: 'stats' },
        SEVERITIES.map(s => stat(titleCase(s), d.severity[s], null, s)),
        stat('Repositories scanned', d.repositories_scanned), stat('Completed scans', d.scans_total, active)),
      h('div', { class: 'grid-2' },
        panel('Repositories with the most severe findings', h('div', { class: 'panel-body' }, d.top_repositories.length
          ? repositoryBars(d.top_repositories) : emptyState('No open findings', d.scans_total ? 'The latest scans are clean.' : 'Results appear here after the first scan.'))),
        panel('Findings reported per day, last 14 days', h('div', { class: 'panel-body' }, trendChart(d.trend)))),
      panel('Recent scans', d.recent.length ? table(['Repository', 'Status', 'Findings', 'Date'], scanRows(d.recent))
        : emptyState('No scans yet', canScan ? 'Start one from Repositories.' : 'Scans started by your team appear here.'),
      h('a', { href: '#history' }, 'All scans'))));
}

// ------------------------------------------------------------ Repositories

function scanTypeFields() {
  return h('div', { class: 'form' }, SCAN_TYPES.map(([id, label, help]) =>
    checkbox('scan_types', label, help, { value: id, checked: id !== 'snyk' })));
}

function selectedTypes(form) {
  const types = form.getAll('scan_types');
  if (!types.length) throw new Error('Select at least one scan');
  return types;
}

function scanDialog(repo) {
  const branch = h('select', { name: 'branch' }, h('option', { value: repo.branch }, repo.branch));
  openDialog({
    title: `Scan ${repo.full_name}`, submit: 'Start scan',
    body: h('div', { class: 'form' }, field('Branch', branch), scanTypeFields()),
    onSubmit: async form => {
      const result = await api('/api/repos/scan', { method: 'POST', body: { repo_id: repo.id, branch: form.get('branch'), scan_types: selectedTypes(form) } });
      toast(result.message);
      location.hash = 'history';
    },
  });
  api(`/api/branches/${repo.id}`).then(({ branches }) => {
    branch.append(...branches.filter(b => b !== repo.branch).map(b => h('option', { value: b }, b)));
  }).catch(e => toast(`Other branches could not be loaded: ${e.message}`, true));
}

function scanAllDialog(count) {
  openDialog({
    title: `Scan all ${count} repositories`, submit: 'Start scans',
    body: h('div', { class: 'form' }, h('p', { class: 'muted' }, 'The default branch of each repository is scanned, a few at a time.'), scanTypeFields()),
    onSubmit: async form => {
      toast((await api('/api/repos/scan-all', { method: 'POST', body: { scan_types: selectedTypes(form) } })).message);
      location.hash = 'history';
    },
  });
}

const REPO_STATUS = {
  passed: ['No critical or high', 'tag-ok'], warning: ['Needs attention', 'tag-warn'],
  failed: ['Critical findings', 'tag-bad'], unscanned: ['Not scanned', ''],
};

async function repositories(refresh) {
  const { repos, stats, error } = await api('/api/repos' + (refresh ? '?refresh=1' : ''));
  const search = h('input', { type: 'search', placeholder: 'Search repositories', 'aria-label': 'Search repositories' });
  const status = select('status', [['', 'All results'], ...Object.entries(REPO_STATUS).map(([k, v]) => [k, v[0]])], '', { 'aria-label': 'Result' });
  const list = h('div', {});
  const draw = () => {
    const text = search.value.toLowerCase();
    const shown = repos.filter(r => r.full_name.toLowerCase().includes(text) && (!status.value || r.status === status.value));
    list.replaceChildren(shown.length ? table(['Repository', 'Default branch', 'Latest result', 'Last scan', ''], shown.map(r => h('tr', {},
      h('td', { class: 'break' }, h('strong', {}, r.full_name), h('div', { class: 'muted small' }, r.private ? 'Private' : 'Public')),
      h('td', { class: 'break' }, r.branch),
      h('td', {}, h('span', { class: `tag ${REPO_STATUS[r.status][1]}` }, REPO_STATUS[r.status][0])),
      h('td', { class: 'nowrap muted' }, formatDate(r.last_scan)),
      h('td', { class: 'right' }, canScan && h('button', { class: 'btn btn-small', type: 'button', onclick: () => scanDialog(r) }, 'Scan')))))
      : emptyState(repos.length ? 'No matching repositories' : 'No repositories', repos.length ? 'Change the filters to see more.' : role === 'admin' ? 'Install the GitHub App on the repositories you want to scan.' : 'Ask an administrator for access to the repositories you need.'));
  };
  search.addEventListener('input', draw);
  status.addEventListener('change', draw);
  draw();
  return h('div', {},
    pageHead('Repositories', stats ? `${stats.total} available to you` : 'Repositories available through the GitHub App',
      h('button', { class: 'btn', type: 'button', onclick: () => show(true) }, 'Refresh'),
      canScan && h('button', { class: 'btn btn-primary', type: 'button', disabled: !repos.length, onclick: () => scanAllDialog(repos.length) }, 'Scan all')),
    error ? h('div', { class: 'notice' }, error, role === 'admin' && [' · ', h('a', { href: '#settings' }, 'Open settings')])
      : [h('div', { class: 'filters' }, search, status), panel(null, list)]);
}

// ------------------------------------------------------------------- Scans

const historyFilter = { text: '', status: '', source: '' };

async function history() {
  const { scans } = await api('/api/history');
  const selection = role === 'admin' ? new Set() : null;
  const remove = h('button', { class: 'btn btn-danger', type: 'button', disabled: true, onclick: () => openDialog({
    title: `Delete ${plural(selection.size, 'scan')}?`, submit: 'Delete', danger: true,
    body: h('p', {}, 'The results are removed permanently. False positive decisions are kept.'),
    onSubmit: async () => {
      toast((await api('/api/history/delete', { method: 'POST', body: { scan_ids: [...selection] } })).message);
      show();
    },
  }) }, 'Delete selected');
  if (selection) selection.changed = () => { remove.disabled = !selection.size; };

  const search = h('input', { type: 'search', placeholder: 'Search repository, branch or pull request', 'aria-label': 'Search scans', value: historyFilter.text });
  const status = select('status', [['', 'All states'], ['completed', 'Completed'], ['active', 'In progress'], ['failed', 'Failed']], historyFilter.status, { 'aria-label': 'State' });
  const source = select('source', [['', 'All sources'], ['manual', 'Started manually'], ['pr', 'Pull requests']], historyFilter.source, { 'aria-label': 'Source' });
  const list = h('div', {});
  let limit = 50;
  const draw = () => {
    Object.assign(historyFilter, { text: search.value, status: status.value, source: source.value });
    const text = search.value.toLowerCase();
    const shown = scans.filter(s =>
      `${s.repository} ${s.branch} ${s.pr_title || ''} #${s.pr_number || ''}`.toLowerCase().includes(text)
      && (!status.value || s.scan_status === status.value || (status.value === 'active' && ['pending', 'running'].includes(s.scan_status)))
      && (!source.value || s.is_pr_scan === (source.value === 'pr')));
    list.replaceChildren(shown.length
      ? table([selection && h('span', {}, ''), 'Repository', 'Status', 'Findings', 'Date'].filter(Boolean), scanRows(shown.slice(0, limit), selection))
      : emptyState(scans.length ? 'No matching scans' : 'No scans yet', scans.length ? 'Change the filters to see more.' : 'Scans appear here once they are started.'));
    if (shown.length > limit) {
      list.append(h('div', { class: 'panel-body' }, h('button', { class: 'btn', type: 'button', onclick: () => { limit += 50; draw(); } }, `Show more (${shown.length - limit})`)));
    }
  };
  search.addEventListener('input', draw);
  status.addEventListener('change', draw);
  source.addEventListener('change', draw);
  draw();
  if (scans.some(s => ['pending', 'running'].includes(s.scan_status))) {
    const id = renderId;
    refreshTimer = setTimeout(() => {
      // Do not redraw while someone is typing, selecting or in a dialog.
      const idle = !document.querySelector('dialog[open]') && document.activeElement !== search && !(selection && selection.size);
      if (id === renderId && idle) show();
    }, 5000);
  }
  return h('div', {}, pageHead('Scans', 'Results of manual and pull request scans', selection && remove),
    h('div', { class: 'filters' }, search, status, source), panel(null, list));
}

// --------------------------------------------------------- False positives

const fpFilter = { view: canScan ? 'queue' : 'mine', status: '', page: 1 };

async function falsePositives() {
  const query = new URLSearchParams({ view: fpFilter.view, status: fpFilter.view === 'queue' ? '' : fpFilter.status, page: fpFilter.page });
  const data = await api(`/api/fp/requests?${query}`);
  updateBadge();
  const views = [canScan && ['queue', 'Waiting for my review'], ['mine', 'My requests'], canScan && ['all', role === 'admin' ? 'All requests' : 'My team']].filter(Boolean);
  const change = (key, value) => { Object.assign(fpFilter, { page: 1, [key]: value }); show(); };
  const page = step => h('button', { class: 'btn btn-small', type: 'button', disabled: fpFilter.page + step < 1 || fpFilter.page + step > data.pages, onclick: () => { fpFilter.page += step; show(); } }, step < 0 ? 'Previous' : 'Next');
  return h('div', {},
    pageHead('False positives', 'Findings reported as not being a real problem. Accepted ones are no longer counted.'),
    h('div', { class: 'filters' },
      select('view', views, fpFilter.view, { 'aria-label': 'Requests', onchange: e => change('view', e.target.value) }),
      fpFilter.view !== 'queue' && select('status', [['', 'All states'], ['active', 'Waiting'], ['APPROVED_FP', 'Accepted'], ['resolved', 'Closed']], fpFilter.status, { 'aria-label': 'State', onchange: e => change('status', e.target.value) })),
    panel(null, data.requests.length ? table(['Finding', 'Severity', 'Repository', 'Requested by', 'Status', ''], data.requests.map(r => h('tr', {},
      h('td', { class: 'break' }, h('strong', {}, r.title), h('div', { class: 'muted small mono' }, r.file_path + (r.line_number ? `:${r.line_number}` : ''))),
      h('td', {}, severityLabel(SEVERITIES.includes(r.severity) ? r.severity : 'LOW')),
      h('td', { class: 'break' }, r.repo_name || 'Unknown'),
      h('td', {}, r.submitter, h('div', { class: 'muted small nowrap' }, formatDate(r.created_at))),
      h('td', {}, fpStatus(r.status)),
      h('td', { class: 'right' }, h('button', { class: 'btn btn-small', type: 'button', onclick: e => busy(e.target, () => fpDialog(r.id)) }, fpFilter.view === 'queue' ? 'Review' : 'Details')))))
      : emptyState('Nothing here', fpFilter.view === 'queue' ? 'No requests are waiting for you.' : 'Requests are made from the results of a scan.')),
    data.pages > 1 && h('div', { class: 'actions panel-body' }, page(-1), h('span', { class: 'muted' }, `Page ${data.page} of ${data.pages}`), page(1)));
}

const STEP_TEXT = { operator: 'requested a review', admin: 'forwarded to an admin', approved: 'accepted', system: 'accepted', rejected: 'rejected', reverted: 'reverted' };

async function fpDialog(id) {
  const r = await api(`/api/fp/requests/${id}`);
  const reviewable = fpFilter.view === 'queue';
  const revertable = role === 'admin' && r.status === 'APPROVED_FP';
  const message = h('textarea', { name: 'message', maxlength: '2000' });
  const act = (action, dialog) => event => busy(event.target, async () => {
    const result = await api(`/api/fp/requests/${id}/${action}`, { method: 'POST', body: { message: message.value } });
    dialog.close();
    toast(result.message);
    show();
  });
  const fact = (name, value) => value && [h('dt', {}, name), h('dd', {}, value)];
  openDialog({
    title: r.title, wide: true,
    body: h('div', { class: 'form' },
      h('dl', { class: 'facts' },
        fact('Status', fpStatus(r.status)), fact('Severity', severityLabel(SEVERITIES.includes(r.severity) ? r.severity : 'LOW')),
        fact('Repository', `${r.repo_name || 'Unknown'}${r.branch_name ? ` · ${r.branch_name}` : ''}`),
        fact('Location', h('span', { class: 'mono' }, r.file_path + (r.line_number ? `:${r.line_number}` : ''))),
        fact('Found by', TOOL_NAMES[r.tool_name] || r.tool_name), fact('CWE', r.cwe), fact('Assigned to', r.assigned_to)),
      r.matched_code && h('pre', { class: 'snippet' }, r.matched_code),
      r.scanner_message && h('div', {}, h('h2', {}, 'What the scanner reported'), h('p', { class: 'prose' }, r.scanner_message)),
      h('div', {}, h('h2', {}, `Reason given by ${r.submitter}`), h('p', { class: 'prose' }, r.reason || 'None')),
      h('ul', { class: 'timeline' }, r.history.map(e => h('li', {}, h('strong', {}, e.by), ` ${STEP_TEXT[e.step] || e.step || ''} `, h('span', { class: 'muted small' }, formatDate(e.at)), e.message && h('div', { class: 'prose' }, e.message)))),
      (reviewable || revertable) && field(reviewable ? 'Comment (required to reject)' : 'Comment', message)),
    extra: dialog => [
      reviewable && h('button', { class: 'btn btn-danger', type: 'button', onclick: act('reject', dialog) }, 'Reject'),
      reviewable && h('button', { class: 'btn btn-primary', type: 'button', onclick: act('approve', dialog) }, role === 'admin' ? 'Accept false positive' : 'Approve and forward'),
      revertable && h('button', { class: 'btn btn-danger', type: 'button', onclick: act('revert', dialog) }, 'Report this finding again'),
    ],
  });
}

// ------------------------------------------------------------------- Users

// Repositories a user may see. Returns the form part and a reader for its value.
function accessFields(user, available, canGrantAll) {
  const current = new Set((user && user.repositories) || []);
  const all = !!(user && user.all_repositories);
  const names = [...new Set([...available, ...current])].sort();
  const boxes = names.map(name => h('input', { type: 'checkbox', checked: current.has(name) }));
  const rows = names.map((name, i) => h('label', { class: 'check break' }, boxes[i], h('span', {}, name)));
  const search = h('input', { type: 'search', placeholder: 'Search repositories', 'aria-label': 'Search repositories' });
  search.addEventListener('input', () => rows.forEach((row, i) => { row.hidden = !names[i].includes(search.value.toLowerCase()); }));
  const list = h('div', { class: 'pick-list' }, names.length ? rows : h('p', { class: 'muted' }, 'No repositories available yet.'));
  const mode = select('access', [['some', 'Selected repositories'], ['all', 'All repositories, including future ones']], all ? 'all' : 'some',
    { disabled: !canGrantAll });
  const picker = h('div', { class: 'form' }, names.length > 8 && search, list);
  const sync = () => { picker.hidden = mode.value === 'all'; };
  mode.addEventListener('change', sync);
  sync();
  return {
    element: h('div', { class: 'form' }, field('Repository access', mode, 'Scans, reports and false positives of other repositories stay hidden.'), picker),
    value: () => ({ all_repositories: mode.value === 'all', repositories: names.filter((_, i) => boxes[i].checked) }),
  };
}

function userDialog(data, available, user) {
  const v = user || {};
  const roles = data.assignable_roles;
  const access = accessFields(user, available, data.can_grant_all);
  const roleSelect = select('role', roles.map(r => [r, titleCase(r)]), v.role || roles[0]);
  const sync = () => { access.element.hidden = roleSelect.value === 'admin'; };
  roleSelect.addEventListener('change', sync);
  sync();
  openDialog({
    title: user ? `Edit ${user.username}` : 'Add user', submit: user ? 'Save' : 'Add user',
    body: h('div', { class: 'form' },
      !user && field('Username', h('input', { name: 'username', required: true, maxlength: '50', autocomplete: 'off' })),
      h('div', { class: 'form-grid' },
        field('Full name', h('input', { name: 'full_name', maxlength: '255', value: v.full_name || '' })),
        field('Department', h('input', { name: 'department', maxlength: '255', value: v.department || '' }))),
      field('Email', h('input', { name: 'email', type: 'email', maxlength: '254', value: v.email || '' })),
      !v.is_self && field('Role', roleSelect, 'Viewers see results. Operators also scan and review. Admins see and manage everything.'),
      !v.is_self && access.element,
      !v.is_self && field(user ? 'New password (leave empty to keep the current one)' : 'One-time password',
        h('input', { name: 'password', type: 'password', required: !user, maxlength: '72', autocomplete: 'new-password' }),
        'At least 12 characters with upper and lower case, a number and a special character. It must be changed at the next sign-in.'),
      user && !v.is_self && checkbox('active', 'Account is active', 'Turning this off signs the user out immediately.', { checked: user.status !== 'disabled' })),
    onSubmit: async form => {
      const body = Object.fromEntries(form);
      if (user && !user.is_self) body.active = form.has('active');
      delete body.access;
      if (!v.is_self) Object.assign(body, access.value());
      if (!body.password) delete body.password;
      const result = await api('/api/users' + (user ? `/${user.id}` : ''), { method: user ? 'PUT' : 'POST', body });
      toast(result.message);
      show();
    },
  });
}

async function users() {
  const [data, repos] = await Promise.all([api('/api/users'), api('/api/repos')]);
  const available = (repos.repos || []).map(r => r.full_name.toLowerCase());
  const reach = u => u.role === 'admin' || u.all_repositories ? 'All' : u.repositories ? String(u.repositories.length) : '–';
  return h('div', {},
    pageHead('Users', role === 'admin' ? 'Everyone with access to this dashboard' : 'Administrators and the viewers you created',
      h('button', { class: 'btn btn-primary', type: 'button', onclick: () => userDialog(data, available) }, 'Add user')),
    panel(null, table(['User', 'Role', 'Repositories', 'Department', 'Created by', 'Last sign-in', ''], data.users.map(u => h('tr', {},
      h('td', { class: 'break' }, h('strong', {}, u.username), u.is_self && ' (you)', h('div', { class: 'muted small' }, [u.full_name, u.email].filter(Boolean).join(' · '))),
      h('td', {}, titleCase(u.role), u.status === 'disabled' && [' ', h('span', { class: 'tag tag-bad' }, 'Disabled')]),
      h('td', {}, reach(u)),
      h('td', { class: 'break' }, u.department || '–'), h('td', { class: 'break' }, u.created_by || '–'),
      h('td', { class: 'nowrap muted' }, formatDate(u.last_login)),
      h('td', { class: 'right' }, u.can_manage && h('div', { class: 'actions' },
        h('button', { class: 'btn btn-small', type: 'button', onclick: () => userDialog(data, available, u) }, 'Edit'),
        !u.is_self && h('button', { class: 'btn btn-small btn-danger', type: 'button', onclick: () => openDialog({
          title: `Delete ${u.username}?`, submit: 'Delete user', danger: true,
          body: h('p', {}, 'The user is signed out and loses access. Their scans and activity are kept.'),
          onSubmit: async () => { toast((await api(`/api/users/${u.id}`, { method: 'DELETE' })).message); show(); },
        }) }, 'Delete'))))))));
}

// ---------------------------------------------------------------- Activity

const activityFilter = { days: '30', user_id: '', offset: 0 };

async function activity() {
  const query = new URLSearchParams({ days: activityFilter.days, offset: activityFilter.offset, limit: 50 });
  if (activityFilter.user_id) query.set('user_id', activityFilter.user_id);
  const [data, people] = await Promise.all([api(`/api/activity?${query}`), api(`/api/activity/users?days=${activityFilter.days}`)]);
  const change = (key, value) => { Object.assign(activityFilter, { offset: 0, [key]: value }); show(); };
  const text = value => {
    if (value === null || value === undefined || typeof value !== 'object') return String(value ?? '');
    if (Array.isArray(value)) return value.map(text).join(', ');
    return Object.entries(value).filter(([, v]) => v !== null && v !== '' && !(Array.isArray(v) && !v.length))
      .map(([k, v]) => `${k.replaceAll('_', ' ')}: ${text(v)}`).join(' · ');
  };
  const actionName = action => titleCase((action || '').replace(/^FP_/, 'FALSE_POSITIVE_').replaceAll('_', ' '));
  const move = step => () => { activityFilter.offset += step; show(); };
  return h('div', {},
    pageHead('Activity', 'Sign-ins, scans, reviews and changes'),
    h('div', { class: 'filters' },
      select('days', [['1', 'Last 24 hours'], ['7', 'Last 7 days'], ['30', 'Last 30 days'], ['90', 'Last 90 days'], ['0', 'All time']], activityFilter.days, { 'aria-label': 'Period', onchange: e => change('days', e.target.value) }),
      select('user', [['', 'All users'], ...people.users.map(u => [String(u.user_id), u.username])], activityFilter.user_id, { 'aria-label': 'User', onchange: e => change('user_id', e.target.value) })),
    panel(null, data.logs.length ? table(['Date', 'User', 'Action', 'Subject', 'Details', 'Address'], data.logs.map(l => h('tr', {},
      h('td', { class: 'nowrap muted' }, formatDate(l.created_at)), h('td', { class: 'name' }, l.username || 'System'),
      h('td', {}, actionName(l.action), l.status === 'failure' && [' ', h('span', { class: 'tag tag-bad' }, 'Failed')]),
      h('td', { class: 'break' }, l.resource_id || '–'),
      h('td', { class: 'break small muted' }, text(l.new_value) || l.error_message || '–'),
      h('td', { class: 'nowrap muted' }, l.ip_address || '–')))) : emptyState('No activity', 'Nothing happened in this period.')),
    h('div', { class: 'actions panel-body' },
      h('button', { class: 'btn btn-small', type: 'button', disabled: activityFilter.offset === 0, onclick: move(-50) }, 'Newer'),
      h('button', { class: 'btn btn-small', type: 'button', disabled: activityFilter.offset + 50 >= data.total, onclick: move(50) }, 'Older')));
}

// ---------------------------------------------------------------- Settings

function settingsForm(title, button, body, send) {
  const submit = h('button', { class: 'btn btn-primary', type: 'submit' }, button);
  return h('form', { class: 'panel', onsubmit: event => {
    event.preventDefault();
    const form = new FormData(event.target);
    busy(submit, async () => { toast((await send(form)).message); show(); });
  } }, h('div', { class: 'panel-head' }, h('h2', {}, title)), h('div', { class: 'panel-body form' }, body, h('div', {}, submit)));
}

async function settings() {
  const s = await api('/api/settings');
  const secret = isSet => isSet ? 'Saved. Leave empty to keep it.' : 'Not set';
  const post = (path, body) => api(path, { method: 'POST', body });
  return h('div', {}, pageHead('Settings', 'Secrets are stored on the server and never shown again'),
    h('div', { class: 'stack' },
      s.credential_error && h('div', { class: 'notice notice-bad' }, s.credential_error),
      settingsForm('GitHub App', 'Save GitHub settings', [
        h('div', { class: 'form-grid' },
          field('App ID', h('input', { name: 'github_app_id', value: s.github_app_id, maxlength: '64' })),
          field('App name', h('input', { name: 'github_app_name', value: s.github_app_name, maxlength: '100' }))),
        field('Private key', h('textarea', { name: 'github_private_key', class: 'mono', autocomplete: 'off', spellcheck: 'false', placeholder: 'Contents of the .pem file' }), secret(s.private_key_set)),
        h('div', { class: 'form-grid' },
          field('Webhook secret (optional)', h('input', { name: 'webhook_secret', type: 'password', autocomplete: 'new-password' }),
            s.webhook_secret_set ? 'Saved. Leave empty to keep it.' : 'Not needed on a private network.')),
      ], form => post('/api/settings/github', Object.fromEntries(form))),
      settingsForm('Pull requests', 'Save policy', [
        checkbox('scan', 'Scan pull requests automatically', 'GitHub is asked for new and updated ones, every 2 minutes by default. Nothing has to reach this server from the internet.', { checked: s.pr_scan_enabled }),
        checkbox('new_only', 'Count only findings the pull request adds', 'Problems that were already in the target branch are listed but do not fail the check', { checked: s.pr_new_only }),
        checkbox('block', 'Close pull requests that exceed the threshold', 'They can be reopened after the findings are fixed', { checked: s.pr_block_enabled }),
        field('Threshold', select('severity', SEVERITIES.map(x => [x, x === 'CRITICAL' ? 'Critical' : `${titleCase(x)} or higher`]), s.pr_block_severity)),
      ], form => post('/api/settings/pr-scan', { pr_scan_enabled: form.has('scan'), pr_new_only: form.has('new_only'), pr_block_enabled: form.has('block'), pr_block_severity: form.get('severity') })),
      settingsForm('Scheduled scans', 'Save schedule', [
        h('div', { class: 'form-grid' },
          field('How often', select('frequency', [['off', 'Off'], ['daily', 'Every day'], ['weekly', 'Every week']], s.schedule.frequency)),
          field('Day (weekly only)', select('weekday', WEEKDAYS.map((d, i) => [String(i), d]), String(s.schedule.weekday))),
          field('Time', h('input', { name: 'time', type: 'time', required: true, value: s.schedule.time }), 'Time zone of the server')),
        h('div', { class: 'form-grid' }, SCAN_TYPES.map(([key, name]) =>
          checkbox('scan_types', name, null, { value: key, checked: s.schedule.scan_types.includes(key) }))),
        h('p', { class: 'muted small' }, s.schedule.next_run ? `Next run: ${s.schedule.next_run.replace('T', ' ').slice(0, 16)}. ` : '', 'Scans the default branch of every repository.'),
      ], form => post('/api/settings/schedule', { frequency: form.get('frequency'), weekday: Number(form.get('weekday')), time: form.get('time').slice(0, 5), scan_types: selectedTypes(form) })),
      panel('Scanners', table(['Scanner', 'State'], Object.entries(s.tools).map(([tool, ready]) => h('tr', {}, h('td', {}, TOOL_NAMES[tool]),
        h('td', {}, h('span', { class: ready ? 'tag tag-ok' : 'tag' }, ready ? 'Ready' : tool === 'snyk' && s.snyk_installed ? 'Needs a token' : 'Not installed'),
          !ready && !(tool === 'snyk' && s.snyk_installed) && h('span', { class: 'muted small' }, ' Run ./setup.sh on the server')))))),
      panel('Protection and backups', h('div', { class: 'panel-body form' }, h('dl', { class: 'facts' },
        h('dt', {}, 'Scanner isolation'), h('dd', {}, ISOLATION[s.isolation]),
        h('dt', {}, 'Network access'), h('dd', {}, s.https.error || (s.https.addresses.length ? s.https.addresses.join(', ') : 'This computer only. Set LAN_HOST in .env to let colleagues in over HTTPS.')),
        s.https.certificate && s.https.addresses.length > 0 && [h('dt', {}, 'Certificate to trust'), h('dd', { class: 'mono break' }, s.https.certificate)],
        h('dt', {}, 'Last backup'), h('dd', {}, formatDate(s.backup.latest)),
        h('dt', {}, 'Backups'), h('dd', { class: 'break' }, `${s.backup.count} in ${s.backup.folder}. `, s.backup.keep ? `Made daily, the last ${s.backup.keep} are kept.` : 'Daily backups are off.')),
      h('div', {}, h('button', { class: 'btn', type: 'button', onclick: e => busy(e.target, async () => { toast((await post('/api/backup', {})).message); show(); }) }, 'Back up now')))),
      settingsForm('Snyk (optional)', 'Save Snyk token', [
        field('API token', h('input', { name: 'snyk_token', type: 'password', required: true, autocomplete: 'new-password' }),
          `${s.snyk_token_set ? 'Saved' : 'Not set'}. Get one at app.snyk.io/account. Snyk scans send your code to Snyk.`),
      ], form => post('/api/settings/github', Object.fromEntries(form)))));
}

// ------------------------------------------------------------------ Router

const VIEWS = { overview, repositories, history, 'false-positives': falsePositives, users, activity, settings };

async function updateBadge() {
  if (!canScan) return;
  const { count } = await api('/api/fp/pending-count').catch(() => ({ count: 0 }));
  $('pending-badge').textContent = count;
  $('pending-badge').hidden = !count;
}

async function show(argument) {
  clearTimeout(refreshTimer);
  hideTooltip();
  const name = location.hash.slice(1);
  const link = document.querySelector(`.nav a[data-view="${CSS.escape(name)}"]`);
  const view = link && Object.hasOwn(VIEWS, name) ? name : 'overview';
  const id = ++renderId;
  document.querySelectorAll('.nav a').forEach(a => {
    if (a.dataset.view === view) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  });
  const container = $('view');
  if (view !== currentView) container.replaceChildren(h('div', { class: 'empty' }, 'Loading…'));
  currentView = view;
  let content;
  try { content = await VIEWS[view](argument); } catch (e) {
    content = h('div', { class: 'notice notice-bad' }, e.message, ' ', h('button', { class: 'btn btn-small', type: 'button', onclick: () => show() }, 'Try again'));
  }
  if (id === renderId) container.replaceChildren(content);
}

window.addEventListener('hashchange', () => show());
document.addEventListener('DOMContentLoaded', () => { show(); updateBadge(); });
