// Vulnerability management: what is open, what fixes it, who does it by when.
'use strict';

const STATES = {
  open: ['Open', 'tag-warn'], in_progress: ['In progress', 'tag-info'], accepted: ['Risk accepted', ''],
  false_positive: ['False positive', ''], fixed: ['Fixed', 'tag-ok'],
};
const KINDS = { code: 'Code', dependencies: 'Dependencies', secrets: 'Secrets', config: 'Configuration' };
const NO_FILTERS = { status: 'active', severity: '', category: '', repository: '', scope: '', use: '', attacked: '', assigned: '', q: '', group: '1', page: 1 };
let vulnerabilityFilter = { ...NO_FILTERS };

const stateTag = status => h('span', { class: `tag ${STATES[status][1]}` }, STATES[status][0]);
const day = value => new Date(value + (value.length === 10 ? 'T00:00:00' : 'Z')).toLocaleDateString(undefined, { dateStyle: 'medium' });
const place = v => v.file + (v.line ? `:${v.line}` : '');
const devTag = dev => dev && h('span', { class: 'tag', title: 'Only used while developing, not shipped' }, 'Development');

function dueText(v) {
  if (!v.due) return h('span', { class: 'muted' }, '–');
  return v.overdue ? h('span', { class: 'tag tag-bad', title: `Due ${day(v.due)}` }, `Overdue, ${day(v.due)}`) : h('span', { class: 'muted nowrap' }, day(v.due));
}

// What to do, in one line.
function groupHeading(g) {
  if (g.package) return g.target ? `Update ${g.package} to ${g.target}` : `${g.package}: no fix available yet`;
  return g.category === 'secrets' ? `Replace and remove: ${g.title}` : g.title;
}
function groupText(g) {
  const parts = [g.repository, g.file || plural(g.files, 'file')];
  if (g.package) parts.push(`installed: ${g.installed.join(', ') || 'unknown'}`);
  if (g.package && g.target && g.without_fix) parts.push(`${g.without_fix} without a fix`);
  return parts.join(' · ');
}

// The answer is only ever shown as text.
function explanation(v) {
  if (document.body.dataset.ai === undefined && !v.ai) return null;
  const box = h('div', { class: 'ai' });
  const draw = answer => {
    const ask = h('button', { class: 'btn btn-small', type: 'button', onclick: e => {
      e.target.textContent = 'Thinking, this can take a minute…';
      busy(e.target, async () => draw(await api(`/api/vulnerabilities/${v.id}/explain`, { method: 'POST', body: {} }))).then(() => { e.target.textContent = 'Explain with AI'; });
    } }, answer ? 'Ask again' : 'Explain with AI');
    box.replaceChildren(...[h('h2', {}, 'Private AI'),
      answer ? h('p', { class: 'prose' }, answer.text) : h('p', { class: 'muted small' }, 'A model on your own network explains the problem and how to fix it. Nothing is sent to the internet.'),
      answer && h('p', { class: 'muted small' }, `Written by ${answer.model} on ${formatDate(answer.at)}. AI makes mistakes: check the version and the fix before you change anything.`),
      document.body.dataset.ai !== undefined && h('div', {}, ask)].filter(Boolean));
  };
  draw(v.ai);
  return box;
}

async function vulnerabilityDialog(id) {
  const v = await api(`/api/vulnerabilities/${id}`);
  const comment = h('textarea', { name: 'comment', required: true, maxlength: '2000' });
  const fact = (name, value) => value && value.length !== 0 && [h('dt', {}, name), h('dd', {}, value)];
  const STEP = { found: 'Found', fixed: 'Fixed', reopened: 'Came back', open: 'reopened it', in_progress: 'started working on it', accepted: 'accepted the risk', comment: 'commented' };
  const step = e => {
    if (!e.by) return [h('strong', {}, STEP[e.action] || e.action), e.text && ` on ${e.text}`];
    return [h('strong', {}, e.by), ' ', e.action === 'assigned' ? (e.text ? `assigned it to ${e.text}` : 'removed the assignment') : STEP[e.action] || e.action];
  };
  const advisory = /^CVE-\d{4}-\d+$/.test(v.advisory || '') ? `https://nvd.nist.gov/vuln/detail/${v.advisory}`
    : /^GHSA-[\w-]+$/.test(v.advisory || '') ? `https://github.com/advisories/${v.advisory}` : null;
  openDialog({
    title: v.title, wide: true, submit: 'Add comment',
    body: h('div', { class: 'form' },
      h('dl', { class: 'facts' },
        fact('Severity', severityLabel(v.severity)),
        fact('State', h('span', {}, stateTag(v.status), v.accepted_until && ` until ${day(v.accepted_until)}`, v.fp_pending && [' ', h('span', { class: 'tag tag-warn' }, 'False positive under review')])),
        fact('Repository', v.repository + (v.branches.length ? ` · ${v.branches.join(', ')}` : '')),
        fact('Location', h('span', { class: 'mono' }, place(v) + (v.count > 1 ? ` (${v.count} times in this file)` : ''))),
        v.package && [fact('Package', h('span', {}, `${v.package} ${v.installed || ''} `, devTag(v.dev))), fact('Fixed in', v.fixed || 'No fix available yet'),
          fact('Better', v.update_to && v.update_to !== v.fixed && `Update to ${v.update_to}, which also fixes the other known problems of this package`)],
        v.package && fact('Really used', h('span', {}, useText(v.use, v.used_in))),
        fact('Used through', v.introduced_by.length > 1 && v.introduced_by.join(' → ')),
        v.advisory && fact('Advisory', advisory ? h('a', { href: advisory, target: '_blank', rel: 'noopener noreferrer' }, v.advisory) : v.advisory),
        fact('Attacks', v.exploited ? h('span', {}, attackTag(v), ` Listed by CISA since ${day(v.exploited)}`, v.ransomware && ', also used by ransomware')
          : v.epss !== null && `Probability within 30 days: ${percent(v.epss)}`),
        fact('CWE', (v.cwe || []).join(', ')),
        fact('Found by', (v.sources || []).map(s => TOOL_NAMES[s] || s).join(', ')),
        fact('First seen', day(v.first_seen)), v.due && fact('Fix by', dueText(v)), fact('Assigned to', v.assignee)),
      v.snippet && h('pre', { class: 'snippet' }, v.snippet),
      v.message && h('p', { class: 'prose' }, v.message),
      explanation(v),
      h('div', {}, h('h2', {}, 'History'), h('ul', { class: 'timeline' }, v.events.map(e => h('li', {}, step(e), ' ', h('span', { class: 'muted small' }, formatDate(e.at)),
        e.by && e.text && e.action !== 'assigned' && h('div', { class: 'prose' }, e.text))))),
      field('Comment', comment)),
    extra: () => v.scan_id && h('a', { class: 'btn', href: `/scan-detail/${encodeURIComponent(v.scan_id)}` }, 'Open scan'),
    onSubmit: async () => { toast((await api('/api/vulnerabilities/update', { method: 'POST', body: { ids: [v.id], comment: comment.value } })).message); },
  });
}

function changeDialog(ids, people, done) {
  const states = [['', 'Leave as it is'], ['open', 'Open'], ['in_progress', 'In progress'], role === 'admin' && ['accepted', 'Accept the risk']].filter(Boolean);
  const state = select('state', states, '');
  const nextQuarter = new Date(Date.now() + 90 * 864e5).toISOString().slice(0, 10);
  const until = field('Accept until', h('input', { name: 'until', type: 'date', value: nextQuarter }), 'It counts as open again after this date, at most one year from now.');
  const sync = () => { until.hidden = state.value !== 'accepted'; };
  state.addEventListener('change', sync);
  sync();
  openDialog({
    title: `Change ${ids.length === 1 ? '1 vulnerability' : `${ids.length} vulnerabilities`}`, submit: 'Save',
    body: h('div', { class: 'form' },
      field('State', state, 'You do not need to mark anything as fixed: the next scan does it.'), until,
      field('Assign to', select('assignee', [['', 'Leave as it is'], ['none', 'Nobody'], ...people.map(p => [String(p.id), p.username])], '')),
      field('Comment', h('textarea', { name: 'comment', maxlength: '2000' }), 'Required when you accept a risk.')),
    onSubmit: async form => {
      const body = { ids, comment: form.get('comment') };
      if (form.get('state')) body.state = form.get('state');
      if (body.state === 'accepted') body.until = form.get('until');
      if (form.get('assignee')) body.assignee_id = form.get('assignee') === 'none' ? null : Number(form.get('assignee'));
      toast((await api('/api/vulnerabilities/update', { method: 'POST', body })).message);
      done();
    },
  });
}

function falsePositiveDialog(ids, done) {
  openDialog({
    title: `Report ${ids.length === 1 ? '1 vulnerability' : `${ids.length} vulnerabilities`} as false positive`, submit: 'Submit',
    body: field('Why is this not a problem?', h('textarea', { name: 'reason', required: true, minlength: '10', maxlength: '2000' }),
      role === 'admin' ? 'As an administrator your decision applies immediately.' : 'Reviewers see this explanation.'),
    onSubmit: async form => {
      toast((await api('/api/fp/requests', { method: 'POST', body: { vulnerability_ids: ids, reason: form.get('reason') } })).message);
      done();
    },
  });
}

async function vulnerabilities() {
  const params = hashParams();
  if ([...params].length) { // a link from another page
    vulnerabilityFilter = { ...NO_FILTERS, ...Object.fromEntries([...params].filter(([k]) => k in NO_FILTERS)) };
    window.history.replaceState(null, '', '#vulnerabilities');
  }
  const f = vulnerabilityFilter;
  const selected = new Set();
  const results = h('div', {});
  let data;
  const query = () => new URLSearchParams(Object.entries(f).filter(([, v]) => v !== ''));
  const count = h('span', { class: 'muted' });
  const change = h('button', { class: 'btn', type: 'button', onclick: () => changeDialog([...selected], data.assignable, load) }, 'Change');
  const report = h('button', { class: 'btn', type: 'button', onclick: () => falsePositiveDialog([...selected], load) }, 'Report false positive');
  const sync = () => {
    count.textContent = selected.size ? `${selected.size} selected` : '';
    change.disabled = report.disabled = !selected.size;
  };
  const pick = (ids, label) => h('input', { type: 'checkbox', 'aria-label': label, checked: ids.every(i => selected.has(i)),
    onclick: e => e.stopPropagation(),
    onchange: e => { ids.forEach(i => (e.target.checked ? selected.add(i) : selected.delete(i))); sync(); redraw(); } });
  const openButton = (v, text) => h('button', { class: 'btn-link break', type: 'button', onclick: e => busy(e.target, () => vulnerabilityDialog(v.id)) }, text);
  const itemRow = (v, inGroup) => h('tr', {},
    h('td', {}, pick([v.id], `Select ${v.title}`)), h('td', {}, severityLabel(v.severity)),
    h('td', {}, openButton(v, v.title), ' ', attackTag(v), h('div', { class: 'muted small mono break' }, inGroup && v.package ? v.advisory : place(v)),
      !inGroup && h('div', { class: 'muted small' }, v.repository)),
    h('td', { class: 'break' }, v.package ? v.fixed || 'No fix yet' : '–'),
    h('td', {}, stateTag(v.status), v.fp_pending && h('div', { class: 'muted small' }, 'Under review')),
    h('td', {}, v.assignee || '–'), h('td', {}, dueText(v)));
  const HEAD = ['', 'Severity', 'Problem', 'Fixed in', 'State', 'Assigned to', 'Fix by'];
  const opened = new Set();
  const groupRow = (g, i) => {
    const body = () => h('div', { class: 'group-body' }, table(HEAD, g.items.map(v => itemRow(v, true))),
      g.size > g.items.length && h('p', { class: 'panel-body muted small' }, `The first ${g.items.length} of ${g.size} are shown. The checkbox above selects all.`));
    const details = h('details', { class: 'finding group', open: opened.has(i) },
      h('summary', {}, pick(g.ids, `Select all: ${groupHeading(g)}`), severityLabel(g.severity),
        h('span', {}, h('span', { class: 'title' }, groupHeading(g)), ' ', devTag(g.dev), ' ', useTag(g.use), ' ', attackTag(g), g.major && [' ', h('span', { class: 'tag tag-warn', title: 'The first number of the version changes, so check for incompatible changes' }, 'Major update')],
          h('div', { class: 'muted small break' }, groupText(g))),
        h('span', { class: 'group-side' }, severityCounts(g.counts), g.due && dueText(g), g.assignees.length > 0 && h('span', { class: 'muted small' }, g.assignees.join(', ')))));
    if (opened.has(i)) details.append(body());
    details.addEventListener('toggle', () => {
      if (details.open) { opened.add(i); if (details.children.length === 1) details.append(body()); } else opened.delete(i);
    });
    return details;
  };
  const redraw = () => {
    const s = data.summary;
    const filtered = Object.entries(NO_FILTERS).some(([k, v]) => k !== 'page' && k !== 'group' && f[k] !== v);
    const rows = data.groups || data.items;
    const move = step => h('button', { class: 'btn btn-small', type: 'button', disabled: data.page + step < 1 || data.page + step > data.pages, onclick: () => { f.page = data.page + step; load(); } }, step < 0 ? 'Previous' : 'Next');
    results.replaceChildren(h('div', { class: 'stack' },
      h('div', { class: 'stats' }, SEVERITIES.map(x => stat(titleCase(x), s.severity[x], null, x)),
        stat('Overdue', s.overdue, `${s.unassigned} without an owner`), stat('Fixed in 30 days', s.fixed_30_days, s.days_to_fix === null ? null : `${s.days_to_fix} days on average`)),
      h('div', { class: 'toolbar' }, h('span', {}, data.groups ? `${plural(data.rows, 'task')} for ${data.total === 1 ? '1 vulnerability' : `${data.total} vulnerabilities`}` : `${data.total === 1 ? '1 vulnerability' : `${data.total} vulnerabilities`}`),
        h('span', { class: 'actions' }, count, canScan && change, report)),
      s.exploited > 0 && !f.attacked && h('div', { class: 'notice notice-bad banner' }, h('span', {}, `${s.exploited === 1 ? '1 open vulnerability is' : `${s.exploited} open vulnerabilities are`} used in real attacks. Fix ${s.exploited === 1 ? 'it' : 'them'} first.`),
        h('button', { class: 'btn btn-small', type: 'button', onclick: () => attackFilter.show('known') }, 'Show')),
      s.not_used > 0 && !f.use && h('p', { class: 'muted small hint' }, `${s.not_used} open ones are in packages without an import in the code. They are listed after the others of the same severity. `,
        h('button', { class: 'btn-link small', type: 'button', onclick: () => useFilter.show('not_found') }, 'Show them')),
      panel(null, !rows.length ? emptyState(filtered ? 'Nothing matches' : 'No open vulnerabilities', filtered ? 'Change the filters to see more.' : data.repositories.length ? 'The latest scans are clean.' : 'They appear here after the first scan of a branch.')
        : data.groups ? h('div', {}, rows.map(groupRow)) : table(HEAD, rows.map(v => itemRow(v)))),
      data.pages > 1 && h('div', { class: 'actions' }, move(-1), h('span', { class: 'muted' }, `Page ${data.page} of ${data.pages}`), move(1))));
    sync();
  };
  let request = 0;
  async function load() {
    const id = ++request;
    const fresh = await api(`/api/vulnerabilities?${query()}`);
    if (id !== request) return;
    data = fresh;
    selected.clear();
    opened.clear();
    redraw();
  }
  const set = (key, value) => { f[key] = value; f.page = 1; load().catch(e => toast(e.message, true)); };
  let useSelect = null, attackSelect = null;
  const attackFilter = { show: value => { attackSelect.value = value; set('attacked', value); } };
  const useFilter = { show: value => { useSelect.value = value; set('use', value); } };
  await load();
  const pickFilter = (key, label, options) => select(key, options, f[key], { 'aria-label': label, onchange: e => set(key, e.target.value) });
  attackSelect = pickFilter('attacked', 'Attacks', [['', 'Attacked or not'], ['known', 'Used in attacks'], ['likely', 'Used in attacks or likely']]);
  useSelect = pickFilter('use', 'Used in the code', [['', 'Used or not'], ['used', 'Used in the code'], ['possible', 'Used or not known'], ['not_found', 'No use found']]);
  const search = h('input', { type: 'search', placeholder: 'Search package, advisory, title or file', 'aria-label': 'Search vulnerabilities', value: f.q });
  search.addEventListener('input', debounce(() => set('q', search.value)));
  const repositories = data.repositories.map(r => [r, r]);
  if (f.repository && !data.repositories.includes(f.repository)) repositories.push([f.repository, f.repository]);
  return h('div', {},
    pageHead('Vulnerabilities', 'Everything the scanners found on your branches, followed until it is fixed. Pull requests are not included.',
      h('button', { class: 'btn', type: 'button', onclick: () => location.assign(`/api/vulnerabilities/export?${query()}`) }, 'Export CSV')),
    h('div', { class: 'filters' }, search,
      pickFilter('status', 'State', [['active', 'Open and in progress'], ['overdue', 'Overdue'], ...Object.entries(STATES).map(([k, v]) => [k, v[0]]), ['all', 'All states']]),
      pickFilter('severity', 'Severity', [['', 'All severities'], ...SEVERITIES.map(x => [x, titleCase(x)])]),
      pickFilter('category', 'Kind', [['', 'All kinds'], ...Object.entries(KINDS)]),
      pickFilter('scope', 'Development packages', [['', 'With development packages'], ['production', 'Without development packages']]),
      attackSelect, useSelect,
      pickFilter('repository', 'Repository', [['', 'All repositories'], ...repositories]),
      pickFilter('assigned', 'Assigned to', [['', 'Anyone'], ['me', 'Assigned to me'], ['nobody', 'Not assigned']]),
      pickFilter('group', 'Layout', [['1', 'Grouped by fix'], ['0', 'One by one']])),
    results);
}
