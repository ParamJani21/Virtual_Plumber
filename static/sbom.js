// Software bill of materials: every third-party package, and where it is used.
'use strict';

const ECOSYSTEMS = {
  npm: 'npm', yarn: 'npm (Yarn)', pnpm: 'npm (pnpm)', bun: 'npm (Bun)', pip: 'Python', pipenv: 'Python (Pipenv)', poetry: 'Python (Poetry)', uv: 'Python (uv)',
  gomod: 'Go', pom: 'Java (Maven)', gradle: 'Java (Gradle)', jar: 'Java (JAR)', sbt: 'Scala', bundler: 'Ruby', composer: 'PHP', cargo: 'Rust', nuget: '.NET', pub: 'Dart', hex: 'Elixir', swift: 'Swift', cocoapods: 'CocoaPods', conan: 'C/C++',
};
const ecosystemName = key => ECOSYSTEMS[key] || key;
const NO_SBOM_FILTERS = { q: '', repository: '', ecosystem: '', show: '', page: 1 };
let sbomFilter = { ...NO_SBOM_FILTERS };

const relationText = direct => (direct === true ? 'Direct' : direct === false ? 'Indirect' : 'Unknown');

async function packageDialog(row) {
  const p = await api(`/api/sbom/package?${new URLSearchParams({ ecosystem: row.ecosystem, name: row.name })}`);
  const found = new Map(p.uses.flatMap(u => u.vulnerabilities).map(v => [v.id, v]));
  let dialog = null;
  const openVulnerability = v => busy(null, async () => { dialog.close(); await vulnerabilityDialog(v.id); });
  dialog = openDialog({
    title: `${p.name} · ${ecosystemName(p.ecosystem)}`, wide: true,
    body: h('div', { class: 'form' },
      h('div', {}, h('h2', {}, 'Where it is used'), table(['Version', 'Repository', 'Used through', 'Imported in'], p.uses.map(u => h('tr', {},
        h('td', { class: 'mono' }, u.version || 'Unknown'),
        h('td', { class: 'break' }, u.repository, h('div', { class: 'muted small' }, `${u.branch} · ${u.file}`)),
        h('td', { class: 'break' }, u.via.length ? u.via.join(' → ') : relationText(u.direct), ' ', devTag(u.dev)),
        h('td', { class: 'break' }, u.used_in ? h('span', { class: 'mono' }, u.used_in) : USE[u.use]))))),
      p.total > p.uses.length && h('p', { class: 'muted small' }, `The first ${p.uses.length} of ${p.total} are shown.`),
      found.size > 0 && h('div', {}, h('h2', {}, 'Open vulnerabilities'), table(['Severity', 'Problem', 'Fixed in'], [...found.values()].map(v => h('tr', {},
        h('td', {}, severityLabel(v.severity)),
        h('td', {}, h('button', { class: 'btn-link break', type: 'button', onclick: () => openVulnerability(v) }, v.title), h('div', { class: 'muted small mono' }, v.advisory)),
        h('td', { class: 'break' }, v.fixed || 'No fix yet')))))),
  });
}

function sbomExportDialog(data, query) {
  const format = select('format', [['cyclonedx', 'CycloneDX (JSON), the standard for customers and other tools'], ['csv', 'CSV, the list as filtered on this page']], 'cyclonedx');
  const source = field('Repository', select('source', data.sources.map((s, i) => [String(i), `${s.repository} · ${s.branch}`]), '0'));
  format.addEventListener('change', () => { source.hidden = format.value !== 'cyclonedx'; });
  openDialog({
    title: 'Export package list', submit: 'Download', body: h('div', { class: 'form' }, field('Format', format), source),
    onSubmit: async form => {
      const chosen = data.sources[Number(form.get('source'))];
      const params = form.get('format') === 'csv' ? query() : new URLSearchParams({ repository: chosen.repository, branch: chosen.branch });
      params.set('format', form.get('format'));
      location.assign(`/api/sbom/export?${params}`);
    },
  });
}

async function sbom() {
  const params = hashParams();
  if ([...params].length) {
    sbomFilter = { ...NO_SBOM_FILTERS, ...Object.fromEntries([...params].filter(([k]) => k in NO_SBOM_FILTERS)) };
    window.history.replaceState(null, '', '#sbom');
  }
  const f = sbomFilter;
  const query = () => new URLSearchParams(Object.entries(f).filter(([, v]) => v !== ''));
  const results = h('div', {});
  let data, request = 0;
  const redraw = () => {
    const s = data.summary;
    const move = step => h('button', { class: 'btn btn-small', type: 'button', disabled: data.page + step < 1 || data.page + step > data.pages, onclick: () => { f.page = data.page + step; load(); } }, step < 0 ? 'Previous' : 'Next');
    results.replaceChildren(h('div', { class: 'stack' },
      h('div', { class: 'stats' }, stat('Packages', s.packages, plural(s.versions, 'version')), stat('Chosen directly', s.direct, 'The others come with them'),
        stat('Vulnerable', s.vulnerable, s.packages ? `${Math.round(100 * s.vulnerable / s.packages)}% of all packages` : null), stat('Only for development', s.dev)),
      data.without_inventory.length > 0 && h('div', { class: 'notice' }, `No package list yet for ${data.without_inventory.join(', ')}. Run a dependency scan.`),
      data.unlisted.length > 0 && h('details', { class: 'notice' }, h('summary', {}, `${plural(data.unlisted.length, 'file')} could not be listed completely`),
        h('ul', {}, data.unlisted.map(u => h('li', { class: 'break' }, `${u.repository} · ${u.branch} · `, h('span', { class: 'mono' }, u.file), `: ${u.reason}`))),
        'Their packages, and vulnerabilities in them, can be missing here. Commit lock files and pin versions to include them.'),
      panel(null, data.packages.length ? table(['Package', 'Version', 'Vulnerabilities', 'Update to', 'Licence', 'Dependency', 'Used in'], data.packages.map(p => h('tr', {},
        h('td', { class: 'package' }, h('button', { class: 'btn-link break', type: 'button', onclick: e => busy(e.target, () => packageDialog(p)) }, h('strong', {}, p.name)), h('div', { class: 'muted small' }, ecosystemName(p.ecosystem))),
        h('td', { class: 'mono break' }, p.versions.join(', ') || 'Unknown'), h('td', {}, severityCounts(p.severity)),
        h('td', { class: 'mono break' }, p.vulnerabilities ? p.update_to || 'No fix yet' : '–'),
        h('td', { class: 'break' }, p.licenses.join(', ') || h('span', { class: 'muted' }, 'Not stated')),
        h('td', {}, relationText(p.direct), ' ', devTag(p.dev), ' ', useTag(p.use)),
        h('td', { class: 'nowrap', title: p.repositories.join('\n') }, p.repositories.length === 1 ? '1 repository' : `${p.repositories.length} repositories`))))
        : emptyState(data.sources.length ? 'No matching packages' : 'No packages yet', data.sources.length ? 'Change the filters to see more.' : 'The list is made by the next dependency scan of a branch.')),
      data.pages > 1 && h('div', { class: 'actions' }, move(-1), h('span', { class: 'muted' }, `Page ${data.page} of ${data.pages}, ${plural(data.total, 'package')}`), move(1))));
  };
  async function load() {
    const id = ++request;
    const fresh = await api(`/api/sbom?${query()}`);
    if (id !== request) return;
    data = fresh;
    redraw();
  }
  const set = (key, value) => { f[key] = value; f.page = 1; load().catch(e => toast(e.message, true)); };
  await load();
  const pickFilter = (key, label, options) => select(key, options, f[key], { 'aria-label': label, onchange: e => set(key, e.target.value) });
  const search = h('input', { type: 'search', placeholder: 'Search package, version or licence', 'aria-label': 'Search packages', value: f.q });
  search.addEventListener('input', debounce(() => set('q', search.value)));
  const repositories = [...new Set([...data.sources.map(s => s.repository), f.repository].filter(Boolean))].sort();
  return h('div', {},
    pageHead('SBOM', 'Software bill of materials: every third-party package in the latest scan of each branch',
      h('button', { class: 'btn', type: 'button', disabled: !data.sources.length, onclick: () => sbomExportDialog(data, query) }, 'Export')),
    h('div', { class: 'filters' }, search,
      pickFilter('repository', 'Repository', [['', 'All repositories'], ...repositories.map(r => [r, r])]),
      pickFilter('ecosystem', 'Ecosystem', [['', 'All ecosystems'], ...[...new Set([...data.ecosystems, f.ecosystem].filter(Boolean))].map(e => [e, ecosystemName(e)])]),
      pickFilter('show', 'Show', [['', 'All packages'], ['vulnerable', 'With vulnerabilities'], ['direct', 'Chosen directly'], ['not-used', 'Chosen, but no use found'], ['dev', 'Only for development'], ['several', 'In several versions'], ['no-license', 'Without a stated licence']])),
    results);
}
