"""
Is a package really used? Looks for imports of each package in the source code.

Three answers: 'used' (an import was found), 'not_found' (none was found, in a
language where that says something) and 'unknown'. When in doubt it is
'unknown': code can load packages in ways nobody can see from the outside. So
the answer helps to decide what to do first, and never hides a vulnerability.

The files are hostile input. They are only read as text, with limits.
"""

import json
import os
import re
import time
from collections import defaultdict

MAX_FILES = 40_000
MAX_FILE_BYTES = 1_000_000
MAX_TOTAL_BYTES = 150_000_000
MAX_SECONDS = 60
_SKIP_DIRS = {'node_modules', 'vendor', '.venv', 'venv', 'bower_components', 'site-packages', '.git'}

_LANGUAGE = {
    **dict.fromkeys(('npm', 'yarn', 'pnpm', 'bun', 'node-pkg'), 'js'),
    **dict.fromkeys(('pip', 'pipenv', 'poetry', 'uv', 'pylock'), 'python'),
    **dict.fromkeys(('pom', 'gradle', 'sbt'), 'java'),
    'gomod': 'go', 'cargo': 'rust', 'bundler': 'ruby', 'composer': 'php',
}
_FILES = {
    **dict.fromkeys(('.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx', '.vue', '.svelte', '.astro'), 'js'),
    **dict.fromkeys(('.html', '.css', '.scss', '.sass', '.less', '.json'), 'js-text'),
    '.py': 'python', '.pyi': 'python', '.ipynb': 'python', '.go': 'go', '.rs': 'rust', '.rb': 'ruby', '.erb': 'ruby',
    **dict.fromkeys(('.java', '.kt', '.kts', '.scala', '.groovy'), 'java'), '.php': 'php',
}
_MANIFESTS = {'package-lock.json', 'npm-shrinkwrap.json', 'composer.json', 'composer.lock', 'packages.lock.json'}

_JS_IMPORT = re.compile(r'''(?:\bfrom|\bimport|\brequire\s{0,5}\(|\bimport\s{0,5}\(|\brequire\.resolve\s{0,5}\()\s{0,20}["'`]([^"'`\s]{1,200})["'`]''')
_TEXT = re.compile(r'''["'`]([^"'`\s]{1,200})["'`]''')
_PY_IMPORT = re.compile(r'''^[ \t"]{0,200}(?:from[ \t]{1,20}([\w.]{1,200})[ \t]{1,20}import\b|import[ \t]{1,20}([\w., \t]{1,500}))''', re.M)
_GO_IMPORT = re.compile(r'^[ \t]{0,20}(?:import[ \t]{1,20})?(?:[\w.]{1,100}[ \t]{1,20})?"([^"\s]{1,300})"[ \t]{0,20}(?://.{0,300})?\r?$', re.M)
_RUST_USE = re.compile(r'\b([a-z_][a-z0-9_]{0,100})::|\bextern[ \t]{1,10}crate[ \t]{1,10}(\w{1,100})|\buse[ \t]{1,10}(\w{1,100})')
_JAVA_IMPORT = re.compile(r'^[ \t]{0,20}import[ \t]{1,20}(?:static[ \t]{1,20})?([\w.]{1,300})', re.M)
_RUBY_REQUIRE = re.compile(r'''\brequire[ \t(]{1,10}["']([^"'\s]{1,200})["']''')
_PHP_USE = re.compile(r'^[ \t]{0,20}use[ \t]{1,20}(?:function[ \t]{1,20}|const[ \t]{1,20})?\\?([\w\\]{1,300})', re.M)

# Python packages do not say what they are imported as. For these it is known,
# so not finding an import says something.
_PYTHON_MODULES = {
    'pyyaml': 'yaml', 'pillow': 'PIL', 'beautifulsoup4': 'bs4', 'scikit-learn': 'sklearn', 'opencv-python': 'cv2',
    'opencv-python-headless': 'cv2', 'python-dateutil': 'dateutil', 'python-dotenv': 'dotenv', 'pyjwt': 'jwt',
    'pycryptodome': 'Crypto', 'pycrypto': 'Crypto', 'pyopenssl': 'OpenSSL', 'mysqlclient': 'MySQLdb', 'protobuf': 'google.protobuf',
    'psycopg2-binary': 'psycopg2', 'python-jose': 'jose', 'djangorestframework': 'rest_framework', 'msgpack-python': 'msgpack',
    'attrs': 'attr attrs', 'setuptools': 'setuptools pkg_resources', 'python-multipart': 'multipart python_multipart',
    'grpcio': 'grpc', 'pyzmq': 'zmq', 'gitpython': 'git', 'pymysql': 'pymysql', 'python-magic': 'magic', 'markupsafe': 'markupsafe',
    **{name: name for name in (
        'flask', 'django', 'requests', 'urllib3', 'jinja2', 'numpy', 'pandas', 'scipy', 'aiohttp', 'httpx', 'fastapi', 'starlette',
        'tornado', 'werkzeug', 'sqlalchemy', 'lxml', 'cryptography', 'paramiko', 'boto3', 'botocore', 'celery', 'redis', 'pydantic',
        'click', 'rsa', 'idna', 'certifi', 'simplejson', 'ujson', 'markdown', 'mako', 'bleach', 'twisted', 'scrapy', 'tensorflow',
        'torch', 'transformers', 'matplotlib', 'sanic', 'bottle', 'gevent', 'babel', 'sqlparse', 'tqdm', 'joblib', 'pygments')},
}
# Java packages whose classes are not named after the group.
_JAVA_PACKAGES = {
    'com.fasterxml.jackson.core:jackson-databind': 'com.fasterxml.jackson.databind',
    'com.fasterxml.jackson.core:jackson-core': 'com.fasterxml.jackson.core',
    'com.google.code.gson:gson': 'com.google.gson', 'com.google.guava:guava': 'com.google.common',
    'commons-collections:commons-collections': 'org.apache.commons.collections', 'commons-io:commons-io': 'org.apache.commons.io',
    'commons-fileupload:commons-fileupload': 'org.apache.commons.fileupload', 'commons-codec:commons-codec': 'org.apache.commons.codec',
    'org.apache.httpcomponents:httpclient': 'org.apache.http', 'org.yaml:snakeyaml': 'org.yaml.snakeyaml', 'junit:junit': 'org.junit',
    'mysql:mysql-connector-java': 'com.mysql', 'log4j:log4j': 'org.apache.log4j',
    'org.apache.logging.log4j:log4j-core': 'org.apache.logging.log4j.core', 'org.apache.logging.log4j:log4j-api': 'org.apache.logging.log4j',
}


def _js_package(text):
    """'@scope/name/file' -> '@scope/name', 'lodash/fp' -> 'lodash'."""
    text = text.rpartition('node_modules/')[2].lstrip('~')
    parts = text.split('/')
    return '/'.join(parts[:2]) if text.startswith('@') else parts[0]


def _prefixes(name, separator):
    parts = name.split(separator)
    return [separator.join(parts[:n]) for n in range(1, len(parts) + 1)]


class _Code:
    """What the source code imports and mentions, and where."""

    def __init__(self):
        self.imports = defaultdict(dict)  # language -> name -> 'file:line'
        self.mentions = defaultdict(set)
        self.languages = set()
        self.complete = True
        self.renamed_crates = False

    def _add(self, language, names, content, position, file):
        known = self.imports[language]
        fresh = [n for n in names if n and n not in known]
        if fresh:
            where = f"{file}:{content.count(chr(10), 0, position) + 1}"
            known.update(dict.fromkeys(fresh, where))

    def read(self, language, content, file):
        if language == 'js-text':
            self.mentions['js'].update(_js_package(m) for m in _TEXT.findall(content))
            return
        self.languages.add(language)
        if language == 'js':
            for m in _JS_IMPORT.finditer(content):
                self._add('js', [_js_package(m[1])], content, m.start(1), file)
            self.mentions['js'].update(_js_package(m) for m in _TEXT.findall(content))
        elif language == 'python':
            for m in _PY_IMPORT.finditer(content):
                modules = [m[1]] if m[1] else [part.split()[0] for part in m[2].split(',') if part.split()]
                for module in modules:
                    self._add('python', _prefixes(module, '.'), content, m.start(1) if m[1] else m.start(2), file)
            self.mentions['python'].update(m.split('.')[0] for m in _TEXT.findall(content))
        elif language == 'go':
            for m in _GO_IMPORT.finditer(content):
                self._add('go', _prefixes(m[1], '/'), content, m.start(1), file)
        elif language == 'rust':
            for m in _RUST_USE.finditer(content):
                self._add('rust', [m[1] or m[2] or m[3]], content, m.start(), file)
        elif language == 'java':
            for m in _JAVA_IMPORT.finditer(content):
                self._add('java', _prefixes(m[1], '.'), content, m.start(1), file)
        elif language == 'ruby':
            for m in _RUBY_REQUIRE.finditer(content):
                self._add('ruby', _prefixes(m[1], '/'), content, m.start(1), file)
        elif language == 'php':
            for m in _PHP_USE.finditer(content):
                self._add('php', [m[1].lower()], content, m.start(1), file)

    def read_package_json(self, content):
        """Tools named in scripts and settings, but not the list of dependencies."""
        try:
            data = json.loads(content)
        except (ValueError, RecursionError):
            self.complete = False
            return
        if isinstance(data, dict):
            rest = json.dumps({k: v for k, v in data.items() if not k.lower().endswith('dependencies')})
            self.mentions['js'].update(_js_package(w) for w in re.findall(r'[@\w./-]{1,200}', rest))


def read_code(root):
    code, files, size, deadline = _Code(), 0, 0, time.monotonic() + MAX_SECONDS
    for directory, folders, names in os.walk(root):
        folders[:] = sorted(f for f in folders if f not in _SKIP_DIRS)
        for name in sorted(names):
            path = os.path.join(directory, name)
            language = _FILES.get(os.path.splitext(name)[1].lower())
            special = name in ('package.json', 'Cargo.toml')
            if name in _MANIFESTS or not (language or special) or os.path.islink(path):
                continue
            files, length = files + 1, os.path.getsize(path)
            if length > MAX_FILE_BYTES:
                code.complete = code.complete and language == 'js-text'
                continue
            size += length
            if files > MAX_FILES or size > MAX_TOTAL_BYTES or time.monotonic() > deadline:
                code.complete = False
                return code
            with open(path, encoding='utf-8', errors='replace') as f:
                content = f.read()
            if name == 'package.json':
                code.read_package_json(content)
            elif name == 'Cargo.toml':
                code.renamed_crates = code.renamed_crates or bool(re.search(r'\bpackage\s{0,5}=', content))
            else:
                code.read(language, content, os.path.relpath(path, root)[:1000])
    return code


def _own_use(package, code):
    """(answer, where) for a package itself, without looking at what depends on it."""
    language, name = _LANGUAGE.get(package['ecosystem']), package['name']
    if language is None or language not in code.languages:
        return 'unknown', ''
    imports, mentions = code.imports[language], code.mentions[language]
    candidates, certain = [], False
    if language == 'js':
        candidates, certain = [name], name not in mentions and not name.startswith('@types/')
    elif language == 'python':
        plain = re.sub(r'[-_.]+', '-', name).lower()
        known = _PYTHON_MODULES.get(plain)
        candidates = known.split() if known else [plain.replace('-', '_'), name, plain.replace('-', '.')]
        certain = bool(known) and not mentions.intersection(candidates)
    elif language == 'go':
        candidates, certain = [name], '.' in name.split('/')[0]
    elif language == 'rust':
        candidates, certain = [name.replace('-', '_')], not code.renamed_crates
    elif language == 'java':
        group, _, artifact = name.partition(':')
        candidates = [_JAVA_PACKAGES[name]] if name in _JAVA_PACKAGES else [f"{group}.{artifact.split('-')[-1]}"]
    elif language == 'ruby':
        candidates = [name, name.replace('-', '/')]
    elif language == 'php':
        vendor, _, project = name.lower().replace('-', '').partition('/')
        for used, where in imports.items():
            parts = used.split('\\')
            if parts[0] == vendor and (project in vendor or project in parts[1:]):
                return 'used', where
    for candidate in candidates:
        if candidate in imports:
            return 'used', imports[candidate]
    # Tools for development are started from the command line, not imported.
    return ('not_found' if certain and code.complete and not package['dev'] else 'unknown'), ''


def _spread(start, packages):
    """Everything the given packages need: id -> the package it was reached from first."""
    origin = {i: i for i in start}
    queue = list(start)
    while queue:
        current = queue.pop()
        for needed in packages[current]['depends_on']:
            if needed in packages and needed not in origin:
                origin[needed] = origin[current]
                queue.append(needed)
    return origin


def mark_usage(packages, root):
    """Set `use` and `used_in` on every package of the inventory."""
    code = read_code(root)
    files = defaultdict(dict)
    for package in packages:
        files[package['file']][package['id']] = package
    for listed in files.values():
        own = {i: _own_use(p, code) for i, p in listed.items()}
        used = _spread([i for i, (answer, _) in own.items() if answer == 'used'], listed)
        # Where nothing says whether a package was chosen or came with another
        # one, somebody else may need it.
        doubtful = _spread([i for i, (answer, _) in own.items() if answer != 'used' and listed[i]['direct'] is not False
                            and (answer == 'unknown' or listed[i]['direct'] is None)], listed)
        explained = _spread([i for i, p in listed.items() if p['direct'] is not False], listed)
        for i, package in listed.items():
            if i in used:
                package['use'], package['used_in'] = 'used', own[used[i]][1]
            elif i in doubtful or i not in explained:
                package['use'], package['used_in'] = 'unknown', ''
            else:
                package['use'], package['used_in'] = 'not_found', ''
