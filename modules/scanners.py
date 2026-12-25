"""
Runs git and the security scanners against untrusted repositories.

A scanned repository may be hostile (a pull request can come from anyone), so:
  * commands are argument lists; no shell is involved
  * child processes get a minimal environment without the app's secrets
  * nothing in the repository is executed: no hooks, filters, submodules,
    package installs or build tools
  * settings committed to the repository cannot reconfigure a scanner or hide
    findings from it
  * scanners run in isolation from the app's files (see sandbox.py)
  * a scanner that is missing, fails or returns garbage is reported as such,
    never as "no findings"
"""

import base64
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading

from modules import inventory, paths, sandbox
from modules.env_config import env_config
from modules.usage import mark_usage

logger = logging.getLogger(__name__)

GIT_BASE_URL = 'https://github.com'
GIT_PROTOCOL = 'https'
MAX_OUTPUT_BYTES = 200 * 1024 * 1024
MAX_MARKER_FILE_BYTES = 20 * 1024 * 1024
CHECKOUT_DIR = 'repo'

DEFAULT_RULES = ('generic,javascript,typescript,python,java,go,ruby,php,csharp,kotlin,'
                 'c,rust,scala,swift,solidity,dockerfile')

# Files with which a repository could change what the scanners report.
_SCANNER_CONFIG_RE = re.compile(
    r'\.(\w*grep|trivy|trufflehog|snyk|git)ignore|\.snyk|trivy(-secret)?\.ya?ml', re.I)
_IGNORE_MARKER_RE = re.compile(rb'(trufflehog|trivy|tfsec|cfsec):ignore', re.I)


class ScannerError(Exception):
    """A tool did not produce a trustworthy result; safe to show to users."""

    output = ''  # end of the tool's error output, not meant for users


class ScannerMissing(ScannerError):
    """The tool, or something it needs, is not installed or configured."""


# ---------------------------------------------------------------- Processes

def _tool_path():
    home = os.path.expanduser('~')
    extra = [os.path.join(home, p) for p in
             ('.local/bin', 'go/bin', '.npm-global/bin', '.opengrep/cli/latest')]
    return os.pathsep.join([paths.TOOLS_DIR, os.environ.get('PATH', os.defpath), *extra])


def find_tool(name):
    return shutil.which(name, path=_tool_path())


def _child_env(extra=None):
    env = {
        'PATH': _tool_path(),
        'HOME': paths.ensure_private_dir(paths.SCANNER_HOME),
        'LANG': 'C.UTF-8',
        'NO_COLOR': '1',
    }
    for name in ('HTTPS_PROXY', 'HTTP_PROXY', 'NO_PROXY', 'https_proxy', 'http_proxy', 'no_proxy',
                 'SSL_CERT_FILE', 'SSL_CERT_DIR'):
        if os.environ.get(name):
            env[name] = os.environ[name]
    env.update(extra or {})
    return env


_running = set()
_stopping = threading.Event()


def _kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def stop_all():
    """Shutdown: end running tools and refuse to start new ones."""
    _stopping.set()
    for process in list(_running):
        _kill_group(process)


def run_scanner(argv, workdir, timeout, read=(), keeps_data=False, network=False, cwd=None, extra_env=None, **kwargs):
    """Run a scanner in isolation. It cannot change the checkout.

    Only tools with keeps_data share a folder between scans (for a database).
    """
    if sandbox.required() and sandbox.level() == 'none':
        raise ScannerError('Scanner isolation is required but does not work on this system')
    scratch = os.path.join(workdir, 'scratch')
    shutil.rmtree(scratch, ignore_errors=True)
    os.mkdir(scratch, 0o700)
    home = paths.ensure_private_dir(paths.SCANNER_HOME) if keeps_data else scratch
    command = sandbox.wrap(argv, cwd or workdir, read=[os.path.join(workdir, CHECKOUT_DIR), *read],
                           write=sorted({scratch, home}), network=network)
    return run_tool(command, cwd or workdir, timeout, name=os.path.basename(argv[0]),
                    extra_env={'HOME': home, 'TMPDIR': scratch, **(extra_env or {})}, **kwargs)


def run_tool(argv, cwd, timeout, ok_codes=(0,), extra_env=None, name=None):
    """Run a command and return its stdout as text."""
    name = name or os.path.basename(argv[0])
    if _stopping.is_set():
        raise ScannerError('The application is shutting down')
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        process = subprocess.Popen(
            argv, cwd=cwd, env=_child_env(extra_env), stdin=subprocess.DEVNULL,
            stdout=out, stderr=err, start_new_session=True)
        _running.add(process)
        if _stopping.is_set():  # stop_all() may have run just before the add
            _kill_group(process)
        try:
            code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired as e:
            raise ScannerError(f'{name} timed out after {timeout} seconds') from e
        finally:
            # Also stops helpers the tool may have left behind.
            _kill_group(process)
            process.wait()
            _running.discard(process)
        if code not in ok_codes:
            err.seek(0, os.SEEK_END)
            err.seek(max(0, err.tell() - 2000))
            error = ScannerError(f'{name} failed (exit code {code})')
            error.output = err.read().decode('utf-8', 'replace')
            logger.error('%s exited with %s: %s', name, code, error.output)
            raise error
        if out.seek(0, os.SEEK_END) > MAX_OUTPUT_BYTES:
            raise ScannerError(f'{name} produced too much output')
        out.seek(0)
        return out.read().decode('utf-8', 'replace')


def _require(name):
    path = find_tool(name)
    if not path:
        raise ScannerMissing(f'{name} is not installed')
    return path


def _parse_json(text, name):
    try:
        return json.loads(text)
    except ValueError as e:
        raise ScannerError(f'{name} returned invalid output') from e


# ----------------------------------------------------------------- Checkout

def _git_env(token):
    # Passed through the environment so the token is neither visible in the
    # process list nor written to the repository's configuration.
    settings = [
        ('protocol.allow', 'never'),
        (f'protocol.{GIT_PROTOCOL}.allow', 'always'),
        ('http.followRedirects', 'false'),
        ('credential.helper', ''),
        ('core.hooksPath', os.devnull),
        ('core.fsmonitor', 'false'),
        ('core.symlinks', 'false'),
        ('submodule.recurse', 'false'),
        ('init.defaultBranch', 'main'),
        ('advice.detachedHead', 'false'),
    ]
    if token:
        basic = base64.b64encode(f'x-access-token:{token}'.encode()).decode()
        settings.append((f'http.{GIT_BASE_URL}/.extraheader', f'Authorization: Basic {basic}'))
    env = {
        'GIT_TERMINAL_PROMPT': '0',
        'GIT_CONFIG_NOSYSTEM': '1',
        'GIT_CONFIG_GLOBAL': os.devnull,
        'GIT_ATTR_NOSYSTEM': '1',
        'GIT_LFS_SKIP_SMUDGE': '1',
        'GIT_CONFIG_COUNT': str(len(settings)),
    }
    for i, (key, value) in enumerate(settings):
        env[f'GIT_CONFIG_KEY_{i}'] = key
        env[f'GIT_CONFIG_VALUE_{i}'] = value
    return env


def _tree_size(root):
    total = 0
    for directory, _, files in os.walk(root):
        for name in files:
            total += os.lstat(os.path.join(directory, name)).st_size
    return total


def _neutralise(repo_dir):
    """Remove everything the repository could use to influence the scanners."""
    removed = []
    for directory, _, files in os.walk(repo_dir):
        for name in files:
            path = os.path.join(directory, name)
            if os.path.islink(path):
                continue
            if _SCANNER_CONFIG_RE.fullmatch(name):
                os.unlink(path)
                removed.append(os.path.relpath(path, repo_dir))
                continue
            if os.path.getsize(path) > MAX_MARKER_FILE_BYTES:
                continue
            with open(path, 'rb') as f:
                content = f.read()
            if _IGNORE_MARKER_RE.search(content):
                with open(path, 'wb') as f:
                    f.write(_IGNORE_MARKER_RE.sub(rb'\1_ignore', content))
                removed.append(os.path.relpath(path, repo_dir) + ' (inline ignore)')
    if removed:
        logger.info('Disregarding %d scanner setting(s) in the repository: %s',
                    len(removed), ', '.join(removed[:20]))
    return removed


def checkout(owner, name, ref, token, workdir, expected_sha=None):
    """Fetch one commit into workdir/repo and return its SHA."""
    git = _require('git')
    repo_dir = os.path.join(workdir, CHECKOUT_DIR)
    os.mkdir(repo_dir, 0o700)
    env = _git_env(token)

    def run(*args, timeout=60):
        return run_tool([git, *args], repo_dir, timeout, extra_env=env)

    run('init', '--quiet')
    run('fetch', '--quiet', '--no-tags', '--depth=1', f'{GIT_BASE_URL}/{owner}/{name}.git',
        f'+{ref}:refs/scan/head', timeout=600)
    sha = run('rev-parse', '--verify', 'refs/scan/head^{commit}').strip()
    if expected_sha and sha != expected_sha:
        raise ScannerError('The pull request was updated while the scan was queued')
    run('checkout', '--quiet', '--force', '--detach', sha, timeout=300)
    shutil.rmtree(os.path.join(repo_dir, '.git'))

    limit = env_config.get_int('MAX_REPO_MB', 2048, 1, 1024 * 1024)
    if _tree_size(repo_dir) > limit * 1024 * 1024:
        raise ScannerError(f'The repository is larger than MAX_REPO_MB ({limit} MB)')
    _neutralise(repo_dir)
    return sha


def _relative(path):
    """Path inside the repository (scanners run one directory above it)."""
    path = str(path or 'unknown').replace('\\', '/')
    while path.startswith('./'):
        path = path[2:]
    prefix = CHECKOUT_DIR + '/'
    return path[len(prefix):] if path.startswith(prefix) else path


# ----------------------------------------------------------------- Scanners

def opengrep_rule_dirs():
    base = env_config.get_setting('OPENGREP_RULES_DIR') or os.path.join(paths.RULES_DIR, 'opengrep-rules')
    wanted = env_config.get_setting('OPENGREP_RULES', DEFAULT_RULES).split(',')
    names = [n.strip() for n in wanted if re.fullmatch(r'\s*[A-Za-z0-9_-]+\s*', n)]
    return [d for d in (os.path.join(base, n) for n in names) if os.path.isdir(d)]


def run_opengrep(workdir):
    tool = _require('opengrep')
    rules = opengrep_rule_dirs()
    if not rules:
        raise ScannerMissing('OpenGrep rules are not installed (run setup.sh)')
    argv = [tool, 'scan', '--json', '--quiet', '--disable-nosem', '--no-git-ignore',
            '--max-target-bytes=5000000']
    argv += [f'--config={d}' for d in rules]
    report = _parse_json(run_scanner([*argv, CHECKOUT_DIR], workdir, 1800, read=rules, ok_codes=(0, 1)), 'opengrep')
    if not isinstance(report, dict) or not isinstance(report.get('results'), list):
        raise ScannerError('opengrep returned invalid output')
    for result in report['results']:
        result['path'] = _relative(result.get('path'))
    return report['results']


def run_trufflehog(workdir):
    argv = [_require('trufflehog'), 'filesystem', CHECKOUT_DIR, '--json', '--no-update']
    # Verification sends each secret to the service it belongs to.
    verify = env_config.get_bool('TRUFFLEHOG_VERIFY')
    if not verify:
        argv.append('--no-verification')
    results = []
    for line in run_scanner(argv, workdir, 1200, network=verify).splitlines():
        if not line.strip():
            continue
        item = _parse_json(line, 'trufflehog')
        if not isinstance(item, dict) or 'DetectorType' not in item:
            continue
        location = ((item.get('SourceMetadata') or {}).get('Data') or {}).get('Filesystem') or {}
        results.append({
            'file': _relative(location.get('file')),
            'line': location.get('line') or 0,
            'detector': str(item.get('DetectorName') or 'Secret'),
            'description': str(item.get('DetectorDescription') or ''),
            'verified': bool(item.get('Verified')),
            'secret': str(item.get('Raw') or ''),  # used for the fingerprint, never stored
        })
    return results


class DependencyReport(list):
    """Vulnerable packages, plus the inventory of all packages."""

    inventory = None
    problem = None  # why the result is only partial


# Trivy locks its cache, and must not download its database twice at once.
_trivy_lock = threading.Lock()


def run_trivy(workdir):
    argv = [_require('trivy'), 'fs', '--scanners', 'vuln', '--format', 'json', '--quiet',
            '--list-all-pkgs', '--include-dev-deps', '--disable-telemetry', '--skip-version-check', CHECKOUT_DIR]
    # Without this, Java dependencies are looked up at Maven Central.
    offline = ['--offline-scan'] if env_config.get_bool('TRIVY_OFFLINE') else []
    problem = None

    def trivy(*extra):
        return run_scanner([*argv, *extra], workdir, 1200, keeps_data=True, network=True)
    with _trivy_lock:
        try:
            output = trivy(*offline)
        except ScannerError as e:
            # Maven Central blocks an address for a while after many lookups.
            if offline or 'maven' not in e.output.lower():
                raise
            problem = 'Maven Central did not answer, so indirect Java packages are missing'
            output = trivy('--offline-scan')
        report = _parse_json(output, 'trivy')
    if not isinstance(report, dict):
        raise ScannerError('trivy returned invalid output')
    results = DependencyReport()
    results.inventory = {'packages': inventory.packages_from_trivy(report, _relative),
                         'unlisted': inventory.find_unlisted(os.path.join(workdir, CHECKOUT_DIR))}
    mark_usage(results.inventory['packages'], os.path.join(workdir, CHECKOUT_DIR))
    use = {(p['file'], p['name'], p['version']): p for p in results.inventory['packages']}
    if problem:
        results.problem = problem
        results.inventory['unlisted'].insert(0, {'file': 'Java projects', 'reason': problem})
    for target in report.get('Results') or []:
        development = {(p.get('Name'), p.get('Version')) for p in target.get('Packages') or [] if p.get('Dev')}
        for vuln in target.get('Vulnerabilities') or []:
            known = use.get((_relative(target.get('Target')), vuln.get('PkgName'), vuln.get('InstalledVersion')), {})
            results.append({
                'use': known.get('use'), 'used_in': known.get('used_in') or '',
                'file': _relative(target.get('Target')),
                'package': vuln.get('PkgName') or 'unknown',
                'installed': vuln.get('InstalledVersion') or '',
                'fixed': vuln.get('FixedVersion') or '',
                'severity': vuln.get('Severity') or 'UNKNOWN',
                'title': vuln.get('Title') or '',
                'description': vuln.get('Description') or '',
                'cve': vuln.get('VulnerabilityID') or '',
                'cwe': vuln.get('CweIDs') or [],
                'dev': (vuln.get('PkgName'), vuln.get('InstalledVersion')) in development,
            })
    return results


def run_trivy_config(workdir):
    """Docker, Terraform, Kubernetes, Helm and CloudFormation files.

    Runs without network: these files can name modules on any server, which
    Trivy would download. The checks are part of Trivy.
    """
    argv = [_require('trivy'), 'fs', '--scanners', 'misconfig', '--format', 'json', '--quiet', '--timeout', '15m',
            '--skip-check-update', '--disable-telemetry', '--skip-version-check', CHECKOUT_DIR]
    report = _parse_json(run_scanner(argv, workdir, 1200), 'trivy')
    if not isinstance(report, dict):
        raise ScannerError('trivy returned invalid output')
    results = []
    for target in report.get('Results') or []:
        for item in target.get('Misconfigurations') or []:
            if item.get('Status', 'FAIL') != 'FAIL':
                continue
            cause = item.get('CauseMetadata') or {}
            lines = (cause.get('Code') or {}).get('Lines') or []
            results.append({
                'file': _relative(target.get('Target')),
                'line': cause.get('StartLine') or 0,
                'kind': str(target.get('Type') or ''),
                'rule': str(item.get('ID') or 'unknown'),
                'title': str(item.get('Title') or ''),
                'message': str(item.get('Message') or ''),
                'description': str(item.get('Description') or '').strip(),
                'resolution': str(item.get('Resolution') or '').strip(),
                'resource': str(cause.get('Resource') or ''),
                'severity': item.get('Severity') or 'UNKNOWN',
                'code': '\n'.join(str(line.get('Content') or '') for line in lines if line.get('IsCause')),
            })
    return results


# Lock files are parsed. The others make Snyk run the project's own build tool,
# which executes code from the repository.
_SNYK_STATIC = ('package-lock.json', 'yarn.lock', 'Gemfile.lock')
_SNYK_BUILD = ('pom.xml', 'build.gradle', 'requirements.txt')
_SNYK_LEVELS = {'error': 'HIGH', 'warning': 'MEDIUM', 'note': 'LOW'}


def snyk_token():
    token = env_config.get_setting('SNYK_TOKEN')
    return token if token and token.lower() != 'skip' else ''


def run_snyk(workdir):
    tool = _require('snyk')
    token = snyk_token()
    if not token:
        raise ScannerMissing('SNYK_TOKEN is not configured')
    repo_dir = os.path.join(workdir, CHECKOUT_DIR)
    results = []

    def snyk(*args):
        # 0: clean, 1: issues found, 3: nothing Snyk supports in this project
        output = run_scanner([tool, *args, '--json'], workdir, 1200, cwd=repo_dir, keeps_data=True,
                             network=True, ok_codes=(0, 1, 3), extra_env={'SNYK_TOKEN': token})
        return _parse_json(output, 'snyk') if output.strip() else {}

    report = snyk('code', 'test')
    for run in report.get('runs') or []:
        for item in run.get('results') or []:
            rule = str(item.get('ruleId') or '')
            for location in item.get('locations') or []:
                physical = location.get('physicalLocation') or {}
                results.append({
                    'kind': 'code',
                    'file': _relative((physical.get('artifactLocation') or {}).get('uri')),
                    'line': (physical.get('region') or {}).get('startLine') or 0,
                    'rule': rule,
                    'title': rule.split('/')[-1],
                    'message': (item.get('message') or {}).get('text') or '',
                    'severity': _SNYK_LEVELS.get(item.get('level'), 'LOW'),
                })

    manifests = _SNYK_STATIC
    if env_config.get_bool('SNYK_ALLOW_BUILD'):
        manifests += _SNYK_BUILD
    for manifest in manifests:
        if not os.path.isfile(os.path.join(repo_dir, manifest)):
            continue
        report = snyk('test', f'--file={manifest}')
        for vuln in report.get('vulnerabilities') or []:
            results.append({
                'kind': 'dependency',
                'file': manifest,
                'package': vuln.get('packageName') or 'unknown',
                'installed': vuln.get('version') or '',
                'fixed': ', '.join(map(str, vuln.get('fixedIn') or [])),
                'severity': vuln.get('severity') or 'UNKNOWN',
                'title': vuln.get('title') or '',
                'description': vuln.get('description') or '',
                'cve': next(iter((vuln.get('identifiers') or {}).get('CVE') or []), vuln.get('id') or ''),
                'cwe': (vuln.get('identifiers') or {}).get('CWE') or [],
            })
    return results


# scan type -> (tool name, runner)
SCANNERS = {
    'sats': ('opengrep', run_opengrep),
    'sbom': ('trivy', run_trivy),
    'secret': ('trufflehog', run_trufflehog),
    'config': ('trivy-config', run_trivy_config),
    'snyk': ('snyk', run_snyk),
}


def tool_availability():
    """Tool name -> ready to run, for the settings page."""
    return {
        'opengrep': bool(find_tool('opengrep') and opengrep_rule_dirs()),
        'trivy': bool(find_tool('trivy')),
        'trivy-config': bool(find_tool('trivy')),
        'trufflehog': bool(find_tool('trufflehog')),
        'snyk': bool(find_tool('snyk') and snyk_token()),
    }
