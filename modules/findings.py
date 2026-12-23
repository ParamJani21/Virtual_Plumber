"""Combines the output of all scanners into one list of findings."""

import re
from collections import Counter

from packaging.version import InvalidVersion, parse as parse_version

from modules.env_config import env_config
from utils.fingerprint import make_fingerprint, secret_evidence

SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')
_SEVERITY_MAP = {
    'CRITICAL': 'CRITICAL', 'HIGH': 'HIGH', 'ERROR': 'HIGH',
    'MEDIUM': 'MEDIUM', 'WARNING': 'MEDIUM', 'MODERATE': 'MEDIUM',
}


def normalize_severity(value):
    return _SEVERITY_MAP.get(str(value or '').upper(), 'LOW')


def count_by_severity(findings):
    counts = dict.fromkeys(SEVERITIES, 0)
    for finding in findings:
        if not finding.get('suppressed'):
            counts[normalize_severity(finding.get('severity'))] += 1
    return counts


def _title(rule):
    return re.sub(r'[-_]+', ' ', str(rule)).strip().title()[:200] or 'Finding'


def _cwes(values):
    values = [values] if isinstance(values, str) else (values or [])
    return [m.group(0) for m in (re.match(r'CWE-\d+', str(v)) for v in values) if m]


def _latest(versions):
    candidates = [v.strip() for v in str(versions).split(',') if v.strip()]
    try:
        return max(candidates, key=parse_version) if candidates else ''
    except InvalidVersion:
        return ', '.join(candidates)


def _code_type(check_id):
    check_id = check_id.lower()
    if 'private-key' in check_id or 'secret' in check_id:
        return 'private_key'
    if 'sql' in check_id or 'injection' in check_id:
        return 'sql_injection'
    if 'eval' in check_id:
        return 'code_injection'
    return 'code_issue'


# Code reported by such a rule probably shows the credential itself.
_CREDENTIAL_CWES = {'CWE-256', 'CWE-259', 'CWE-312', 'CWE-321', 'CWE-522', 'CWE-798'}
_CREDENTIAL_RULE_RE = re.compile(r'passw|passphrase|credential|secret|token|api-?key|private-?key', re.I)


def _shows_credential(rule, cwes):
    return bool(_CREDENTIAL_CWES.intersection(cwes) or _CREDENTIAL_RULE_RE.search(rule))


class _Merger:
    def __init__(self, repo):
        self.repo = repo
        self.findings = []
        self._by_key = {}

    def add(self, key, tool, rule, evidence, **finding):
        """Add a finding, or credit the tool if another already reported it."""
        existing = self._by_key.get(key)
        if existing is not None:
            if tool not in existing['sources']:
                existing['sources'].append(tool)
                existing['details'].update(finding['details'])
            if SEVERITIES.index(finding['severity']) < SEVERITIES.index(existing['severity']):
                existing['severity'] = finding['severity']
            return
        finding['sources'] = [tool]
        finding['fingerprint'] = make_fingerprint(self.repo, tool, rule, finding['file'], evidence)
        self.findings.append(finding)
        self._by_key[key] = finding


def merge_findings(repo, results):
    """`results` maps tool name to its raw findings. `repo` is owner/name."""
    merger = _Merger(repo)

    for item in results.get('opengrep', []):
        extra = item.get('extra') or {}
        metadata = extra.get('metadata') or {}
        check_id = str(item.get('check_id') or 'unknown')
        rule = check_id.split('.')[-1]
        file, line = item['path'], (item.get('start') or {}).get('line') or 0
        kind = _code_type(check_id)
        secret = kind == 'private_key'
        code = str(extra.get('lines') or '').strip()
        cwes = _cwes(metadata.get('cwe'))
        sensitive = secret or _shows_credential(rule, cwes)
        merger.add(
            ('secret', file, line) if secret else ('code', file, line, rule),
            'opengrep', rule,
            secret_evidence(code, env_config.get_setting('ENCRYPTION_KEY')) if sensitive else code,
            file=file, line=line, type=kind, title=_title(rule),
            message=str(extra.get('message') or ''),
            severity='CRITICAL' if secret else normalize_severity(extra.get('severity')),
            category='secrets' if secret else 'code',
            cwe=cwes, snippet='' if sensitive else code[:600],
            details={'opengrep': {'check_id': rule}})

    for item in results.get('trufflehog', []):
        detector = item['detector']
        private_key = 'PrivateKey' in detector
        kind = 'private_key' if private_key else 'github_token' if 'Github' in detector else 'secret'
        merger.add(
            ('secret', item['file'], item['line']), 'trufflehog', detector,
            secret_evidence(item['secret'], env_config.get_setting('ENCRYPTION_KEY')),
            file=item['file'], line=item['line'], type=kind, title=f'{detector} credential',
            message=item['description'],
            severity='CRITICAL' if private_key or item['verified'] else 'HIGH',
            category='secrets', cwe=['CWE-798'],
            details={'trufflehog': {'detector': detector, 'verified': item['verified']}})

    dependencies = [('trivy', i) for i in results.get('trivy', [])]
    dependencies += [('snyk', i) for i in results.get('snyk', []) if i['kind'] == 'dependency']
    for tool, item in dependencies:
        fixed = _latest(item['fixed'])
        merger.add(
            ('dependency', item['file'], item['package'], item['cve'] or item['title']),
            tool, item['cve'], item['package'],
            file=item['file'], line=0, type='vulnerability', title=item['title'] or item['cve'],
            message=item['description'], severity=normalize_severity(item['severity']),
            category='dependencies', cwe=_cwes(item['cwe']),
            details={tool: {'package': item['package'], 'installed': item['installed'],
                            'fixed': fixed, 'cve': item['cve']}})

    for item in results.get('snyk', []):
        if item['kind'] != 'code':
            continue
        merger.add(
            ('code', item['file'], item['line'], 'snyk', item['rule']), 'snyk', item['rule'],
            f"{item['line']}:{item['message'][:100]}",
            file=item['file'], line=item['line'], type='code_issue', title=_title(item['title']),
            message=item['message'], severity=normalize_severity(item['severity']),
            category='code', cwe=[], details={'snyk': {'check_id': item['rule']}})

    # Do not keep code around a line that is known to contain a secret.
    secret_lines = {(f['file'], f['line']) for f in merger.findings if f['category'] == 'secrets'}
    for finding in merger.findings:
        span = range(finding['line'], finding['line'] + finding.get('snippet', '').count('\n') + 1)
        if any((finding['file'], n) in secret_lines for n in span):
            finding['snippet'] = ''

    merger.findings.sort(key=lambda f: (SEVERITIES.index(f['severity']), f['file'], f['line']))
    for number, finding in enumerate(merger.findings, 1):
        finding['id'] = str(number)
    return merger.findings


def _novelty_key(finding):
    if finding['sources'][0] == 'snyk' and finding['category'] == 'code':
        # Its fingerprint contains the line number, which moves with any edit.
        return ('snyk', finding['file'], finding['title'], finding['message'])
    return finding['fingerprint']


def mark_new(findings, baseline):
    """Set `new` on findings that the baseline does not contain.

    Occurrences are counted: a second copy of a vulnerable line is new even if
    the file already had one.
    """
    known = Counter(_novelty_key(f) for f in baseline)
    for finding in findings:
        key = _novelty_key(finding)
        finding['new'] = known[key] <= 0
        known[key] -= 1
