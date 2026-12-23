"""
Finding fingerprints, used to recognise a finding again in later scans.

A fingerprint covers the repository, tool, rule, file and matched code. The
repository is included so that accepting a false positive in one repository
never hides the same finding in another.
"""

import hashlib
import hmac


def _digest(*parts):
    raw = '\x1f'.join(str(p) for p in parts)
    return hashlib.sha256(raw.encode('utf-8', 'replace')).hexdigest()


def make_fingerprint(repo, tool, rule, file, evidence):
    return _digest('v2', repo.lower(), tool, rule, file, evidence)


def secret_evidence(secret, key):
    """Keyed hash, so a stored fingerprint cannot be used to guess a secret."""
    return hmac.new(key.encode(), secret.encode('utf-8', 'replace'), hashlib.sha256).hexdigest()


def legacy_fingerprint(finding):
    """Fingerprint used by earlier versions. It did not cover the repository."""
    source = (finding.get('sources') or ['unknown'])[0]
    raw = '::'.join([
        source, finding.get('type', 'unknown'), finding.get('file', 'unknown'),
        str(finding.get('line', '0')), (finding.get('message') or '')[:100],
    ])
    return hashlib.sha256(raw.encode('utf-8', 'replace')).hexdigest()


def finding_fingerprint(finding, repo):
    """Fingerprint of a stored finding, including those from older scans."""
    return finding.get('fingerprint') or _digest('v2-legacy', repo.lower(), legacy_fingerprint(finding))
