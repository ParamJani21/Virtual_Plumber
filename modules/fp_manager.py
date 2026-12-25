"""
False positive workflow.

Viewer request   -> PENDING_OPERATOR -> PENDING_ADMIN -> APPROVED_FP
Operator request -> PENDING_ADMIN -> APPROVED_FP
Admin request    -> APPROVED_FP
Either reviewer can reject, and an admin can revert an approval.

Visibility: admins see every request; operators see their own and those of the
viewers they created; viewers see their own. A request outside that scope is
reported as not found.
"""

import json
import logging
from datetime import datetime

from auth.utils import log_audit_event
from models.database import RepositoryAccess, User, db
from models.false_positive import FalsePositiveRecord
from modules.access import can_see, granted, sees_everything
from utils.fingerprint import finding_fingerprint, legacy_fingerprint

logger = logging.getLogger(__name__)

PENDING = ('PENDING_OPERATOR', 'PENDING_ADMIN')
RESOLVED = ('APPROVED_FP', 'REVERTED_TO_TP', 'OPERATOR_REJECTED', 'ADMIN_REJECTED')
_REOPENABLE = ('REVERTED_TO_TP', 'OPERATOR_REJECTED', 'ADMIN_REJECTED')


class FPError(Exception):
    """The action is not possible; the message is safe to show."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


# ------------------------------------------------------------------- Access

def _own_viewer_ids(operator):
    return [i for (i,) in db.session.query(User.id).filter_by(created_by_id=operator.id, role='viewer')]


def _is_orphan(submitter):
    """A viewer whose creator is not an operator (any more)."""
    creator = submitter.creator if submitter else None
    return creator is None or creator.role != 'operator'


def _in_granted_repositories(user, query):
    if sees_everything(user):
        return query
    return query.filter(db.func.lower(FalsePositiveRecord.repo_name).in_(granted(user)))


def _operator_can_handle():
    """SQL condition: the assigned operator exists and can see the repository."""
    grant = db.session.query(RepositoryAccess).filter(
        RepositoryAccess.user_id == User.id,
        RepositoryAccess.repository == db.func.lower(FalsePositiveRecord.repo_name))
    return db.session.query(User).filter(
        User.id == FalsePositiveRecord.operator_id, User.role == 'operator', User.account_status != 'disabled',
        db.or_(User.all_repositories.is_(True), grant.exists())).exists()


def _visible(user):
    query = _in_granted_repositories(user, FalsePositiveRecord.query)
    if user.role == 'admin':
        return query
    if user.role == 'operator':
        return query.filter(db.or_(
            FalsePositiveRecord.created_by_viewer_id.in_([user.id, *_own_viewer_ids(user)]),
            FalsePositiveRecord.operator_id == user.id))
    return query.filter_by(created_by_viewer_id=user.id)


def _get(user, request_id):
    record = _visible(user).filter(FalsePositiveRecord.id == request_id).first()
    if record is None:
        raise FPError('Request not found', 404)
    return record


def _reviewable(user):
    """Pending requests this user can decide on now."""
    if user.role == 'admin':
        # Admins also pick up requests that no operator can handle.
        return FalsePositiveRecord.query.filter(db.or_(
            FalsePositiveRecord.status == 'PENDING_ADMIN',
            db.and_(FalsePositiveRecord.status == 'PENDING_OPERATOR',
                    ~_operator_can_handle())))
    if user.role == 'operator':
        return _in_granted_repositories(user, FalsePositiveRecord.query).filter_by(
            status='PENDING_OPERATOR', operator_id=user.id)
    raise FPError('You do not have permission to review requests', 403)


# ----------------------------------------------------------------- Workflow

def _history(record):
    try:
        entries = json.loads(record.escalation_history or '[]')
        return entries if isinstance(entries, list) else []
    except ValueError:
        return []


def _log_step(record, user, to, message):
    record.escalation_history = json.dumps(_history(record) + [{
        'from_role': user.role, 'to_role': to, 'user_id': user.id,
        'timestamp': datetime.utcnow().isoformat(), 'message': message or '',
    }])


def _audit(user, action, record):
    log_audit_event(user_id=user.id, action=action, resource_type='false_positive', resource_id=record.id,
                    new_value={'status': record.status, 'repo': record.repo_name, 'file': record.file_path,
                               'finding': record.finding_type, 'severity': record.severity})


def _assign_operator(viewer, repo):
    if not _is_orphan(viewer):
        return viewer.creator
    operators = User.query.filter_by(role='operator', account_status='active').order_by(User.id)
    return (next((o for o in operators if can_see(o, repo)), None)
            or User.query.filter_by(role='admin').order_by(User.id).first())


def submit(user, scan, finding, reason):
    """Request that a finding be treated as a false positive.

    `scan` and `finding` come from stored results, never from the client, so
    reviewers always see what the scanner really reported.
    """
    repo = f"{scan.get('repo_owner')}/{scan.get('repo_name')}"
    fingerprint = finding_fingerprint(finding, repo)
    record = FalsePositiveRecord.query.filter_by(fingerprint=fingerprint).first()
    if record is not None and record.status not in _REOPENABLE:
        raise FPError('A request for this finding already exists', 409)
    if record is None:
        record = FalsePositiveRecord(fingerprint=fingerprint)
        db.session.add(record)

    now = datetime.utcnow()
    # Start from a clean workflow state, also when reopening a closed request.
    for field in ('operator_id', 'operator_message', 'admin_message', 'approved_by_operator_id',
                  'approved_by_admin_id', 'approved_at', 'reverted_at'):
        setattr(record, field, None)
    record.reverted_to_tp = 0
    record.repo_name = repo
    record.branch_name = scan.get('repo_branch')
    record.commit_hash = scan.get('commit')
    record.tool_name = (finding.get('sources') or ['unknown'])[0]
    record.finding_type = finding.get('title') or finding.get('type')
    record.severity = finding.get('severity')
    record.cwe = ', '.join(finding.get('cwe') or []) or None
    record.file_path = finding.get('file')
    record.line_number = finding.get('line')
    record.matched_code = finding.get('snippet') or None
    record.scanner_message = finding.get('message')
    record.created_by_viewer_id = user.id
    record.viewer_reason = reason
    record.created_at = record.updated_at = now

    if user.role == 'admin':
        record.status, next_step = 'APPROVED_FP', 'approved'
        record.approved_by_admin_id, record.approved_at = user.id, now
    elif user.role == 'operator':
        record.status, next_step = 'PENDING_ADMIN', 'admin'
        record.approved_by_operator_id = user.id
    else:
        record.status, next_step = 'PENDING_OPERATOR', 'operator'
        reviewer = _assign_operator(user, repo)
        record.operator_id = reviewer.id if reviewer else None
    _log_step(record, user, next_step, reason)
    db.session.commit()
    _audit(user, 'FP_REQUEST_SUBMITTED', record)
    return record


def _transition(record, expected, values):
    """Apply a decision only if nobody else decided in the meantime."""
    updated = FalsePositiveRecord.query.filter_by(id=record.id, status=expected).update(
        values, synchronize_session=False)
    if not updated:
        db.session.rollback()
        raise FPError('Someone else has already reviewed this request', 409)
    db.session.commit()
    db.session.refresh(record)


def _decide(user, request_id, message, approve):
    record = _get(user, request_id)
    if record.created_by_viewer_id == user.id and user.role != 'admin':
        raise FPError('You cannot review your own request', 403)
    if _reviewable(user).filter(FalsePositiveRecord.id == record.id).first() is None:
        raise FPError('This request is not waiting for your review', 409)

    expected, now = record.status, datetime.utcnow()
    values = {'updated_at': now}
    if user.role == 'admin':
        values['admin_message'] = message
        if approve:
            values.update(status='APPROVED_FP', approved_by_admin_id=user.id, approved_at=now)
        else:
            values['status'] = 'ADMIN_REJECTED'
    else:
        values['operator_message'] = message
        if approve:
            values.update(status='PENDING_ADMIN', approved_by_operator_id=user.id)
        else:
            values['status'] = 'OPERATOR_REJECTED'
    _transition(record, expected, values)
    step = 'rejected' if not approve else 'approved' if user.role == 'admin' else 'admin'
    _log_step(record, user, step, message)
    db.session.commit()
    _audit(user, f"FP_{'APPROVED' if approve else 'REJECTED'}_BY_{user.role.upper()}", record)
    return record


def approve(user, request_id, message=''):
    return _decide(user, request_id, message, True)


def reject(user, request_id, message):
    if not message:
        raise FPError('Give a reason for the rejection')
    return _decide(user, request_id, message, False)


def revert(user, request_id, message=''):
    if user.role != 'admin':
        raise FPError('Only administrators can revert an approval', 403)
    record = _get(user, request_id)
    now = datetime.utcnow()
    _transition(record, 'APPROVED_FP', {
        'status': 'REVERTED_TO_TP', 'reverted_to_tp': 1, 'reverted_at': now, 'updated_at': now})
    _log_step(record, user, 'reverted', message)
    db.session.commit()
    _audit(user, 'FP_REVERTED_TO_TP', record)
    return record


# ------------------------------------------------------------------ Queries

def serialize(records):
    """Plain dictionaries with user names resolved."""
    histories = {r.id: _history(r) for r in records}
    ids = {i for r in records for i in (r.created_by_viewer_id, r.operator_id,
                                        r.approved_by_operator_id, r.approved_by_admin_id)}
    ids |= {e.get('user_id') for entries in histories.values() for e in entries}
    names = {u.id: u.username for u in User.query.filter(User.id.in_([i for i in ids if i]))}
    output = []
    for r in records:
        output.append({
            'id': r.id, 'status': r.status, 'repo_name': r.repo_name, 'branch_name': r.branch_name,
            'commit_hash': r.commit_hash, 'tool_name': r.tool_name,
            'title': r.finding_type or 'Finding', 'severity': r.severity, 'cwe': r.cwe,
            'file_path': r.file_path, 'line_number': r.line_number, 'matched_code': r.matched_code,
            'scanner_message': r.scanner_message, 'reason': r.viewer_reason,
            'submitter': names.get(r.created_by_viewer_id, 'deleted user'),
            'submitter_id': r.created_by_viewer_id,
            'assigned_to': names.get(r.operator_id),
            'operator_message': r.operator_message, 'admin_message': r.admin_message,
            'created_at': r.created_at.isoformat() if r.created_at else None,
            'updated_at': r.updated_at.isoformat() if r.updated_at else None,
            'history': [{
                'by': names.get(e.get('user_id'), 'deleted user'), 'role': e.get('from_role'),
                'step': e.get('to_role'), 'message': e.get('message'), 'at': e.get('timestamp'),
            } for e in histories[r.id]],
        })
    return output


def get_request(user, request_id):
    return serialize([_get(user, request_id)])[0]


def list_requests(user, view='all', status='', page=1, per_page=20):
    """`view`: 'mine', 'queue' (waiting for this user) or 'all' (visible)."""
    if view == 'queue':
        query = _reviewable(user)
    elif view == 'mine':
        query = _visible(user).filter(FalsePositiveRecord.created_by_viewer_id == user.id)
    elif view == 'all':
        query = _visible(user)
    else:
        raise FPError('Unknown view')

    if status == 'active':
        query = query.filter(FalsePositiveRecord.status.in_(PENDING))
    elif status == 'resolved':
        query = query.filter(FalsePositiveRecord.status.in_(RESOLVED))
    elif status in PENDING + RESOLVED:
        query = query.filter_by(status=status)
    elif status:
        raise FPError('Unknown status')

    page, per_page = max(1, page), max(1, min(100, per_page))
    total = query.count()
    records = (query.order_by(FalsePositiveRecord.created_at.desc())
               .offset((page - 1) * per_page).limit(per_page).all())
    return {'requests': serialize(records), 'total': total, 'page': page,
            'pages': max(1, -(-total // per_page))}


def pending_count(user):
    return _reviewable(user).count() if user.role in ('admin', 'operator') else 0


# -------------------------------------------------------------- Suppression

def load_suppressions():
    """(fingerprints, {(legacy fingerprint, repository)}) of approved requests."""
    current, legacy = set(), set()
    rows = db.session.query(FalsePositiveRecord.fingerprint, FalsePositiveRecord.repo_name).filter_by(
        status='APPROVED_FP')
    for fingerprint, repo in rows:
        current.add(fingerprint)
        legacy.add((fingerprint, (repo or '').lower()))
    return current, legacy


def is_suppressed(suppressions, repo, fingerprint, old_fingerprint):
    """Approvals from earlier versions apply only to the repository they were made in."""
    current, legacy = suppressions
    repo = repo.lower()
    return (fingerprint in current or (old_fingerprint, repo) in legacy
            or (old_fingerprint, repo.split('/')[-1]) in legacy)


def apply_suppressions(findings, repo):
    """Set `suppressed` on every finding. Findings are never removed."""
    suppressions = load_suppressions()
    for finding in findings:
        finding['suppressed'] = is_suppressed(
            suppressions, repo, finding_fingerprint(finding, repo), legacy_fingerprint(finding))
    return findings


def request_states(findings, repo):
    """Fingerprint -> status of existing requests, for the scan detail page."""
    fingerprints = [finding_fingerprint(f, repo) for f in findings]
    states = {}
    for start in range(0, len(fingerprints), 500):
        rows = db.session.query(FalsePositiveRecord.fingerprint, FalsePositiveRecord.status).filter(
            FalsePositiveRecord.fingerprint.in_(fingerprints[start:start + 500]))
        states.update(rows.all())
    return states
