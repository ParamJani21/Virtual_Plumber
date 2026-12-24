"""
User management.

Admins manage everyone. Operators see administrators, themselves and the
viewers they created; they can only create, edit and delete those viewers.
"""

from flask import Blueprint, g, jsonify, request

from auth.decorators import require_role
from auth.utils import end_all_sessions, log_audit_event
from models.database import AuditLog, RepositoryAccess, ScanHistory, User, UserPreferences, db
from models.false_positive import FalsePositiveRecord
from modules import vulnerabilities
from modules.access import granted, parse_grants, sees_everything, set_access
from validators.input_validators import (
    InputError, bool_field, require_object, text_field, validate_email, validate_password_strength,
    validate_username,
)

users_bp = Blueprint('users', __name__, url_prefix='/api/users')

ASSIGNABLE_ROLES = {'admin': ('viewer', 'operator', 'admin'), 'operator': ('viewer',)}


def can_manage(actor, target):
    if actor.role == 'admin':
        return True
    return actor.role == 'operator' and target.role == 'viewer' and target.created_by_id == actor.id


def _error(message, status):
    return jsonify({'status': 'error', 'message': message}), status


def _target(user_id):
    """The user, if the caller may manage them. Others are reported as missing."""
    target = db.session.get(User, user_id)
    return target if target is not None and can_manage(g.current_user, target) else None


def _role(data):
    role = data.get('role')
    if role not in ASSIGNABLE_ROLES[g.current_user.role]:
        raise InputError('You cannot assign this role')
    return role


def _email(data, user_id=None):
    email = text_field(data, 'email', 254)
    if not email:
        return None
    valid, message = validate_email(email)
    if not valid:
        raise InputError(message)
    duplicate = User.query.filter(db.func.lower(User.email) == email.lower())
    if user_id is not None:
        duplicate = duplicate.filter(User.id != user_id)
    if duplicate.first():
        raise InputError('This email address is already in use')
    return email


def _password(data, username):
    password = data.get('password')
    if not isinstance(password, str) or not password:
        raise InputError('password is required')
    valid, message = validate_password_strength(password, username)
    if not valid:
        raise InputError(message)
    return password


def _access(data):
    """(all repositories, {owner/name}) if the request changes access."""
    if 'repositories' not in data and 'all_repositories' not in data:
        return None
    return bool_field(data, 'all_repositories'), parse_grants(data.get('repositories'))


def _is_last_admin(user):
    return user.role == 'admin' and User.query.filter(
        User.role == 'admin', User.account_status != 'disabled', User.id != user.id).count() == 0


def _snapshot(user):
    return {'username': user.username, 'role': user.role, 'email': user.email,
            'full_name': user.full_name, 'department': user.department, 'status': user.account_status}


def _audit_snapshot(user):
    return {**_snapshot(user), 'repositories': 'all' if sees_everything(user) else sorted(granted(user))[:50]}


@users_bp.route('', methods=['GET'])
@require_role('admin', 'operator')
def list_users():
    query = User.query
    if g.current_user.role == 'operator':
        query = query.filter(db.or_(
            User.role == 'admin', User.id == g.current_user.id,
            db.and_(User.role == 'viewer', User.created_by_id == g.current_user.id)))
    users = query.order_by(User.username).all()
    names = {u.id: u.username for u in User.query.filter(User.id.in_({u.created_by_id for u in users if u.created_by_id}))}
    return jsonify({
        'assignable_roles': ASSIGNABLE_ROLES[g.current_user.role],
        'can_grant_all': sees_everything(g.current_user),
        'users': [{
            **_snapshot(u), 'id': u.id, 'created_by': names.get(u.created_by_id),
            'created_at': u.created_at.isoformat() if u.created_at else None,
            'last_login': u.last_login.isoformat() if u.last_login else None,
            **({'all_repositories': bool(u.all_repositories), 'repositories': sorted(granted(u))}
               if can_manage(g.current_user, u) else {}),
            'can_manage': can_manage(g.current_user, u), 'is_self': u.id == g.current_user.id,
        } for u in users]})


@users_bp.route('', methods=['POST'])
@require_role('admin', 'operator')
def create_user():
    data = require_object(request.get_json())
    username = text_field(data, 'username', 50, required=True)
    valid, message = validate_username(username)
    if not valid:
        raise InputError(message)
    if User.query.filter(db.func.lower(User.username) == username.lower()).first():
        raise InputError('This username is already taken')
    user = User(
        username=username, email=_email(data), role=_role(data),
        password_hash=User.hash_password(_password(data, username)),
        full_name=text_field(data, 'full_name', 255) or None,
        department=text_field(data, 'department', 255) or None,
        created_by_id=g.current_user.id, is_first_login=True, account_status='active')
    access = _access(data)
    db.session.add(user)
    db.session.flush()
    if access:
        set_access(g.current_user, user, *access)
    db.session.add(UserPreferences(user_id=user.id))
    db.session.commit()
    log_audit_event(action='USER_CREATED', resource_type='user', resource_id=user.id, new_value=_audit_snapshot(user))
    return jsonify({'status': 'success', 'message': f'User {username} created', 'id': user.id}), 201


@users_bp.route('/<int:user_id>', methods=['PUT'])
@require_role('admin', 'operator')
def update_user(user_id):
    user = _target(user_id)
    if user is None:
        return _error('User not found', 404)
    data = require_object(request.get_json())
    is_self = user.id == g.current_user.id
    before = _audit_snapshot(user)

    # Validate everything first so a bad field never leaves a partial change.
    changes = {}
    if 'email' in data:
        changes['email'] = _email(data, user.id)
    for field in ('full_name', 'department'):
        if field in data:
            changes[field] = text_field(data, field, 255) or None
    if 'role' in data and data['role'] != user.role:
        changes['role'] = _role(data)
        if is_self:
            raise InputError('You cannot change your own role')
    if 'active' in data:
        active = bool_field(data, 'active')
        if active != (user.account_status != 'disabled'):
            if is_self:
                raise InputError('You cannot disable your own account')
            changes['account_status'] = 'active' if active else 'disabled'
    if ('role' in changes or changes.get('account_status') == 'disabled') and _is_last_admin(user):
        raise InputError('At least one active administrator is required')
    access = None if is_self else _access(data)
    password = None
    if data.get('password'):
        if is_self:
            raise InputError('Use "Change password" for your own account')
        password = _password(data, user.username)

    if access:
        set_access(g.current_user, user, *access)  # raises before anything else changed
    for field, value in changes.items():
        setattr(user, field, value)
    if password:
        user.add_to_password_history(user.password_hash)
        user.password_hash = User.hash_password(password)
        user.is_first_login = True
        user.failed_login_attempts, user.locked_until = 0, None
    if changes.get('role') == 'viewer':
        # Viewers do not own accounts; an admin takes over their requests.
        User.query.filter_by(created_by_id=user.id).update({'created_by_id': None})
    db.session.commit()
    if password or 'role' in changes or 'account_status' in changes:
        end_all_sessions(user.id)
    log_audit_event(action='USER_UPDATED', resource_type='user', resource_id=user.id,
                    old_value=before, new_value={**_audit_snapshot(user), 'password_reset': bool(password)})
    return jsonify({'status': 'success', 'message': f'User {user.username} updated'})


@users_bp.route('/<int:user_id>', methods=['DELETE'])
@require_role('admin', 'operator')
def delete_user(user_id):
    user = _target(user_id)
    if user is None:
        return _error('User not found', 404)
    if user.id == g.current_user.id:
        raise InputError('You cannot delete your own account')
    if _is_last_admin(user):
        raise InputError('At least one active administrator is required')

    before = _snapshot(user)
    # Keep the records, but detach them: SQLite can hand the freed id to the
    # next account, which must not inherit anything.
    end_all_sessions(user.id)
    ScanHistory.query.filter_by(user_id=user.id).update({'user_id': g.current_user.id})
    AuditLog.query.filter_by(user_id=user.id).update({'user_id': None})
    RepositoryAccess.query.filter_by(user_id=user.id).delete()
    User.query.filter_by(created_by_id=user.id).update({'created_by_id': None})
    for column in ('created_by_viewer_id', 'operator_id', 'approved_by_operator_id', 'approved_by_admin_id'):
        FalsePositiveRecord.query.filter_by(**{column: user.id}).update({column: None})
    vulnerabilities.user_deleted(user.id)
    db.session.expire_all()
    db.session.delete(db.session.get(User, user_id))
    db.session.commit()
    log_audit_event(action='USER_DELETED', resource_type='user', resource_id=user_id, old_value=before)
    return jsonify({'status': 'success', 'message': f"User {before['username']} deleted"})
