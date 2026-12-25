# auth/utils.py
"""
Authentication utilities for logging, session management, etc.
"""

from flask import g, has_request_context, request, session
from datetime import datetime, timedelta
from models.database import db, AuditLog, Session, User
import json
import logging
import secrets

logger = logging.getLogger(__name__)

SESSION_LIFETIME = timedelta(hours=8)


def _client():
    """(ip, user agent) of the caller, or empty outside a request."""
    if not has_request_context():
        return None, 'background'
    return request.remote_addr, request.headers.get('User-Agent', '')[:255]


def log_audit_event(user_id=None, action=None, resource_type=None, 
                   resource_id=None, old_value=None, new_value=None, 
                   status='success', error_message=None,
                   username=None, user_role=None):
    """
    Log audit event to database
    
    Args:
        user_id: User performing the action (if None, uses the current user)
        action: Action name (e.g., 'LOGIN_SUCCESS', 'SCAN_TRIGGERED')
        resource_type: Type of resource affected (e.g., 'repository', 'scan')
        resource_id: ID of resource affected
        old_value: Previous value (dict/list)
        new_value: New value (dict/list)
        status: 'success' or 'failure'
        error_message: Error details if status is 'failure'
        username: Username (auto-resolved if None)
        user_role: User role (auto-resolved if None)
    
    Returns:
        AuditLog object
    """
    try:
        if user_id is None:
            actor = get_current_user()
            user_id = actor.id if actor else None
        ip_address, user_agent = _client()
        
        # Resolve username and role if not provided
        if (username is None or user_role is None) and user_id:
            user = db.session.get(User, user_id)
            if user:
                username = username or user.username
                user_role = user_role or user.role
        
        # Serialize old/new values to JSON
        old_val_json = json.dumps(old_value) if old_value else None
        new_val_json = json.dumps(new_value) if new_value else None
        
        audit_log = AuditLog(
            user_id=user_id,
            username=username,
            user_role=user_role,
            action=action,
            resource_type=resource_type,
            resource_id=str(resource_id)[:255] if resource_id else None,
            old_value=old_val_json,
            new_value=new_val_json,
            ip_address=ip_address,
            user_agent=user_agent,
            status=status,
            error_message=str(error_message)[:500] if error_message else None,
            created_at=datetime.utcnow()
        )
        
        db.session.add(audit_log)
        db.session.commit()
        
        logger.debug(f"Audit: {action} by {username or user_id} - {status}")
        
        return audit_log
    
    except Exception as e:
        db.session.rollback()
        logger.error(f"Failed to log audit event: {str(e)}")
        return None


def log_failed_login(username, ip_address=None):
    """
    Log failed login attempt
    
    Args:
        username: Username that failed to authenticate
        ip_address: IP address of attacker (if None, uses request.remote_addr)
    """
    if ip_address is None:
        ip_address = request.remote_addr
    
    try:
        audit_log = AuditLog(
            user_id=None,
            username=username[:255],
            action='LOGIN_FAILED',
            resource_type='authentication',
            resource_id=username[:255],
            ip_address=ip_address,
            user_agent=request.headers.get('User-Agent', '')[:255],
            status='failure',
            error_message='Invalid credentials',
            created_at=datetime.utcnow()
        )
        db.session.add(audit_log)
        db.session.commit()
        
        logger.warning(f"Failed login for {username} from {ip_address}")
    
    except Exception as e:
        db.session.rollback()
        logger.error(f"Failed to log failed login: {str(e)}")


def get_audit_logs(user_id=None, action=None, days=30, limit=100, offset=0, since=None, since_id=None):
    """
    Retrieve audit logs
    
    Args:
        user_id: Filter by specific user (None = all users)
        action: Filter by action type (None = all actions)
        days: Only logs from last N days (0 = all)
        limit: Maximum number of logs to return
        offset: Pagination offset
        since: ISO timestamp string - return only logs newer than this
        since_id: Return only logs with ID greater than this (more reliable than timestamps)
    
    Returns:
        List of AuditLog objects
    """
    try:
        query = AuditLog.query
        
        if user_id:
            query = query.filter_by(user_id=user_id)
        
        if action:
            query = query.filter_by(action=action)
        
        # Last N days
        if days > 0:
            since_dt = datetime.utcnow() - timedelta(days=days)
            query = query.filter(AuditLog.created_at >= since_dt)
        
        # Since ID (more reliable for incremental polling)
        if since_id:
            query = query.filter(AuditLog.id > since_id)
        
        # Since timestamp (fallback for incremental polling)
        if since and not since_id:
            try:
                since_dt = datetime.fromisoformat(since)
                query = query.filter(AuditLog.created_at >= since_dt)
            except ValueError:
                pass
        
        # Order by newest first
        query = query.order_by(AuditLog.created_at.desc())
        
        # Pagination
        total = query.count()
        logs = query.limit(limit).offset(offset).all()
        
        return {
            'total': total,
            'limit': limit,
            'offset': offset,
            'logs': [log.to_dict() for log in logs]
        }
    
    except Exception as e:
        logger.error(f"Failed to retrieve audit logs: {str(e)}")
        return {'total': 0, 'limit': limit, 'offset': offset, 'logs': []}


def get_audit_log_users(days=30):
    """
    Get list of users who have audit log entries, with counts.
    
    Args:
        days: Only consider logs from last N days (0 = all time)
    
    Returns:
        List of dicts with user info and log stats
    """
    try:
        query = db.session.query(
            AuditLog.user_id,
            db.func.coalesce(AuditLog.username, 'System').label('username'),
            db.func.coalesce(AuditLog.user_role, 'system').label('user_role'),
            db.func.count(AuditLog.id).label('log_count'),
            db.func.max(AuditLog.created_at).label('last_activity')
        )
        
        query = query.filter(AuditLog.user_id.isnot(None))
        
        if days > 0:
            since_dt = datetime.utcnow() - timedelta(days=days)
            query = query.filter(AuditLog.created_at >= since_dt)
        
        query = query.group_by(AuditLog.user_id)
        query = query.order_by(db.func.max(AuditLog.created_at).desc())
        
        users = []
        for row in query.all():
            users.append({
                'user_id': row.user_id,
                'username': row.username,
                'user_role': row.user_role,
                'log_count': row.log_count,
                'last_activity': row.last_activity.isoformat() if row.last_activity else None
            })
        
        return {'users': users, 'total': len(users)}
    
    except Exception as e:
        logger.error(f"Failed to get audit log users: {str(e)}")
        return {'users': [], 'total': 0}


def start_session(user):
    """Log a user in: new cookie session backed by a server-side record."""
    session.clear()  # never reuse pre-login state (session fixation)
    token = secrets.token_urlsafe(32)
    now = datetime.utcnow()
    Session.query.filter(Session.expires_at <= now).delete()
    db.session.add(Session(
        user_id=user.id,
        session_token=Session.hash_token(token),
        session_hash='',
        ip_address=request.remote_addr,
        user_agent=request.headers.get('User-Agent', '')[:255],
        created_at=now,
        expires_at=now + SESSION_LIFETIME,
        last_activity=now,
    ))
    db.session.commit()
    session.permanent = True
    session['token'] = token


def load_session_user():
    """Return the user behind the current cookie, or None.

    Checked against the database on every request, so logout, disabling an
    account, deletion and role changes all take effect immediately.
    """
    token = session.get('token')
    if not isinstance(token, str):
        return None
    record = Session.query.filter_by(session_token=Session.hash_token(token)).first()
    if record is None or not record.is_valid():
        session.clear()
        return None
    user = db.session.get(User, record.user_id)
    if user is None or user.account_status == 'disabled':
        session.clear()
        return None
    now = datetime.utcnow()
    if record.last_activity is None or now - record.last_activity > timedelta(minutes=1):
        record.last_activity = now
        db.session.commit()
    return user


def get_current_user():
    """The authenticated user for this request, or None."""
    return g.get('current_user') if has_request_context() else None


def end_all_sessions(user_id):
    """Sign a user out everywhere."""
    Session.query.filter_by(user_id=user_id).delete()
    db.session.commit()
