#!/usr/bin/env python3
"""Create the database, and set a new password for an administrator.

Use it to regain access when the admin password is lost:
    python3 scripts/init_db.py [username]
"""

import getpass
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app  # noqa: E402
from auth.utils import end_all_sessions, log_audit_event  # noqa: E402
from models.database import User, db  # noqa: E402
from validators.input_validators import validate_password_strength  # noqa: E402


def main():
    username = sys.argv[1] if len(sys.argv) > 1 else 'admin'
    app = create_app()
    with app.app_context():
        user = User.query.filter_by(username=username, role='admin').first()
        if user is None:
            sys.exit(f'There is no administrator named "{username}"')
        password = getpass.getpass(f'New password for {username}: ')
        valid, message = validate_password_strength(password, username)
        if not valid:
            sys.exit(message)
        if getpass.getpass('Repeat the password: ') != password:
            sys.exit('The passwords do not match')
        user.password_hash = User.hash_password(password)
        user.is_first_login = True
        user.account_status = 'active'
        user.failed_login_attempts, user.locked_until = 0, None
        db.session.commit()
        end_all_sessions(user.id)
        log_audit_event(user_id=user.id, action='PASSWORD_RESET_CLI', resource_type='authentication')
        print('Password changed. You will be asked to choose a new one at the next login.')


if __name__ == '__main__':
    main()
