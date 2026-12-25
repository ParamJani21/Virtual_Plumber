"""
Which repositories a user may see.

Admins see everything. Everyone else sees the repositories granted to them, or
all of them if `all_repositories` is set. A user without grants sees nothing.
"""

from models.database import RepositoryAccess, User, db
from validators.input_validators import InputError, is_valid_owner, is_valid_repo


def sees_everything(user):
    return user.role == 'admin' or bool(user.all_repositories)


def granted(user):
    """Lower-case owner/name of the repositories granted one by one."""
    return {r for (r,) in db.session.query(RepositoryAccess.repository).filter_by(user_id=user.id)}


def visible_filter(user):
    """A function telling whether the user may see a repository (owner/name)."""
    if sees_everything(user):
        return lambda repository: True
    allowed = granted(user)
    return lambda repository: (repository or '').lower() in allowed


def can_see(user, repository):
    return visible_filter(user)(repository)


def parse_grants(value):
    """Validate a list of owner/name strings sent by a client."""
    if not isinstance(value, list) or len(value) > 5000:
        raise InputError('repositories must be a list')
    names = set()
    for item in value:
        owner, _, name = item.partition('/') if isinstance(item, str) else ('', '', '')
        if not is_valid_owner(owner) or not is_valid_repo(name):
            raise InputError('Invalid repository name')
        names.add(item.lower())
    return names


def set_access(actor, user, everything, repositories):
    """Change a user's repositories. Nobody can grant what they cannot see.

    Grants the actor cannot see are left as they are. The caller commits.
    """
    current = granted(user) if user.id else set()
    if not sees_everything(actor):
        own = granted(actor)
        if everything != bool(user.all_repositories):
            raise InputError('Only someone with access to all repositories can change this')
        if repositories - own - current:
            raise InputError('You can only give access to repositories you can see yourself')
        repositories = (repositories & own) | (current - own)
    user.all_repositories = everything
    for name in current - repositories:
        RepositoryAccess.query.filter_by(user_id=user.id, repository=name).delete()
    for name in repositories - current:
        db.session.add(RepositoryAccess(user_id=user.id, repository=name))


def migrate_existing_users():
    """Accounts from before this feature keep the access they had."""
    User.query.filter(User.all_repositories.is_(None)).update({'all_repositories': True})
    db.session.commit()
