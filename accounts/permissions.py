from functools import wraps

from django.core.exceptions import PermissionDenied

from audit.actions import Action
from audit.services import record

from .models import Role


def can_administer(user):
    """Auditor/administrator console: audit review and account control. Role only, never is_superuser."""
    return bool(getattr(user, "is_authenticated", False) and user.is_active and user.role == Role.AUDITOR)


def auditor_required(view):
    """Apply UNDER @login_required. Denials are audited (someone is probing the console)."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if not can_administer(request.user):
            record(Action.ACCESS_DENIED, request=request, actor=request.user, detail={"resource": "console"})
            raise PermissionDenied
        return view(request, *args, **kwargs)
    return wrapper
