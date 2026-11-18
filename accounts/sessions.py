from django.contrib.auth import SESSION_KEY
from django.contrib.sessions.models import Session
from django.utils import timezone


def revoke_sessions(user):
    """
    Delete every live session belonging to `user`. Returns how many were removed.
    Scans live sessions (O(n)): fine at prototype scale. A production system would
    store the user id on the session row (custom session model) to make this a single query.
    """
    keys = [
        s.session_key
        for s in Session.objects.filter(expire_date__gt=timezone.now())
        if s.get_decoded().get(SESSION_KEY) == str(user.pk)
    ]
    Session.objects.filter(session_key__in=keys).delete()
    return len(keys)
