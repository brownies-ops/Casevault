"""Login throttling. Thresholds live in settings.LOGIN_THROTTLE."""
import hashlib
import hmac
from datetime import timedelta

from django.conf import settings
from django.utils import timezone

from audit.services import client_ip  # noqa: F401  (re-exported for callers)

from .models import LoginFailure


def username_hash(username):
    """Keyed hash of the normalised username (HMAC with SECRET_KEY)."""
    normalised = (username or "").strip().lower()[:150]
    return hmac.new(settings.SECRET_KEY.encode(), normalised.encode(), hashlib.sha256).hexdigest()


def _window_start():
    return timezone.now() - timedelta(seconds=settings.LOGIN_THROTTLE["WINDOW_SECONDS"])


def is_blocked(ip, username):
    """True if this attempt should be refused. Same answer whether or not the account exists."""
    cfg = settings.LOGIN_THROTTLE
    recent = LoginFailure.objects.filter(timestamp__gte=_window_start())
    key = username_hash(username)
    if ip and recent.filter(ip_address=ip, username_hash=key).count() >= cfg["MAX_PER_IP_AND_USERNAME"]:
        return True
    if ip and recent.filter(ip_address=ip).count() >= cfg["MAX_PER_IP"]:
        return True
    return recent.filter(username_hash=key).count() >= cfg["MAX_PER_USERNAME"]


def record_failure(ip, username):
    # Opportunistic retention: drop rows that can no longer affect a decision.
    LoginFailure.objects.filter(timestamp__lt=_window_start()).delete()
    LoginFailure.objects.create(ip_address=ip, username_hash=username_hash(username))


def clear_failures(ip, username):
    LoginFailure.objects.filter(ip_address=ip, username_hash=username_hash(username)).delete()
