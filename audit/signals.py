from django.contrib.auth import get_user_model
from django.contrib.auth.signals import user_logged_in, user_logged_out, user_login_failed
from django.dispatch import receiver

from accounts.throttle import clear_failures, client_ip, record_failure, username_hash

from .actions import Action
from .services import record


@receiver(user_logged_in)
def on_login(sender, request, user, **kwargs):
    record(Action.LOGIN_SUCCESS, request=request, actor=user)
    clear_failures(client_ip(request), user.get_username())


@receiver(user_logged_out)
def on_logout(sender, request, user, **kwargs):
    record(Action.LOGOUT, request=request, actor=user)


@receiver(user_login_failed)
def on_login_failed(sender, credentials, request=None, **kwargs):
    # Only the username is read. The password is never touched or logged.
    username = (credentials or {}).get("username", "") or ""
    record_failure(client_ip(request), username)
    User = get_user_model()
    target = User.objects.filter(username=username).first()
    detail = {"username_known": target is not None, "username_hash": username_hash(username)[:12]}
    if target is not None:
        detail["account_active"] = target.is_active
    # The raw attempted username is NOT stored if it matches no account.
    record(Action.LOGIN_FAILED, request=request, target=target, detail=detail)
