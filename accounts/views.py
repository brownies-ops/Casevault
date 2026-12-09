from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_GET, require_POST

from audit.actions import Action
from audit.services import record

from .forms import ReasonForm
from .models import User
from .permissions import auditor_required
from .sessions import revoke_sessions


@login_required
@auditor_required
@require_GET
def account_list(request):
    users = User.objects.select_related("organisation").order_by("username")
    return render(request, "accounts/account_list.html", {"users": users, "reason_form": ReasonForm()})


def _prepare(request, uid):
    """Shared checks. Every administrative action needs a reason and cannot target yourself."""
    target = get_object_or_404(User, pk=uid)
    if target.pk == request.user.pk:
        messages.error(request, "You cannot change your own account here.")
        return None, None
    form = ReasonForm(request.POST)
    if not form.is_valid():
        messages.error(request, "A reason (up to 200 characters) is required.")
        return None, None
    return target, form.cleaned_data["reason"]


@login_required
@auditor_required
@require_POST
def account_disable(request, uid):
    target, reason = _prepare(request, uid)
    if target is not None and target.is_active:
        target.is_active = False
        target.save(update_fields=["is_active"])
        revoked = revoke_sessions(target)  # existing sessions die immediately, not at next expiry
        record(Action.ACCOUNT_DISABLED, request=request, actor=request.user, target=target,
               detail={"reason": reason, "sessions_revoked": revoked})
        messages.success(request, f"Account disabled; {revoked} session(s) revoked.")
    return redirect("account-list")


@login_required
@auditor_required
@require_POST
def account_enable(request, uid):
    target, reason = _prepare(request, uid)
    if target is not None and not target.is_active:
        target.is_active = True
        target.save(update_fields=["is_active"])
        record(Action.ACCOUNT_ENABLED, request=request, actor=request.user, target=target, detail={"reason": reason})
        messages.success(request, "Account enabled.")
    return redirect("account-list")


@login_required
@auditor_required
@require_POST
def account_force_logout(request, uid):
    target, reason = _prepare(request, uid)
    if target is not None:
        revoked = revoke_sessions(target)
        record(Action.ACCOUNT_SESSIONS_REVOKED, request=request, actor=request.user, target=target,
               detail={"reason": reason, "sessions_revoked": revoked})
        messages.success(request, f"{revoked} session(s) revoked.")
    return redirect("account-list")
