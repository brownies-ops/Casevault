from datetime import timedelta
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.db.models import Count
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from accounts.permissions import auditor_required

from .actions import Action
from .forms import AuditFilterForm
from .models import AuditEvent
from .services import record, verify_chain


@login_required
@auditor_required
@require_GET
def audit_log(request):
    """Read-only. There is deliberately no edit or delete endpoint for audit events."""
    form = AuditFilterForm(request.GET)
    events = AuditEvent.objects.order_by("-id")
    params = ""
    if form.is_valid():
        cd = form.cleaned_data
        if cd["action"]:
            events = events.filter(action=cd["action"])
        if cd["actor"]:
            events = events.filter(actor_username__iexact=cd["actor"])
        params = urlencode({k: v for k, v in cd.items() if v})
    else:
        events = events.none()
    since = timezone.now() - timedelta(hours=24)
    counts = dict(AuditEvent.objects.filter(timestamp__gte=since).order_by().values_list("action").annotate(n=Count("id")))
    summary = {
        "failed_logins": counts.get(Action.LOGIN_FAILED, 0),
        "blocked_logins": counts.get(Action.LOGIN_BLOCKED, 0),
        "access_denied": counts.get(Action.ACCESS_DENIED, 0),
        "access_anomalies": counts.get(Action.ACCESS_ANOMALY, 0),
        "uploads_rejected": counts.get(Action.EVIDENCE_REJECTED, 0),
        "integrity_failures": counts.get(Action.EVIDENCE_INTEGRITY_FAILURE, 0) + counts.get(Action.REPORT_INTEGRITY_FAILURE, 0),
    }
    page_obj = Paginator(events, settings.AUDIT_PAGE_SIZE).get_page(request.GET.get("page"))
    return render(request, "audit/audit_log.html", {
        "page_obj": page_obj, "form": form, "params": params, "summary": summary,
        "total": AuditEvent.objects.count(),
    })


@login_required
@auditor_required
@require_POST
def audit_verify(request):
    """Recompute the hash chain. The check itself is audited."""
    status = verify_chain()
    record(Action.AUDIT_VERIFIED, request=request, actor=request.user,
           detail={"ok": status.ok, "events": status.count, "broken_at": status.broken_at})
    if status.ok:
        messages.success(request, f"Audit chain intact ({status.count} events). Head: {status.head[:16]}...")
    else:
        messages.error(request, f"AUDIT CHAIN BROKEN at event {status.broken_at}. Treat as a security incident.")
    return redirect("audit-log")
