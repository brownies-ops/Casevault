import hashlib
import io
from urllib.parse import urlencode

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Q
from django.http import FileResponse, Http404, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from accounts.models import Role
from audit.actions import Action
from audit.services import record

from .access import (can_access_evidence, can_approve_report, can_contribute, can_create_case,
                     can_manage_case, can_view_notes, cases_for_user, get_case_for_user,
                     reports_visible_to)
from .forms import (CaseFilterForm, CaseForm, EvidenceUploadForm, ManageCaseForm, ManagerCaseForm,
                    NoteForm, RemediationForm, RemediationStatusForm)
from . import evidence as evidence_service
from . import reports as report_service
from .models import Case


def _scope_invariant_holds(user, case):
    """
    Independent re-check of the scoping rule, deliberately NOT built on cases_for_user(). If the central scoping
    code is ever broken, this second, simpler check still stops a client or analyst reading a case that is not
    theirs, and the anomaly event below makes the failure visible (finding F-017).
    """
    if user.role == Role.CLIENT:
        return user.organisation_id is not None and case.organisation_id == user.organisation_id
    if user.role == Role.ANALYST:
        return case.owner_id == user.pk
    return True  # managers see all cases; auditors never reach case views (no scope)


def _scoped_case(request, pk):
    """Scoped fetch. A miss is logged as a security event (possible IDOR probing), then 404."""
    try:
        case = get_case_for_user(request.user, pk)
    except Http404:
        record(Action.ACCESS_DENIED, request=request, actor=request.user,
               detail={"resource": "case", "id": str(pk)})
        raise
    if not _scope_invariant_holds(request.user, case):
        # Should be impossible. If it happens, scoping is broken: fail closed and raise a distinct alarm.
        record(Action.ACCESS_ANOMALY, request=request, actor=request.user,
               detail={"resource": "case", "id": str(pk), "reason": "scope_invariant_violated"})
        raise Http404
    return case


def _back(case):
    return redirect("case-detail", pk=case.pk)


def _closed(request, case):
    if case.status == Case.Status.CLOSED:
        messages.error(request, "This case is closed. Reopen it before adding to it.")
        return True
    return False


@login_required
def case_list(request):
    user = request.user
    form = CaseFilterForm(request.GET)
    cases = cases_for_user(user)  # scope FIRST; filters can only narrow what the user may already see
    params = ""
    if form.is_valid():
        cd = form.cleaned_data
        if cd["q"]:
            # Title and description only: fields every viewer of the case can already see.
            # Internal notes are never searched, so search cannot act as an oracle for them.
            cases = cases.filter(Q(title__icontains=cd["q"]) | Q(description__icontains=cd["q"]))
        for field in ("severity", "status", "category"):
            if cd[field]:
                cases = cases.filter(**{field: cd[field]})
        params = urlencode({k: v for k, v in cd.items() if v})
    else:
        cases = cases.none()  # invalid filter input: show nothing rather than guess
    page_obj = Paginator(cases.select_related("organisation", "owner"), settings.LISTING_PAGE_SIZE).get_page(
        request.GET.get("page"))
    return render(request, "cases/case_list.html", {
        "page_obj": page_obj, "form": form, "params": params, "can_create": can_create_case(user)})


@login_required
def case_detail(request, pk):
    case = _scoped_case(request, pk)
    user = request.user
    # Reading is audited (who, which case, when). No case content is ever written to the audit log.
    record(Action.CASE_VIEWED, request=request, actor=user, target=case)
    show_notes = can_view_notes(user)
    contribute = can_contribute(user, case) and case.status != Case.Status.CLOSED
    manage = can_manage_case(user)
    can_evidence = can_access_evidence(user, case)
    ctx = {
        "case": case,
        "remediations": case.remediation_actions.all(),
        "show_notes": show_notes,
        "notes": case.notes.select_related("author") if show_notes else [],
        "can_contribute": contribute,
        "can_manage": manage,
        "note_form": NoteForm(),
        "remediation_form": RemediationForm(),
        "status_form": RemediationStatusForm(),
        "manage_form": ManageCaseForm(instance=case) if manage else None,
        "can_evidence": can_evidence,
        "can_upload": can_evidence and case.status != Case.Status.CLOSED,
        "evidence": case.evidence_items.select_related("uploaded_by") if can_evidence else [],
        "upload_form": EvidenceUploadForm(),
        "reports": reports_visible_to(user, case),
        "can_generate": can_contribute(user, case),
    }
    return render(request, "cases/case_detail.html", ctx)


@login_required
def case_create(request):
    user = request.user
    if not can_create_case(user):
        raise PermissionDenied
    form_class = ManagerCaseForm if user.role == Role.MANAGER else CaseForm
    form = form_class(request.POST or None)
    if request.method == "POST" and form.is_valid():
        case = form.save(commit=False)
        if user.role == Role.CLIENT:
            case.organisation = user.organisation  # never trust client-supplied org
        case.created_by = user
        case.save()
        record(Action.CASE_CREATED, request=request, actor=user, target=case,
               detail={"organisation_id": case.organisation_id, "severity": case.severity})
        return _back(case)
    return render(request, "cases/case_form.html", {"form": form})


@login_required
@require_POST
def case_manage(request, pk):
    case = _scoped_case(request, pk)
    if not can_manage_case(request.user):
        raise PermissionDenied
    old_owner, old_status = case.owner_id, case.status
    data = request.POST.copy()
    if "owner" not in data:  # a partial POST must not silently unassign the case
        data["owner"] = case.owner_id or ""
    form = ManageCaseForm(data, instance=case)
    if form.is_valid():
        case = form.save()
        if case.owner_id != old_owner:
            record(Action.CASE_ASSIGNED, request=request, actor=request.user, target=case,
                   detail={"from": old_owner, "to": case.owner_id})
        if case.status != old_status:
            record(Action.CASE_STATUS_CHANGED, request=request, actor=request.user, target=case,
                   detail={"from": old_status, "to": case.status})
        messages.success(request, "Case updated.")
    else:
        messages.error(request, "Not saved: " + "; ".join(e for errs in form.errors.values() for e in errs))
    return _back(case)


@login_required
@require_POST
def note_add(request, pk):
    case = _scoped_case(request, pk)
    if not can_contribute(request.user, case):
        raise PermissionDenied
    if _closed(request, case):
        return _back(case)
    form = NoteForm(request.POST)
    if form.is_valid():
        note = form.save(commit=False)
        note.case, note.author = case, request.user
        note.save()
        # The note text is never copied into the audit log.
        record(Action.NOTE_ADDED, request=request, actor=request.user, target=case, detail={"note_id": note.pk})
    else:
        messages.error(request, "Note not saved: please check the text.")
    return _back(case)


@login_required
@require_POST
def remediation_add(request, pk):
    case = _scoped_case(request, pk)
    if not can_contribute(request.user, case):
        raise PermissionDenied
    if _closed(request, case):
        return _back(case)
    form = RemediationForm(request.POST)
    if form.is_valid():
        item = form.save(commit=False)
        item.case, item.created_by = case, request.user
        item.save()
        record(Action.REMEDIATION_ADDED, request=request, actor=request.user, target=case,
               detail={"remediation_id": item.pk})
    else:
        messages.error(request, "Remediation action not saved: please check the fields.")
    return _back(case)


@login_required
@require_POST
def remediation_status(request, pk, rid):
    case = _scoped_case(request, pk)
    if not can_contribute(request.user, case):
        raise PermissionDenied
    # Fetched THROUGH the scoped case: an id belonging to another case is a 404.
    item = get_object_or_404(case.remediation_actions, pk=rid)
    if _closed(request, case):
        return _back(case)
    old = item.status
    form = RemediationStatusForm(request.POST, instance=item)
    if form.is_valid():
        item = form.save()
        if item.status != old:
            record(Action.REMEDIATION_STATUS_CHANGED, request=request, actor=request.user, target=case,
                   detail={"remediation_id": item.pk, "from": old, "to": item.status})
    else:
        messages.error(request, "Status not changed.")
    return _back(case)


@login_required
@require_POST
def evidence_upload(request, pk):
    case = _scoped_case(request, pk)
    user = request.user
    if not can_access_evidence(user, case):
        raise PermissionDenied
    if _closed(request, case):
        return _back(case)
    if evidence_service.too_many_attempts(user):
        record(Action.EVIDENCE_RATE_LIMITED, request=request, actor=user, target=case)
        resp = HttpResponse("Too many upload attempts. Please try again later.", status=429, content_type="text/plain")
        resp["Retry-After"] = str(settings.UPLOAD_RATE["WINDOW_SECONDS"])
        return resp
    form = EvidenceUploadForm(request.POST, request.FILES)
    try:
        if not form.is_valid():
            raise evidence_service.EvidenceRejected("form_invalid", "Please choose a non-empty file.")
        validated = evidence_service.validate_upload(form.cleaned_data["file"], case)
        item = evidence_service.save_evidence(case, user, validated)
    except evidence_service.EvidenceRejected as exc:
        # Neither the filename nor the content is logged: only the reason and safe metadata.
        record(Action.EVIDENCE_REJECTED, request=request, actor=user, target=case,
               detail={"reason": exc.code, **exc.detail})
        messages.error(request, exc.user_message)
        return _back(case)
    record(Action.EVIDENCE_UPLOADED, request=request, actor=user, target=case,
           detail={"evidence_id": str(item.pk), "size": item.size, "sha256": item.sha256})
    messages.success(request, "Evidence uploaded.")
    return _back(case)


@login_required
@require_GET
def evidence_download(request, pk, eid):
    case = _scoped_case(request, pk)
    if not can_access_evidence(request.user, case):
        raise PermissionDenied
    # Fetched THROUGH the scoped case: an evidence id from another case is a 404.
    item = get_object_or_404(case.evidence_items, pk=eid)
    try:
        data = evidence_service.load_evidence(item)
    except evidence_service.EvidenceIntegrityError as exc:
        record(Action.EVIDENCE_INTEGRITY_FAILURE, request=request, actor=request.user, target=case,
               detail={"evidence_id": str(item.pk), "reason": str(exc)})
        return HttpResponse("This file cannot be retrieved right now.", status=500, content_type="text/plain")
    record(Action.EVIDENCE_DOWNLOADED, request=request, actor=request.user, target=case,
           detail={"evidence_id": str(item.pk)})
    resp = FileResponse(io.BytesIO(data), as_attachment=True, filename=item.original_name,
                        content_type="application/octet-stream")  # never an inline, sniffable type
    resp["X-Content-Type-Options"] = "nosniff"
    resp["Content-Security-Policy"] = "default-src 'none'; sandbox"
    resp["Cache-Control"] = "private, no-store"
    return resp


def _report_or_404(request, case, rid):
    # Fetched through the visibility helper: a draft a client may not see is a 404, not a 403.
    return get_object_or_404(reports_visible_to(request.user, case), pk=rid)


@login_required
@require_POST
def report_generate(request, pk):
    case = _scoped_case(request, pk)
    if not can_contribute(request.user, case):
        raise PermissionDenied
    if case.reports.count() >= settings.REPORT_MAX_PER_CASE:
        messages.error(request, "This case has reached its report limit.")
        return _back(case)
    report = report_service.create_report(case, request.user)
    record(Action.REPORT_GENERATED, request=request, actor=request.user, target=case,
           detail={"report_id": report.pk, "sha256": report.content_sha256})
    return redirect("report-detail", pk=case.pk, rid=report.pk)


@login_required
@require_GET
def report_detail(request, pk, rid):
    case = _scoped_case(request, pk)
    report = _report_or_404(request, case, rid)
    return render(request, "cases/report_detail.html", {
        "case": case, "report": report, "can_approve": can_approve_report(request.user, report)})


@login_required
@require_POST
def report_approve(request, pk, rid):
    case = _scoped_case(request, pk)
    report = _report_or_404(request, case, rid)
    if not can_approve_report(request.user, report):
        raise PermissionDenied
    report.approved_by, report.approved_at = request.user, timezone.now()
    report.save(update_fields=["approved_by", "approved_at"])
    record(Action.REPORT_APPROVED, request=request, actor=request.user, target=case,
           detail={"report_id": report.pk, "sha256": report.content_sha256})
    messages.success(request, "Report approved.")
    return redirect("report-detail", pk=case.pk, rid=report.pk)


@login_required
@require_GET
def report_download(request, pk, rid):
    case = _scoped_case(request, pk)
    report = _report_or_404(request, case, rid)
    if hashlib.sha256(report.content.encode("utf-8")).hexdigest() != report.content_sha256:
        record(Action.REPORT_INTEGRITY_FAILURE, request=request, actor=request.user, target=case,
               detail={"report_id": report.pk})
        return HttpResponse("This report cannot be retrieved right now.", status=500, content_type="text/plain")
    record(Action.REPORT_DOWNLOADED, request=request, actor=request.user, target=case,
           detail={"report_id": report.pk})
    resp = HttpResponse(report.content, content_type="text/plain; charset=utf-8")
    resp["Content-Disposition"] = f'attachment; filename="casevault-report-{str(case.pk)[:8]}-{report.pk}.txt"'
    resp["X-Content-Type-Options"] = "nosniff"
    resp["Content-Security-Policy"] = "default-src 'none'; sandbox"
    resp["Cache-Control"] = "private, no-store"
    return resp
