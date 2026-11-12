from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from accounts.models import Role
from audit.actions import Action
from audit.services import record

from .access import (can_contribute, can_create_case, can_manage_case, can_view_notes,
                     cases_for_user, get_case_for_user)
from .forms import (CaseForm, ManageCaseForm, ManagerCaseForm, NoteForm, RemediationForm,
                    RemediationStatusForm)
from .models import Case


def _scoped_case(request, pk):
    """Scoped fetch. A miss is logged as a security event (possible IDOR probing), then 404."""
    try:
        return get_case_for_user(request.user, pk)
    except Http404:
        record(Action.ACCESS_DENIED, request=request, actor=request.user,
               detail={"resource": "case", "id": str(pk)})
        raise


def _back(case):
    return redirect("case-detail", pk=case.pk)


def _closed(request, case):
    if case.status == Case.Status.CLOSED:
        messages.error(request, "This case is closed. Reopen it before adding to it.")
        return True
    return False


@login_required
def case_list(request):
    cases = cases_for_user(request.user).select_related("organisation", "owner")
    return render(request, "cases/case_list.html", {"cases": cases, "can_create": can_create_case(request.user)})


@login_required
def case_detail(request, pk):
    case = _scoped_case(request, pk)
    user = request.user
    show_notes = can_view_notes(user)
    contribute = can_contribute(user, case) and case.status != Case.Status.CLOSED
    manage = can_manage_case(user)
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
