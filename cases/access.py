"""
THE central authorisation layer for cases. Default deny.

Rules:
1. Views must NEVER query Case/Note/RemediationAction through `.objects` directly.
   Cases come from the helpers below; notes and remediation actions are reached
   only through an already-scoped case (case.notes, case.remediation_actions).
2. Out-of-scope objects return 404, never 403, so existence is not leaked.
3. Role-based action checks (can_*) are separate from scoping and are enforced
   server-side on every state-changing request.
tests/ enforces rule 1 structurally.
"""
from django.shortcuts import get_object_or_404

from accounts.models import Role

from .models import Case


def _active(user):
    return getattr(user, "is_authenticated", False) and user.is_active


def cases_for_user(user):
    """Return ONLY the cases this user may see. Unknown/unauthenticated -> nothing."""
    if not _active(user):
        return Case.objects.none()
    # is_superuser is deliberately ignored. Access comes from role only.
    if user.role == Role.CLIENT:
        if user.organisation_id is None:
            return Case.objects.none()
        return Case.objects.filter(organisation_id=user.organisation_id)
    if user.role == Role.ANALYST:
        return Case.objects.filter(owner=user)
    if user.role == Role.MANAGER:
        return Case.objects.all()
    # Auditor (and anything unrecognised): no case content.
    return Case.objects.none()


def get_case_for_user(user, case_id):
    """Fetch one case in scope, else 404."""
    return get_object_or_404(cases_for_user(user), pk=case_id)


def can_create_case(user):
    if not _active(user):
        return False
    if user.role == Role.CLIENT:
        return user.organisation_id is not None
    return user.role == Role.MANAGER


def can_view_notes(user):
    """Investigation notes are internal: analysts and managers only (see ADR 0003)."""
    return _active(user) and user.role in (Role.ANALYST, Role.MANAGER)


def can_contribute(user, case):
    """Add notes / remediation actions and update remediation status."""
    if not _active(user):
        return False
    if user.role == Role.MANAGER:
        return True
    return user.role == Role.ANALYST and case.owner_id == user.pk  # assigned analyst only


def can_manage_case(user):
    """Assign an owner and change case status."""
    return _active(user) and user.role == Role.MANAGER


def can_access_evidence(user, case):
    """Upload and download. Auditors never get evidence content (separation of duties)."""
    if not _active(user):
        return False
    if user.role == Role.CLIENT:
        return user.organisation_id is not None and case.organisation_id == user.organisation_id
    if user.role == Role.ANALYST:
        return case.owner_id == user.pk
    return user.role == Role.MANAGER


def reports_visible_to(user, case):
    """Staff with case access see drafts and approved reports; clients see APPROVED only; auditors none."""
    if not _active(user):
        return case.reports.none()
    if user.role == Role.CLIENT:
        if user.organisation_id == case.organisation_id:
            return case.reports.filter(approved_at__isnull=False)
        return case.reports.none()
    if can_contribute(user, case):
        return case.reports.all()
    return case.reports.none()


def can_approve_report(user, report):
    """Managers only, once, and never their own report (four-eyes principle)."""
    return can_manage_case(user) and report.approved_at is None and report.generated_by_id != user.pk
