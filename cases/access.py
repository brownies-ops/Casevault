"""
THE central authorisation layer for cases. Default deny.

Rule: views must NEVER query Case.objects directly. They call these helpers,
so every read is scoped by role and organisation in one auditable place.
tests/test_tenant_isolation.py enforces this rule.
"""
from django.shortcuts import get_object_or_404

from accounts.models import Role

from .models import Case


def cases_for_user(user):
    """Return ONLY the cases this user may see. Unknown/unauthenticated -> nothing."""
    if not getattr(user, "is_authenticated", False) or not user.is_active:
        return Case.objects.none()
    # Note: is_superuser is deliberately ignored. Access comes from role only.
    if user.role == Role.CLIENT:
        if user.organisation_id is None:
            return Case.objects.none()
        return Case.objects.filter(organisation_id=user.organisation_id)
    if user.role == Role.ANALYST:
        return Case.objects.filter(owner=user)
    if user.role == Role.MANAGER:
        return Case.objects.all()
    # Auditor (and anything unrecognised): no case content.
    # Decision to revisit: whether auditors get a metadata-only view.
    return Case.objects.none()


def get_case_for_user(user, case_id):
    """Fetch one case in scope, else 404 (never 403, so existence isn't leaked)."""
    return get_object_or_404(cases_for_user(user), pk=case_id)


def can_create_case(user):
    if not getattr(user, "is_authenticated", False) or not user.is_active:
        return False
    if user.role == Role.CLIENT:
        return user.organisation_id is not None
    return user.role == Role.MANAGER
