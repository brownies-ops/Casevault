"""Tenant-isolation and role-scoping matrix. This is core security evidence."""
import uuid
from pathlib import Path

import pytest
from django.urls import reverse

from cases.models import Case

DETAIL_MATRIX = [
    # (user, case, expected HTTP status)
    ("client_a", "case_a", 200),
    ("client_a", "case_b", 404),   # cross-tenant IDOR attempt
    ("client_b", "case_a", 404),   # cross-tenant IDOR attempt
    ("client_b", "case_b", 200),
    ("analyst1", "case_a", 200),   # assigned
    ("analyst1", "case_b", 404),   # not assigned
    ("analyst2", "case_a", 404),   # not assigned
    ("manager", "case_a", 200),
    ("manager", "case_b", 200),
    ("auditor", "case_a", 404),    # no case content for auditors
    ("auditor", "case_b", 404),
]


@pytest.mark.parametrize("user,case,expected", DETAIL_MATRIX)
def test_case_detail_matrix(client, world, user, case, expected):
    client.force_login(getattr(world, user))
    url = reverse("case-detail", args=[getattr(world, case).pk])
    assert client.get(url).status_code == expected


def test_unknown_case_id_is_404(client, world):
    client.force_login(world.manager)
    assert client.get(reverse("case-detail", args=[uuid.uuid4()])).status_code == 404


def test_anonymous_redirected_to_login(client, world):
    resp = client.get(reverse("case-detail", args=[world.case_a.pk]))
    assert resp.status_code == 302 and "/login/" in resp["Location"]


def test_list_only_shows_own_tenant(client, world):
    client.force_login(world.client_a)
    body = client.get(reverse("case-list")).content.decode()
    assert "Acme case" in body and "Globex case" not in body


def test_disabled_account_loses_access(client, world):
    client.force_login(world.client_a)
    assert client.get(reverse("case-list")).status_code == 200
    world.client_a.is_active = False
    world.client_a.save()
    resp = client.get(reverse("case-list"))
    assert resp.status_code == 302  # session no longer valid


def test_superuser_flag_grants_nothing_without_role(client, world):
    from accounts.models import User
    su = User.objects.create_superuser("root", password="x" * 14)  # default role=client, no org
    client.force_login(su)
    assert client.get(reverse("case-detail", args=[world.case_a.pk])).status_code == 404


def test_client_cannot_forge_organisation_on_create(client, world):
    client.force_login(world.client_a)
    resp = client.post(reverse("case-create"), {
        "title": "Forged", "description": "x", "category": "other", "severity": "low",
        "organisation": world.globex.pk,  # attacker-supplied
    })
    assert resp.status_code == 302
    assert Case.objects.get(title="Forged").organisation == world.acme


@pytest.mark.parametrize("user", ["analyst1", "auditor"])
def test_roles_without_create_permission_get_403(client, world, user):
    client.force_login(getattr(world, user))
    assert client.get(reverse("case-create")).status_code == 403


def test_views_never_query_case_objects_directly():
    """Structural guard: all reads must go through cases/access.py."""
    source = (Path(__file__).resolve().parent.parent / "cases" / "views.py").read_text()
    assert "Case.objects" not in source
