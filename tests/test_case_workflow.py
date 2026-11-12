"""Notes, remediation, assignment, status: authorisation, integrity, escaping, auditing."""
import json
from pathlib import Path

import pytest
from django.test import Client
from django.urls import reverse

from audit.actions import Action
from audit.models import AuditEvent
from cases.models import Case, Note, RemediationAction


def post(client, name, case, data=None, *args):
    return client.post(reverse(name, args=[case.pk, *args]), data or {})


def login(client, user):
    client.force_login(user)


# ---------- notes ----------
def test_assigned_analyst_can_add_note(client, world):
    login(client, world.analyst1)
    assert post(client, "note-add", world.case_a, {"body": "found beacon"}).status_code == 302
    note = Note.objects.get()
    assert note.author == world.analyst1 and note.case == world.case_a


def test_unassigned_analyst_gets_404_and_no_note(client, world):
    login(client, world.analyst1)
    assert post(client, "note-add", world.case_b, {"body": "x"}).status_code == 404
    assert not Note.objects.exists()


@pytest.mark.parametrize("user,expected", [("client_a", 403), ("manager", 302)])
def test_note_add_by_role(client, world, user, expected):
    login(client, getattr(world, user))
    assert post(client, "note-add", world.case_a, {"body": "x"}).status_code == expected


def test_auditor_cannot_add_note(client, world):
    login(client, world.auditor)
    assert post(client, "note-add", world.case_a, {"body": "x"}).status_code == 404
    assert not Note.objects.exists()


def test_notes_are_hidden_from_clients_but_visible_to_staff(client, world):
    Note.objects.create(case=world.case_a, author=world.analyst1, body="INTERNAL-ONLY-TEXT")
    url = reverse("case-detail", args=[world.case_a.pk])
    login(client, world.client_a)
    assert "INTERNAL-ONLY-TEXT" not in client.get(url).content.decode()
    login(client, world.analyst1)
    assert "INTERNAL-ONLY-TEXT" in client.get(url).content.decode()


def test_note_content_is_escaped(client, world):
    Note.objects.create(case=world.case_a, author=world.analyst1, body="<script>alert(1)</script>")
    login(client, world.analyst1)
    html = client.get(reverse("case-detail", args=[world.case_a.pk])).content.decode()
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_case_title_is_escaped_in_list(client, world):
    Case.objects.create(title="<script>alert(2)</script>", description="x", organisation=world.acme,
                        created_by=world.client_a)
    login(client, world.client_a)
    assert "<script>alert(2)</script>" not in client.get(reverse("case-list")).content.decode()


def test_overlong_note_is_rejected(client, world):
    login(client, world.analyst1)
    post(client, "note-add", world.case_a, {"body": "a" * 5001})
    assert not Note.objects.exists()


def test_closed_case_rejects_notes_and_remediation(client, world):
    Case.objects.filter(pk=world.case_a.pk).update(status=Case.Status.CLOSED)
    login(client, world.analyst1)
    post(client, "note-add", world.case_a, {"body": "late"})
    post(client, "remediation-add", world.case_a, {"title": "late", "description": ""})
    assert not Note.objects.exists() and not RemediationAction.objects.exists()


# ---------- assignment and status ----------
def manage(client, case, owner, status):
    return post(client, "case-manage", case, {"owner": owner.pk if owner else "", "status": status})


def test_manager_can_assign_and_change_status(client, world):
    login(client, world.manager)
    manage(client, world.case_a, world.analyst2, "investigating")
    world.case_a.refresh_from_db()
    assert world.case_a.owner == world.analyst2 and world.case_a.status == "investigating"
    actions = set(AuditEvent.objects.values_list("action", flat=True))
    assert {Action.CASE_ASSIGNED, Action.CASE_STATUS_CHANGED} <= actions


def test_cannot_assign_a_non_analyst(client, world):
    login(client, world.manager)
    manage(client, world.case_a, world.client_a, "open")  # forged owner id
    world.case_a.refresh_from_db()
    assert world.case_a.owner == world.analyst1


def test_cannot_assign_a_disabled_analyst(client, world):
    world.analyst2.is_active = False
    world.analyst2.save()
    login(client, world.manager)
    manage(client, world.case_a, world.analyst2, "open")
    world.case_a.refresh_from_db()
    assert world.case_a.owner == world.analyst1


def test_illegal_status_jump_is_rejected(client, world):
    login(client, world.manager)
    manage(client, world.case_a, world.analyst1, "remediation")  # open -> remediation not allowed
    world.case_a.refresh_from_db()
    assert world.case_a.status == "open"


def test_partial_post_does_not_unassign(client, world):
    login(client, world.manager)
    post(client, "case-manage", world.case_a, {"status": "investigating"})  # no owner field
    world.case_a.refresh_from_db()
    assert world.case_a.owner == world.analyst1 and world.case_a.status == "investigating"


@pytest.mark.parametrize("user,case,expected", [
    ("analyst1", "case_a", 403),   # can see it, cannot manage it
    ("client_a", "case_a", 403),
    ("client_b", "case_a", 404),   # cross-tenant
    ("auditor", "case_a", 404),
])
def test_only_managers_can_manage(client, world, user, case, expected):
    login(client, getattr(world, user))
    assert manage(client, getattr(world, case), world.analyst1, "investigating").status_code == expected
    world.case_a.refresh_from_db()
    assert world.case_a.status == "open"


# ---------- remediation ----------
def test_analyst_adds_remediation_and_client_can_see_it(client, world):
    login(client, world.analyst1)
    post(client, "remediation-add", world.case_a, {"title": "Rotate admin passwords", "description": ""})
    assert RemediationAction.objects.count() == 1
    login(client, world.client_a)
    assert "Rotate admin passwords" in client.get(reverse("case-detail", args=[world.case_a.pk])).content.decode()


def test_client_cannot_add_remediation(client, world):
    login(client, world.client_a)
    assert post(client, "remediation-add", world.case_a, {"title": "x", "description": ""}).status_code == 403


def test_remediation_status_update_is_audited(client, world):
    item = RemediationAction.objects.create(case=world.case_a, title="t", created_by=world.analyst1)
    login(client, world.analyst1)
    post(client, "remediation-status", world.case_a, {"status": "done"}, item.pk)
    item.refresh_from_db()
    assert item.status == "done"
    assert AuditEvent.objects.filter(action=Action.REMEDIATION_STATUS_CHANGED).exists()


def test_remediation_id_from_another_case_is_404(client, world):
    """Object-level check: a valid remediation id used under the wrong case must not work."""
    foreign = RemediationAction.objects.create(case=world.case_b, title="b-only", created_by=world.analyst2)
    login(client, world.manager)  # manager can see both cases
    assert post(client, "remediation-status", world.case_a, {"status": "done"}, foreign.pk).status_code == 404
    foreign.refresh_from_db()
    assert foreign.status == "open"


def test_unassigned_analyst_cannot_update_remediation(client, world):
    item = RemediationAction.objects.create(case=world.case_a, title="t", created_by=world.analyst1)
    login(client, world.analyst2)
    assert post(client, "remediation-status", world.case_a, {"status": "done"}, item.pk).status_code == 404


# ---------- request-level controls ----------
def test_csrf_is_enforced_on_state_changes(world):
    strict = Client(enforce_csrf_checks=True)
    strict.force_login(world.analyst1)
    resp = strict.post(reverse("note-add", args=[world.case_a.pk]), {"body": "x"})
    assert resp.status_code == 403 and not Note.objects.exists()


@pytest.mark.parametrize("name", ["note-add", "remediation-add", "case-manage"])
def test_state_changing_endpoints_reject_get(client, world, name):
    login(client, world.manager)
    assert client.get(reverse(name, args=[world.case_a.pk])).status_code == 405


# ---------- auditing ----------
def test_case_creation_is_audited(client, world):
    login(client, world.client_a)
    client.post(reverse("case-create"), {"title": "T", "description": "d", "category": "other", "severity": "low"})
    assert AuditEvent.objects.filter(action=Action.CASE_CREATED, actor_username="client_a").exists()


def test_idor_probe_is_audited(client, world):
    login(client, world.client_a)
    client.get(reverse("case-detail", args=[world.case_b.pk]))
    event = AuditEvent.objects.get(action=Action.ACCESS_DENIED)
    assert event.actor_username == "client_a" and event.detail["id"] == str(world.case_b.pk)


def test_note_text_never_reaches_the_audit_log(client, world):
    login(client, world.analyst1)
    post(client, "note-add", world.case_a, {"body": "SECRET-NOTE-BODY-123"})
    assert AuditEvent.objects.filter(action=Action.NOTE_ADDED).exists()
    assert "SECRET-NOTE-BODY-123" not in json.dumps(list(AuditEvent.objects.values()), default=str)


def test_views_use_only_scoped_access():
    source = (Path(__file__).resolve().parent.parent / "cases" / "views.py").read_text()
    for forbidden in ("Case.objects", "Note.objects", "RemediationAction.objects"):
        assert forbidden not in source
