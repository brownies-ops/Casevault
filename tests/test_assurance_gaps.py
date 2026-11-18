"""
Tests added after the first coverage review (docs/findings-register.md, F-002 to F-007).
Each group targets security-relevant lines that the first scan showed were never executed.
"""
from io import StringIO
from types import SimpleNamespace

import pytest
from django.contrib.auth.models import AnonymousUser
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from accounts.models import Role, User
from audit.actions import Action
from audit.models import AuditEvent
from audit.services import client_ip, record
from cases import access, evidence as evidence_service, reports as report_service
from cases.models import Case, Evidence, RemediationAction

GOOD = "x" * 14


# ---------- F-006: default-deny branches of the authorisation layer ----------
def test_anonymous_and_inactive_callers_get_nothing(world):
    world.client_a.is_active = False  # in memory only
    for user in (AnonymousUser(), world.client_a):
        assert not access.cases_for_user(user).exists()
        assert not access.can_create_case(user)
        assert not access.can_view_notes(user)
        assert not access.can_contribute(user, world.case_a)
        assert not access.can_manage_case(user)
        assert not access.can_access_evidence(user, world.case_a)
        assert not access.reports_visible_to(user, world.case_a).exists()


def test_client_without_an_organisation_gets_nothing(world):
    orphan = User.objects.create_user(username="orphan", password=GOOD, role=Role.CLIENT)
    assert not access.cases_for_user(orphan).exists()
    assert not access.can_create_case(orphan)
    assert not access.can_access_evidence(orphan, world.case_a)
    assert not access.reports_visible_to(orphan, world.case_a).exists()


def test_other_tenants_and_auditors_never_see_approved_reports_notes_or_evidence(world):
    report = report_service.create_report(world.case_a, world.analyst1)
    report.approved_by, report.approved_at = world.manager, timezone.now()
    report.save()
    assert access.reports_visible_to(world.client_a, world.case_a).count() == 1  # sanity: owner sees it
    for user in (world.client_b, world.auditor):
        assert not access.reports_visible_to(user, world.case_a).exists()
        assert not access.can_access_evidence(user, world.case_a)
    assert not access.can_view_notes(world.auditor)
    assert not access.can_view_notes(world.client_a)


# ---------- F-004: remediation endpoints ----------
def _item(world):
    return RemediationAction.objects.create(case=world.case_a, title="t", created_by=world.analyst1)


def _status(client, world, item, value):
    return client.post(reverse("remediation-status", args=[world.case_a.pk, item.pk]), {"status": value})


def test_client_cannot_update_remediation_status(client, world):
    item = _item(world)
    client.force_login(world.client_a)
    assert _status(client, world, item, "done").status_code == 403
    item.refresh_from_db()
    assert item.status == "open"


def test_remediation_status_is_frozen_on_closed_cases(client, world):
    item = _item(world)
    Case.objects.filter(pk=world.case_a.pk).update(status=Case.Status.CLOSED)
    client.force_login(world.analyst1)
    _status(client, world, item, "done")
    item.refresh_from_db()
    assert item.status == "open"


def test_remediation_status_rejects_unknown_values(client, world):
    item = _item(world)
    client.force_login(world.analyst1)
    _status(client, world, item, "bogus")
    item.refresh_from_db()
    assert item.status == "open"


def test_invalid_remediation_is_not_saved(client, world):
    client.force_login(world.analyst1)
    client.post(reverse("remediation-add", args=[world.case_a.pk]), {"title": "", "description": "x"})
    assert not RemediationAction.objects.exists()


def test_invalid_case_form_re_renders_without_saving(client, world):
    client.force_login(world.client_a)
    before = Case.objects.count()
    resp = client.post(reverse("case-create"), {"title": "", "description": "", "category": "other", "severity": "low"})
    assert resp.status_code == 200 and Case.objects.count() == before


def test_multiline_remediation_description_is_indented_in_reports(world):
    RemediationAction.objects.create(case=world.case_a, title="Patch", description="step one\nstep two",
                                     created_by=world.analyst1)
    assert "   step one\n   step two" in report_service.build_report(world.case_a)


# ---------- F-005: evidence integrity and size defences ----------
def _seed_evidence(world):
    uploader = Client()
    uploader.force_login(world.manager)
    uploader.post(reverse("evidence-upload", args=[world.case_a.pk]),
                  {"file": SimpleUploadedFile("notes.txt", b"synthetic evidence")})
    return Evidence.objects.get()


def test_recorded_hash_mismatch_is_detected_even_when_the_file_decrypts(client, world):
    """Covers tampering with the database record rather than the file on disk."""
    item = _seed_evidence(world)
    Evidence.objects.filter(pk=item.pk).update(sha256="0" * 64)
    client.force_login(world.client_a)
    resp = client.get(reverse("evidence-download", args=[world.case_a.pk, item.pk]))
    assert resp.status_code == 500
    assert AuditEvent.objects.get(action=Action.EVIDENCE_INTEGRITY_FAILURE).detail["reason"] == "hash_mismatch"


def _liar(size, payload):
    """An upload that misreports its size, like a hostile client."""
    return SimpleNamespace(name="a.txt", size=size, read=lambda n: payload[:n])


def test_bounded_read_catches_a_file_that_understates_its_size(world, settings):
    settings.EVIDENCE_MAX_BYTES = 100
    with pytest.raises(evidence_service.EvidenceRejected) as exc:
        evidence_service.validate_upload(_liar(10, b"a" * 500), world.case_a)
    assert exc.value.code == "too_large"


def test_empty_content_is_rejected_even_if_the_form_check_is_bypassed(world):
    with pytest.raises(evidence_service.EvidenceRejected) as exc:
        evidence_service.validate_upload(_liar(0, b""), world.case_a)
    assert exc.value.code == "empty"


# ---------- F-003 / F-002 / F-007: audit tooling ----------
def test_audit_events_are_read_only_even_for_superusers_in_django_admin(client, db):
    root = User.objects.create_superuser("root", password=GOOD)
    event = record(Action.LOGIN_SUCCESS)
    client.force_login(root)
    base = "/admin/audit/auditevent/"
    assert client.get(base).status_code == 200
    assert client.get(base + "add/").status_code == 403
    assert client.get(f"{base}{event.pk}/delete/").status_code == 403
    assert client.post(f"{base}{event.pk}/change/", {"action": "FORGED"}).status_code == 403
    event.refresh_from_db()
    assert event.action == Action.LOGIN_SUCCESS


def test_verify_command_reports_an_intact_chain(db):
    record(Action.LOGIN_SUCCESS)
    out = StringIO()
    call_command("verify_audit_chain", stdout=out)
    assert "intact" in out.getvalue() and "Head hash" in out.getvalue()


def test_verify_command_fails_loudly_on_tampering(db):
    for _ in range(2):
        record(Action.LOGIN_SUCCESS)
    victim = AuditEvent.objects.order_by("id").first()
    with connection.cursor() as cur:
        cur.execute(f"UPDATE {AuditEvent._meta.db_table} SET action = %s WHERE id = %s", ["FORGED", victim.id])
    with pytest.raises(CommandError):
        call_command("verify_audit_chain", stdout=StringIO())


def test_malformed_client_addresses_are_never_logged():
    assert client_ip(SimpleNamespace(META={"REMOTE_ADDR": "not-an-ip\nforged-log-line"})) is None
    assert client_ip(SimpleNamespace(META={"REMOTE_ADDR": "::1"})) == "::1"
    assert client_ip(None) is None


def test_an_unauthenticated_actor_is_recorded_as_nobody(db):
    event = record(Action.ACCESS_DENIED, actor=AnonymousUser())
    assert event.actor_id is None and event.actor_username == ""


def test_audit_log_can_be_filtered_by_actor(client, world):
    Client().force_login(world.client_a)  # records a login event with actor client_a
    client.force_login(world.auditor)
    events = list(client.get(reverse("audit-log"), {"actor": "CLIENT_A"}).context["page_obj"])
    assert events and all(e.actor_username == "client_a" for e in events)
