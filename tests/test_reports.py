"""Sanitised reports which contain content rules, visibility, four-eyes approval, integrity."""
from pathlib import Path

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from accounts.models import Role, User
from audit.actions import Action
from audit.models import AuditEvent
from cases import reports as report_service
from cases.models import Case, Note, RemediationAction, Report


def generate(client, case):
    return client.post(reverse("report-generate", args=[case.pk]))


def show(client, case, report, name="report-detail"):
    return client.get(reverse(name, args=[case.pk, report.pk]))


def approve(client, case, report):
    return client.post(reverse("report-approve", args=[case.pk, report.pk]))


def make_report(world, by=None, case=None, approved=False):
    report = report_service.create_report(case or world.case_a, by or world.analyst1)
    if approved:
        report.approved_by, report.approved_at = world.manager, timezone.now()
        report.save()
    return report


@pytest.mark.parametrize("user,status", [
    ("analyst1", 302), ("manager", 302), ("client_a", 403),
    ("client_b", 404), ("analyst2", 404), ("auditor", 404),
])
def test_generate_matrix(client, world, user, status):
    client.force_login(getattr(world, user))
    assert generate(client, world.case_a).status_code == status


# ---------- content ----------
def test_report_excludes_notes_and_usernames_but_includes_remediation(client, world):
    Note.objects.create(case=world.case_a, author=world.analyst1, body="INTERNAL-NOTE-TEXT-999")
    RemediationAction.objects.create(case=world.case_a, title="Rotate admin credentials", created_by=world.analyst1)
    client.force_login(world.analyst1)
    generate(client, world.case_a)
    text = Report.objects.get().content
    assert "Rotate admin credentials" in text and "Acme case" in text
    assert "INTERNAL-NOTE-TEXT-999" not in text
    assert "analyst1" not in text and "client_a" not in text


def test_report_contains_evidence_metadata_not_content(client, world):
    uploader = Client()
    uploader.force_login(world.manager)
    uploader.post(reverse("evidence-upload", args=[world.case_a.pk]),
                  {"file": SimpleUploadedFile("iocs.txt", b"EVIDENCE-CONTENT-MARKER")})
    client.force_login(world.analyst1)
    generate(client, world.case_a)
    text = Report.objects.get().content
    assert "iocs.txt" in text and "EVIDENCE-CONTENT-MARKER" not in text


def test_credentials_in_free_text_are_redacted(client, world):
    world.case_a.description = "Admin password: hunter2 and token=abc123 were exposed"
    world.case_a.save()
    client.force_login(world.analyst1)
    generate(client, world.case_a)
    text = Report.objects.get().content
    assert "hunter2" not in text and "abc123" not in text and "[REDACTED]" in text


def test_report_page_escapes_html(client, world):
    world.case_a.description = "<script>alert(3)</script>"
    world.case_a.save()
    report = make_report(world)
    client.force_login(world.analyst1)
    html = show(client, world.case_a, report).content.decode()
    assert "<script>alert(3)</script>" not in html and "&lt;script&gt;" in html


# ---------- visibility ----------
def test_clients_cannot_see_drafts_but_can_see_approved(client, world):
    draft = make_report(world)
    client.force_login(world.client_a)
    assert show(client, world.case_a, draft).status_code == 404
    assert show(client, world.case_a, draft, "report-download").status_code == 404
    approved = make_report(world, approved=True)
    assert show(client, world.case_a, approved).status_code == 200


def test_staff_can_see_drafts(client, world):
    draft = make_report(world)
    for user in (world.analyst1, world.manager):
        client.force_login(user)
        assert show(client, world.case_a, draft).status_code == 200


@pytest.mark.parametrize("user", ["client_b", "analyst2", "auditor"])
def test_other_roles_and_tenants_cannot_see_reports(client, world, user):
    report = make_report(world, approved=True)
    client.force_login(getattr(world, user))
    assert show(client, world.case_a, report).status_code == 404


# ---------- approval ----------
def test_manager_cannot_approve_own_report(client, world):
    client.force_login(world.manager)
    generate(client, world.case_a)
    report = Report.objects.get()
    assert approve(client, world.case_a, report).status_code == 403
    report.refresh_from_db()
    assert report.approved_at is None


def test_a_different_manager_can_approve(client, world):
    report = make_report(world, by=world.manager)
    manager2 = User.objects.create_user(username="manager2", password="x" * 14, role=Role.MANAGER,
                                        organisation=world.nb)
    client.force_login(manager2)
    assert approve(client, world.case_a, report).status_code == 302
    report.refresh_from_db()
    assert report.approved_by == manager2 and report.approved_at is not None
    assert AuditEvent.objects.filter(action=Action.REPORT_APPROVED, actor_username="manager2").exists()


def test_analyst_cannot_approve(client, world):
    report = make_report(world, by=world.manager)
    client.force_login(world.analyst1)
    assert approve(client, world.case_a, report).status_code == 403


def test_client_cannot_approve_even_an_approved_report(client, world):
    report = make_report(world, approved=True)
    client.force_login(world.client_a)
    assert approve(client, world.case_a, report).status_code == 403


def test_approved_report_cannot_be_approved_twice(client, world):
    report = make_report(world, by=world.analyst1, approved=True)
    client.force_login(world.manager)
    assert approve(client, world.case_a, report).status_code == 403


# ---------- download and integrity ----------
def test_download_headers_and_audit(client, world):
    report = make_report(world, approved=True)
    client.force_login(world.client_a)
    resp = show(client, world.case_a, report, "report-download")
    assert resp.status_code == 200 and resp.content.decode() == report.content
    assert resp["Content-Disposition"].startswith("attachment")
    assert resp["Content-Type"].startswith("text/plain")
    assert resp["X-Content-Type-Options"] == "nosniff" and "sandbox" in resp["Content-Security-Policy"]
    assert AuditEvent.objects.filter(action=Action.REPORT_DOWNLOADED, actor_username="client_a").exists()


def test_tampered_report_is_refused_and_audited(client, world):
    report = make_report(world, approved=True)
    Report.objects.filter(pk=report.pk).update(content="tampered content")
    client.force_login(world.client_a)
    assert show(client, world.case_a, report, "report-download").status_code == 500
    assert AuditEvent.objects.filter(action=Action.REPORT_INTEGRITY_FAILURE).exists()


# ---------- limits and request-level controls ----------
def test_report_cap(client, world, settings):
    settings.REPORT_MAX_PER_CASE = 2
    client.force_login(world.analyst1)
    for _ in range(3):
        generate(client, world.case_a)
    assert Report.objects.count() == 2


def test_reports_can_be_generated_for_closed_cases(client, world):
    Case.objects.filter(pk=world.case_a.pk).update(status=Case.Status.CLOSED)
    client.force_login(world.analyst1)
    generate(client, world.case_a)
    assert Report.objects.count() == 1


def test_generate_rejects_get(client, world):
    client.force_login(world.analyst1)
    assert client.get(reverse("report-generate", args=[world.case_a.pk])).status_code == 405


def test_csrf_is_enforced_on_approve(world):
    report = make_report(world, by=world.analyst1)
    strict = Client(enforce_csrf_checks=True)
    strict.force_login(world.manager)
    assert approve(strict, world.case_a, report).status_code == 403
    report.refresh_from_db()
    assert report.approved_at is None


def test_views_do_not_query_reports_directly():
    source = (Path(__file__).resolve().parent.parent / "cases" / "views.py").read_text()
    assert "Report.objects" not in source
