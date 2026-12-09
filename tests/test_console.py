"""Auditor console: access control, account disabling, session revocation, audit review."""
import pytest
from django.contrib.sessions.models import Session
from django.db import connection
from django.test import Client
from django.urls import reverse

from audit.actions import Action
from audit.models import AuditEvent

GOOD = "x" * 14


def session_count(user):
    return sum(1 for s in Session.objects.all() if s.get_decoded().get("_auth_user_id") == str(user.pk))


def act(client, name, user, reason="policy test"):
    return client.post(reverse(name, args=[user.pk]), {"reason": reason})


def signed_in(user):
    c = Client()
    c.force_login(user)
    return c


# ---------- access control ----------
@pytest.mark.parametrize("page", ["audit-log", "account-list"])
@pytest.mark.parametrize("user,status", [("client_a", 403), ("analyst1", 403), ("manager", 403), ("auditor", 200)])
def test_console_access_matrix(client, world, page, user, status):
    client.force_login(getattr(world, user))
    assert client.get(reverse(page)).status_code == status


def test_console_requires_login(client, world):
    for page in ("audit-log", "account-list"):
        resp = client.get(reverse(page))
        assert resp.status_code == 302 and "/login/" in resp["Location"]


def test_non_auditor_probe_is_audited(client, world):
    client.force_login(world.manager)
    client.get(reverse("audit-log"))
    event = AuditEvent.objects.get(action=Action.ACCESS_DENIED)
    assert event.actor_username == "manager" and event.detail["resource"] == "console"


def test_non_auditors_cannot_disable_accounts(client, world):
    client.force_login(world.manager)
    assert act(client, "account-disable", world.client_a).status_code == 403
    world.client_a.refresh_from_db()
    assert world.client_a.is_active


def test_django_admin_is_closed_to_ordinary_users(client, world):
    client.force_login(world.client_a)
    resp = client.get("/admin/")
    assert resp.status_code == 302 and "login" in resp["Location"]


# ---------- account control ----------
def test_disable_revokes_access_immediately_and_is_audited(client, world):
    victim = signed_in(world.client_a)
    assert victim.get(reverse("case-list")).status_code == 200 and session_count(world.client_a) >= 1
    client.force_login(world.auditor)
    act(client, "account-disable", world.client_a)
    world.client_a.refresh_from_db()
    assert not world.client_a.is_active and session_count(world.client_a) == 0
    assert victim.get(reverse("case-list")).status_code == 302
    event = AuditEvent.objects.get(action=Action.ACCOUNT_DISABLED)
    assert event.actor_username == "auditor" and event.detail["reason"] == "policy test"
    assert event.detail["sessions_revoked"] >= 1


def test_a_reason_is_mandatory(client, world):
    client.force_login(world.auditor)
    act(client, "account-disable", world.client_a, reason="")
    world.client_a.refresh_from_db()
    assert world.client_a.is_active and not AuditEvent.objects.filter(action=Action.ACCOUNT_DISABLED).exists()


def test_cannot_act_on_own_account(client, world):
    client.force_login(world.auditor)
    act(client, "account-disable", world.auditor)
    world.auditor.refresh_from_db()
    assert world.auditor.is_active


def test_unknown_account_is_404(client, world):
    client.force_login(world.auditor)
    assert client.post(reverse("account-disable", args=[999999]), {"reason": "x"}).status_code == 404


def test_enable_restores_the_ability_to_sign_in(client, world):
    client.force_login(world.auditor)
    act(client, "account-disable", world.client_a)
    assert "_auth_user_id" not in _login(world.client_a)
    act(client, "account-enable", world.client_a)
    assert "_auth_user_id" in _login(world.client_a)
    assert AuditEvent.objects.filter(action=Action.ACCOUNT_ENABLED).exists()


def _login(user):
    c = Client()
    c.post(reverse("login"), {"username": user.username, "password": GOOD})
    return c.session


def test_force_logout_revokes_sessions_without_disabling(client, world):
    victim = signed_in(world.client_a)
    victim.get(reverse("case-list"))
    client.force_login(world.auditor)
    act(client, "account-force-logout", world.client_a)
    world.client_a.refresh_from_db()
    assert world.client_a.is_active and session_count(world.client_a) == 0
    assert victim.get(reverse("case-list")).status_code == 302
    assert AuditEvent.objects.filter(action=Action.ACCOUNT_SESSIONS_REVOKED).exists()


def test_csrf_is_enforced_on_account_actions(world):
    strict = Client(enforce_csrf_checks=True)
    strict.force_login(world.auditor)
    assert strict.post(reverse("account-disable", args=[world.client_a.pk]), {"reason": "x"}).status_code == 403
    world.client_a.refresh_from_db()
    assert world.client_a.is_active


# ---------- audit review ----------
def test_audit_log_is_read_only(client, world):
    client.force_login(world.auditor)
    assert client.post(reverse("audit-log")).status_code == 405


def test_audit_filter_by_action(client, world):
    Client().post(reverse("login"), {"username": "client_a", "password": "wrong-password-1"})
    client.force_login(world.auditor)
    events = list(client.get(reverse("audit-log"), {"action": Action.LOGIN_FAILED}).context["page_obj"])
    assert events and all(e.action == Action.LOGIN_FAILED for e in events)


def test_invalid_audit_filter_shows_nothing(client, world):
    client.force_login(world.auditor)
    resp = client.get(reverse("audit-log"), {"action": "not-a-real-action"})
    assert resp.status_code == 200 and list(resp.context["page_obj"]) == []


def test_security_summary_counts_failed_logins(client, world):
    for _ in range(2):
        Client().post(reverse("login"), {"username": "client_a", "password": "wrong-password-1"})
    client.force_login(world.auditor)
    assert client.get(reverse("audit-log")).context["summary"]["failed_logins"] == 2


def test_reason_text_is_escaped_in_the_audit_view(client, world):
    client.force_login(world.auditor)
    act(client, "account-disable", world.client_a, reason="<script>alert(5)</script>")
    html = client.get(reverse("audit-log")).content.decode()
    assert "<script>alert(5)</script>" not in html


def test_verify_reports_intact_chain_then_detects_tampering(client, world):
    client.force_login(world.auditor)
    client.post(reverse("audit-verify"))
    first_check = AuditEvent.objects.filter(action=Action.AUDIT_VERIFIED).latest("id")
    assert first_check.detail["ok"] is True

    victim = AuditEvent.objects.order_by("id").first()
    with connection.cursor() as cur:  # an attacker with direct database access edits history
        cur.execute(f"UPDATE {AuditEvent._meta.db_table} SET action = %s WHERE id = %s", ["FORGED", victim.id])
    client.post(reverse("audit-verify"))
    second_check = AuditEvent.objects.filter(action=Action.AUDIT_VERIFIED).latest("id")
    assert second_check.detail["ok"] is False and second_check.detail["broken_at"] == victim.id
