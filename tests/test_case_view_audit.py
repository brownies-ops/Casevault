"""Finding F-017: reading a case is audited, and a broken scope is detected and blocked."""
import json

from django.urls import reverse

from audit.actions import Action
from audit.models import AuditEvent

PASSWORD = "x" * 14


def _login(client, user):
    assert client.login(username=user.username, password=PASSWORD)


def test_viewing_a_case_is_audited_without_its_content(client, world):
    _login(client, world.client_a)
    assert client.get(reverse("case-detail", args=[world.case_a.pk])).status_code == 200
    event = AuditEvent.objects.get(action=Action.CASE_VIEWED)
    assert event.actor_username == "client_a"
    assert event.target_type == "case" and event.target_id == str(world.case_a.pk)
    dump = json.dumps(list(AuditEvent.objects.values()), default=str)
    assert world.case_a.title not in dump  # identifiers only, never content


def test_a_denied_probe_is_not_recorded_as_a_view(client, world):
    _login(client, world.client_a)
    assert client.get(reverse("case-detail", args=[world.case_b.pk])).status_code == 404
    assert AuditEvent.objects.filter(action=Action.ACCESS_DENIED).count() == 1
    assert not AuditEvent.objects.filter(action=Action.CASE_VIEWED).exists()
    assert not AuditEvent.objects.filter(action=Action.ACCESS_ANOMALY).exists()


def test_broken_tenant_scoping_is_blocked_and_raises_an_anomaly(client, world, monkeypatch):
    """Simulates the mutation from the assurance experiment: the scoped fetch returns another tenant's case."""
    monkeypatch.setattr("cases.views.get_case_for_user", lambda user, pk: world.case_b)
    _login(client, world.client_a)
    resp = client.get(reverse("case-detail", args=[world.case_b.pk]))
    assert resp.status_code == 404
    assert world.case_b.title not in resp.content.decode()
    event = AuditEvent.objects.get(action=Action.ACCESS_ANOMALY)
    assert event.actor_username == "client_a"
    assert event.detail["reason"] == "scope_invariant_violated"
    assert not AuditEvent.objects.filter(action=Action.CASE_VIEWED).exists()


def test_broken_analyst_scoping_is_blocked_and_raises_an_anomaly(client, world, monkeypatch):
    monkeypatch.setattr("cases.views.get_case_for_user", lambda user, pk: world.case_b)  # owned by analyst2
    _login(client, world.analyst1)
    assert client.get(reverse("case-detail", args=[world.case_b.pk])).status_code == 404
    assert AuditEvent.objects.filter(action=Action.ACCESS_ANOMALY, actor_username="analyst1").exists()


def test_the_invariant_does_not_block_legitimate_access(client, world):
    for user, case in ((world.client_a, world.case_a), (world.analyst1, world.case_a), (world.manager, world.case_b)):
        _login(client, user)
        assert client.get(reverse("case-detail", args=[case.pk])).status_code == 200
        client.logout()
    assert not AuditEvent.objects.filter(action=Action.ACCESS_ANOMALY).exists()


def test_console_shows_the_anomaly_count(client, world, monkeypatch):
    monkeypatch.setattr("cases.views.get_case_for_user", lambda user, pk: world.case_b)
    _login(client, world.client_a)
    client.get(reverse("case-detail", args=[world.case_b.pk]))
    client.logout()
    _login(client, world.auditor)
    html = client.get(reverse("audit-log")).content.decode()
    assert "Access anomalies: <strong>1</strong>" in html
