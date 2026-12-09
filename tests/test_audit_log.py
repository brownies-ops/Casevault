"""Audit log: integrity, immutability, and what must never be recorded."""
import json

import pytest
from django.db import connection
from django.urls import reverse

from audit.actions import Action
from audit.models import AuditEvent, AuditImmutableError
from audit.services import record, verify_chain

PASSWORD = "x" * 14


def test_chain_verifies(db):
    for i in range(5):
        record(Action.LOGIN_SUCCESS, detail={"n": i})
    status = verify_chain()
    assert status.ok and status.count == 5


def test_edit_via_raw_sql_is_detected(db):
    for i in range(3):
        record(Action.LOGIN_SUCCESS, detail={"n": i})
    victim = AuditEvent.objects.order_by("id")[1]
    with connection.cursor() as cur:  # simulates an attacker with direct DB access
        cur.execute(f"UPDATE {AuditEvent._meta.db_table} SET action = %s WHERE id = %s", ["FORGED", victim.id])
    status = verify_chain()
    assert not status.ok and status.broken_at == victim.id


def test_mid_chain_deletion_is_detected(db):
    for i in range(3):
        record(Action.LOGIN_SUCCESS, detail={"n": i})
    first, middle, last = AuditEvent.objects.order_by("id")
    with connection.cursor() as cur:
        cur.execute(f"DELETE FROM {AuditEvent._meta.db_table} WHERE id = %s", [middle.id])
    status = verify_chain()
    assert not status.ok and status.broken_at == last.id


def test_orm_blocks_update_and_delete(db):
    event = record(Action.LOGIN_SUCCESS)
    event.action = "x"
    with pytest.raises(AuditImmutableError):
        event.save()
    with pytest.raises(AuditImmutableError):
        event.delete()
    with pytest.raises(AuditImmutableError):
        AuditEvent.objects.all().update(action="x")
    with pytest.raises(AuditImmutableError):
        AuditEvent.objects.all().delete()


def test_successful_login_is_recorded(client, world):
    client.post(reverse("login"), {"username": "client_a", "password": PASSWORD})
    event = AuditEvent.objects.get(action=Action.LOGIN_SUCCESS)
    assert event.actor_username == "client_a" and event.ip_address == "127.0.0.1"


def test_logout_is_recorded(client, world):
    client.post(reverse("login"), {"username": "client_a", "password": PASSWORD})
    client.post(reverse("logout"))
    assert AuditEvent.objects.filter(action=Action.LOGOUT, actor_username="client_a").exists()


def test_failed_login_never_records_the_password(client, world):
    client.post(reverse("login"), {"username": "client_a", "password": "NotLoggedPassw0rd!"})
    assert AuditEvent.objects.filter(action=Action.LOGIN_FAILED).exists()
    dump = json.dumps(list(AuditEvent.objects.values()), default=str)
    assert "NotLoggedPassw0rd" not in dump


def test_unknown_username_is_not_stored_raw(client, world):
    client.post(reverse("login"), {"username": "ghost_user", "password": "whatever-123"})
    event = AuditEvent.objects.get(action=Action.LOGIN_FAILED)
    assert event.detail["username_known"] is False
    assert "ghost_user" not in json.dumps(list(AuditEvent.objects.values()), default=str)
