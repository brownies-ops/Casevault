"""Brute-force / enumeration controls on the login view."""
from datetime import timedelta

from django.urls import reverse
from django.utils import timezone

from accounts.models import LoginFailure
from audit.actions import Action
from audit.models import AuditEvent

GOOD = "x" * 14
BAD = "wrong-password-123"


def attempt(client, username, password):
    return client.post(reverse("login"), {"username": username, "password": password})


def logged_in(client):
    return "_auth_user_id" in client.session


def errors(resp):
    return list(resp.context["form"].non_field_errors())


def test_lockout_after_repeated_failures_even_with_correct_password(client, world):
    for _ in range(5):
        attempt(client, "client_a", BAD)
    resp = attempt(client, "client_a", GOOD)
    assert resp.status_code == 200 and not logged_in(client)
    assert AuditEvent.objects.filter(action=Action.LOGIN_BLOCKED).exists()


def test_block_does_not_reveal_whether_account_exists(client, world):
    first_real = errors(attempt(client, "client_a", BAD))
    first_fake = errors(attempt(client, "nobody_here", BAD))
    assert first_real == first_fake  # normal failure message is identical
    for _ in range(4):
        attempt(client, "client_a", BAD)
        attempt(client, "nobody_here", BAD)
    assert errors(attempt(client, "client_a", GOOD)) == errors(attempt(client, "nobody_here", GOOD))


def test_other_accounts_are_not_blocked_by_one_accounts_failures(client, world):
    for _ in range(5):
        attempt(client, "client_a", BAD)
    attempt(client, "client_b", GOOD)
    assert logged_in(client)


def test_success_resets_the_counter(client, world):
    for _ in range(4):
        attempt(client, "client_a", BAD)
    attempt(client, "client_a", GOOD)
    assert logged_in(client)
    client.logout()
    for _ in range(4):
        attempt(client, "client_a", BAD)
    attempt(client, "client_a", GOOD)
    assert logged_in(client)


def test_block_expires_after_the_window(client, world):
    for _ in range(5):
        attempt(client, "client_a", BAD)
    LoginFailure.objects.update(timestamp=timezone.now() - timedelta(minutes=16))
    attempt(client, "client_a", GOOD)
    assert logged_in(client)


def test_per_ip_limit_blocks_spraying_across_usernames(client, world):
    for i in range(20):
        attempt(client, f"user{i}", BAD)
    attempt(client, "client_a", GOOD)
    assert not logged_in(client)


def test_failures_store_no_raw_username(client, world):
    attempt(client, "client_a", BAD)
    assert "client_a" not in LoginFailure.objects.get().username_hash
