"""
Deployment-related controls that need Django such as configuration validation, security headers, trusted
proxies, least-privilege grants, the account bootstrap command, and the admin switch.
"""
import importlib
import json
from io import StringIO
from ipaddress import ip_network
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet
from django.core.management import call_command
from django.core.management.base import CommandError
from django.http import HttpResponse
from django.test import RequestFactory
from django.urls import clear_url_caches

from accounts.models import Organisation, Role, User
from audit.actions import Action
from audit.grants import build_grant_statements
from audit.models import AuditEvent
from audit.services import client_ip
from config import envutil
from config.envutil import ConfigError
from config.middleware import SecurityHeadersMiddleware

GOOD_PASSWORD = "correct-horse-battery-staple"


# ---------- configuration helpers (fail closed) ----------
def test_secret_file_wins_over_environment(tmp_path, monkeypatch):
    path = tmp_path / "secret.txt"
    path.write_text("from-file\n")
    monkeypatch.setenv("T_SECRET", "from-env")
    monkeypatch.setenv("T_SECRET_FILE", str(path))
    assert envutil.get_secret("T_SECRET") == "from-file"


def test_secret_falls_back_to_environment_then_default(monkeypatch):
    monkeypatch.delenv("T_SECRET_FILE", raising=False)
    monkeypatch.setenv("T_SECRET", "  from-env  ")
    assert envutil.get_secret("T_SECRET") == "from-env"
    monkeypatch.delenv("T_SECRET")
    assert envutil.get_secret("T_SECRET", "fallback") == "fallback"


def test_unreadable_secret_file_is_a_config_error(tmp_path, monkeypatch):
    monkeypatch.setenv("T_SECRET_FILE", str(tmp_path / "missing.txt"))
    with pytest.raises(ConfigError):
        envutil.get_secret("T_SECRET")


@pytest.mark.parametrize("bad", [None, "", "change-me", "CHANGE-ME", "  changeme  ", "short"])
def test_secret_key_rejects_placeholders_and_short_values(bad):
    with pytest.raises(ConfigError):
        envutil.validate_secret_key(bad)


def test_secret_key_accepts_a_long_random_value():
    assert envutil.validate_secret_key("x" * 50) == "x" * 50


def test_config_errors_never_echo_the_secret_value():
    with pytest.raises(ConfigError) as exc:
        envutil.validate_secret_key("tooshort-secret-value")
    assert "tooshort-secret-value" not in str(exc.value)


def test_fernet_keys_are_validated_at_startup():
    good = Fernet.generate_key().decode()
    assert envutil.parse_fernet_keys([good, " "]) == [good]
    for bad in ([], [""], ["not-a-key"], [good, "not-a-key"]):
        with pytest.raises(ConfigError):
            envutil.parse_fernet_keys(bad)


def test_trusted_proxy_networks_are_validated():
    assert [str(n) for n in envutil.parse_cidrs(["172.28.10.0/24"])] == ["172.28.10.0/24"]
    with pytest.raises(ConfigError):
        envutil.parse_cidrs(["not-a-network"])


def test_integer_settings_are_validated(monkeypatch):
    monkeypatch.setenv("T_INT", "300")
    assert envutil.env_int("T_INT", 1) == 300
    monkeypatch.setenv("T_INT", "abc")
    with pytest.raises(ConfigError):
        envutil.env_int("T_INT", 1)


# ---------- secure defaults and the admin switch ----------
def test_production_defaults_are_secure():
    """Evaluated in a clean subprocess: no DJANGO_* variables and no .env file, so the result is the true default."""
    import os
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    env = {k: v for k, v in os.environ.items() if not k.startswith(("DJANGO_", "EVIDENCE_"))}
    env["DJANGO_SECRET_KEY"] = "p" * 50
    env["EVIDENCE_ENCRYPTION_KEYS"] = Fernet.generate_key().decode()
    env["PYTHONPATH"] = str(root)
    code = (
        "import dotenv; dotenv.load_dotenv = lambda *a, **k: None\n"
        "import config.settings as s\n"
        "print(s.DEBUG, s.ENABLE_DJANGO_ADMIN, s.SESSION_COOKIE_SECURE, s.CSRF_COOKIE_SECURE, "
        "s.SECURE_HSTS_SECONDS >= 300, s.TRUSTED_PROXY_CIDRS == [])\n"
    )
    out = subprocess.run([sys.executable, "-c", code], cwd=root, env=env,
                         capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    assert out.stdout.split() == ["False", "False", "True", "True", "True", "True"]


def _reload_urls():
    import config.urls
    importlib.reload(config.urls)
    clear_url_caches()


def test_django_admin_is_not_routed_when_disabled(client, settings):
    settings.ENABLE_DJANGO_ADMIN = False
    _reload_urls()
    try:
        assert client.get("/admin/").status_code == 404
        assert client.get("/admin/login/").status_code == 404
    finally:
        settings.ENABLE_DJANGO_ADMIN = True
        _reload_urls()


def test_health_probe_is_unauthenticated_minimal_and_redirect_exempt(client, settings):
    resp = client.get("/healthz/")
    assert resp.status_code == 200 and resp.content == b"ok"
    assert client.post("/healthz/").status_code == 405
    assert r"^healthz/$" in settings.SECURE_REDIRECT_EXEMPT


# ---------- security headers ----------
def test_security_headers_are_present_on_normal_pages(client, db):
    resp = client.get("/login/")
    assert "default-src 'none'" in resp["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in resp["Content-Security-Policy"]
    assert resp["Cross-Origin-Opener-Policy"] == "same-origin"
    assert resp["Cross-Origin-Resource-Policy"] == "same-origin"
    assert "no-store" in resp["Cache-Control"]  # Django's never_cache on the login view may add more directives
    assert "camera=()" in resp["Permissions-Policy"]
    assert resp["X-Frame-Options"] == "DENY"
    assert resp["X-Content-Type-Options"] == "nosniff"
    assert resp["Referrer-Policy"] == "same-origin"


def _through_middleware(path, response=None):
    reply = response or HttpResponse("x")
    return SecurityHeadersMiddleware(lambda request: reply)(RequestFactory().get(path))


def test_headers_set_by_a_view_are_not_overridden():
    custom = HttpResponse("x")
    custom["Content-Security-Policy"] = "default-src 'none'; sandbox"
    custom["Cache-Control"] = "private, no-store"
    out = _through_middleware("/anything/", custom)
    assert out["Content-Security-Policy"] == "default-src 'none'; sandbox"
    assert out["Cache-Control"] == "private, no-store"


def test_admin_paths_are_exempt_from_the_csp_only():
    out = _through_middleware("/admin/anything/")
    assert "Content-Security-Policy" not in out
    assert out["Cross-Origin-Opener-Policy"] == "same-origin"


# ---------- real client address behind the proxy ----------
def _request(peer, forwarded=None):
    meta = {"REMOTE_ADDR": peer}
    if forwarded is not None:
        meta["HTTP_X_REAL_IP"] = forwarded
    return SimpleNamespace(META=meta)


def test_forwarded_address_is_ignored_when_no_proxy_is_trusted(settings):
    settings.TRUSTED_PROXY_CIDRS = []
    assert client_ip(_request("203.0.113.5", "198.51.100.7")) == "203.0.113.5"


def test_forwarded_address_is_used_when_it_comes_from_a_trusted_proxy(settings):
    settings.TRUSTED_PROXY_CIDRS = [ip_network("172.28.10.0/24")]
    assert client_ip(_request("172.28.10.4", "198.51.100.7")) == "198.51.100.7"


def test_forwarded_address_from_an_untrusted_peer_is_ignored(settings):
    settings.TRUSTED_PROXY_CIDRS = [ip_network("172.28.10.0/24")]
    assert client_ip(_request("203.0.113.5", "198.51.100.7")) == "203.0.113.5"


def test_malformed_forwarded_address_falls_back_to_the_peer(settings):
    settings.TRUSTED_PROXY_CIDRS = [ip_network("172.28.10.0/24")]
    assert client_ip(_request("172.28.10.4", "evil\nforged-log-line")) == "172.28.10.4"


# ---------- least-privilege database grants ----------
def test_grant_statements_protect_the_audit_table():
    statements = build_grant_statements("casevault_app")
    assert 'REVOKE UPDATE, DELETE, TRUNCATE ON TABLE "audit_auditevent" FROM "casevault_app"' in statements
    joined = " ".join(statements).upper()
    assert "SUPERUSER" not in joined and "ALL PRIVILEGES" not in joined


def test_role_names_are_quoted_as_identifiers():
    assert '"we""ird"' in " ".join(build_grant_statements('we"ird'))


def test_apply_db_grants_does_nothing_on_sqlite(db):
    out = StringIO()
    call_command("apply_db_grants", stdout=out)
    assert "nothing to do" in out.getvalue().lower()


# ---------- bootstrap command (the admin is disabled in production) ----------
@pytest.fixture
def password_prompt(monkeypatch):
    answers = [GOOD_PASSWORD, GOOD_PASSWORD]
    monkeypatch.setattr("getpass.getpass", lambda prompt="": answers.pop(0))
    return answers


def _create(*args):
    call_command("create_account", *args, stdout=StringIO())


def test_create_account_makes_a_staff_user_and_audits_it(db, password_prompt):
    _create("newanalyst", "--role=analyst", "--organisation=Northbridge", "--internal")
    user = User.objects.get(username="newanalyst")
    assert user.role == Role.ANALYST and user.organisation.is_internal
    assert user.check_password(GOOD_PASSWORD)
    event = AuditEvent.objects.get(action=Action.ACCOUNT_CREATED)
    assert event.target_id == str(user.pk)
    assert "correct-horse" not in json.dumps(list(AuditEvent.objects.values()), default=str)


def test_create_account_rejects_a_duplicate_username(db, password_prompt):
    User.objects.create_user(username="dup", password="x" * 14, role=Role.CLIENT)
    with pytest.raises(CommandError):
        _create("dup", "--role=client", "--organisation=Acme Ltd")


def test_create_account_rejects_a_weak_password(db, password_prompt):
    password_prompt[:] = ["short", "short"]
    with pytest.raises(CommandError):
        _create("weakling", "--role=client", "--organisation=Acme Ltd")
    assert not User.objects.filter(username="weakling").exists()


def test_create_account_rejects_mismatched_passwords(db, password_prompt):
    password_prompt[:] = ["a-valid-passphrase-one", "a-different-passphrase-two"]
    with pytest.raises(CommandError):
        _create("mismatch", "--role=client", "--organisation=Acme Ltd")


def test_staff_roles_cannot_join_a_client_organisation(db, password_prompt):
    Organisation.objects.create(name="Acme Ltd")
    with pytest.raises(CommandError):
        _create("sneaky", "--role=analyst", "--organisation=Acme Ltd")
    assert not User.objects.filter(username="sneaky").exists()


def test_a_rejected_combination_leaves_no_organisation_behind(db, password_prompt):
    with pytest.raises(CommandError):
        _create("sneaky", "--role=analyst", "--organisation=BrandNew")  # not marked --internal
    assert not Organisation.objects.filter(name="BrandNew").exists()


def test_clients_cannot_join_an_internal_organisation(db, password_prompt):
    with pytest.raises(CommandError):
        _create("sneaky", "--role=client", "--organisation=Northbridge", "--internal")
    assert not User.objects.filter(username="sneaky").exists()
