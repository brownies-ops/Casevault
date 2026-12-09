"""
Static checks that the deployment hardening cannot silently regress.
Pure file reads with no Django, no database, no network.
"""
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def _read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def _squash(text):
    return re.sub(r"\s+", " ", text)


def _compose():
    return yaml.safe_load(_read("docker-compose.yml"))


# ---------- image ----------
def test_dockerfile_is_non_root_hash_checked_and_copies_only_what_it_needs():
    text = _read("Dockerfile")
    assert re.search(r"^USER 10001:10001", text, re.M)
    assert "pip install --require-hashes -r requirements.lock" in text
    assert "HEALTHCHECK" in text
    assert not re.search(r"^COPY\s+\.\s+\.", text, re.M), "COPY . . could ship secrets or history"
    assert ":latest" not in text and "python:3.12" in text


def test_dockerignore_keeps_secrets_and_history_out_of_the_image():
    ignored = set(_read(".dockerignore").split())
    for entry in (".git", ".env", "secrets", "deploy/certs", "evidence_store", "tests", "docs"):
        assert entry in ignored, entry


# ---------- compose ----------
def test_only_the_proxy_publishes_ports_and_only_on_localhost():
    services = _compose()["services"]
    for name in ("db", "migrate", "web"):
        assert "ports" not in services[name], name
    ports = services["proxy"]["ports"]
    assert ports and all(str(p).startswith("127.0.0.1:") for p in ports)


def test_application_containers_are_locked_down():
    services = _compose()["services"]
    for name in ("web", "migrate", "proxy"):
        assert services[name].get("read_only") is True, name
        assert services[name].get("cap_drop") == ["ALL"], name
    for name, service in services.items():
        assert "no-new-privileges:true" in service.get("security_opt", []), name
        assert not service.get("privileged"), name
        assert service.get("network_mode") != "host", name
        assert ":" in service["image"] and not service["image"].endswith(":latest"), name
        assert not any("docker.sock" in str(v) for v in service.get("volumes", [])), name
    assert "mem_limit" in services["web"] and "pids_limit" in services["web"]


def test_database_is_isolated_and_app_has_no_route_to_the_internet():
    compose = _compose()
    services, networks = compose["services"], compose["networks"]
    assert networks["backend"]["internal"] is True and networks["edge"]["internal"] is True
    assert services["db"]["networks"] == ["backend"]
    assert "public" not in services["web"]["networks"]
    assert "backend" not in services["proxy"]["networks"]


def test_secrets_are_mounted_files_never_literal_environment_values():
    compose = _compose()
    forbidden = {"POSTGRES_PASSWORD", "DJANGO_SECRET_KEY", "EVIDENCE_ENCRYPTION_KEYS"}
    for name, service in compose["services"].items():
        assert not (forbidden & set(service.get("environment", {}))), name
    for secret in compose["secrets"].values():
        assert secret["file"].startswith("./secrets/")


def test_application_and_migrations_use_different_database_roles():
    services = _compose()["services"]
    assert services["web"]["environment"]["POSTGRES_USER"] == "casevault_app"
    assert services["migrate"]["environment"]["POSTGRES_USER"] == "casevault_owner"
    assert services["web"]["depends_on"]["migrate"]["condition"] == "service_completed_successfully"
    assert services["web"]["environment"]["DJANGO_ENABLE_ADMIN"] == "false"
    assert services["migrate"].get("pull_policy") == "never"  # must reuse the locally built image


def test_proxy_health_check_does_not_use_the_rate_limited_login_path():
    health = " ".join(_compose()["services"]["proxy"]["healthcheck"]["test"])
    assert "/nginx-health" in health and "/login/" not in health


# ---------- edge ----------
def test_nginx_enforces_tls_limits_and_hides_the_admin():
    conf = _squash(_read("deploy/nginx/default.conf"))
    for required in ("ssl_protocols TLSv1.2 TLSv1.3;", "server_tokens off;", "client_max_body_size 11m;",
                     "limit_req_zone", "limit_req_status 429;", "ssl_session_tickets off;",
                     "location /admin/ { return 404; }", "location = /healthz/ { return 404; }"):
        assert required in conf, required
    assert "TLSv1 " not in conf and "TLSv1.1" not in conf


def test_nginx_health_endpoint_is_loopback_only():
    conf = _squash(_read("deploy/nginx/default.conf"))
    match = re.search(r"location = /nginx-health \{(.*?)\}", conf)
    assert match, "health location missing"
    assert "allow 127.0.0.1;" in match.group(1) and "deny all;" in match.group(1)


def test_proxy_overwrites_forwarded_headers_instead_of_appending():
    conf = _squash(_read("deploy/nginx/proxy.conf"))
    assert "proxy_set_header X-Real-IP $remote_addr;" in conf
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in conf
    assert "$proxy_add_x_forwarded_for" not in conf  # that would let a client prepend a forged address
    assert "proxy_set_header Host $http_host;" in conf


# ---------- audit log under a least-privilege role ----------
def test_audit_append_does_not_need_update_privilege():
    """
    PostgreSQL requires UPDATE privilege for SELECT ... FOR UPDATE. The application role is denied UPDATE on the
    audit table, so the append path must not use it (finding F-020). It serialises with an advisory lock instead.
    """
    source = _read("audit/services.py")
    assert "select_for_update" not in source
    assert "pg_advisory_xact_lock" in source


# ---------- database bootstrap, repo hygiene, CI ----------
def test_database_init_script_never_embeds_a_password():
    script = _read("deploy/db/init-roles.sh")
    assert "ON_ERROR_STOP=1" in script
    assert ":'app_password'" in script and "/run/secrets/db_app_password" in script
    assert "NOSUPERUSER" in script


def test_line_endings_are_pinned_for_files_that_run_in_linux_containers():
    attributes = _read(".gitattributes")
    for pattern in ("*.sh", "Dockerfile", "*.conf", "*.yml"):
        assert pattern in attributes
    assert "eol=lf" in attributes


def test_secret_and_certificate_directories_are_git_ignored():
    ignored = _read(".gitignore").split()
    assert "secrets/" in ignored and "deploy/certs/*" in ignored and ".env" in ignored


def test_ci_pipeline_keeps_least_privilege_and_hash_checked_installs():
    raw = _read(".github/workflows/ci.yml")
    ci = yaml.safe_load(raw)
    assert ci["permissions"] == {"contents": "read"}
    assert "pull_request_target" not in raw
    assert {"test", "sast", "dependencies", "secrets", "deploy-check", "container"} <= set(ci["jobs"])
    assert ci["jobs"]["secrets"]["permissions"] == {"contents": "read", "pull-requests": "read"}
    assert "--require-hashes" in raw
    for _action, version in re.findall(r"uses:\s*([^\s@]+)@(\S+)", raw):
        assert version not in {"main", "master"}
