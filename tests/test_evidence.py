"""Evidence upload/download: authorisation, validation, encryption, integrity, abuse limits."""
import hashlib
import json
from pathlib import Path

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client
from django.urls import reverse

from audit.actions import Action
from audit.models import AuditEvent
from cases.models import Case, Evidence
from cases.upload_rules import clean_filename


def upload(client, case, name="notes.txt", content=b"synthetic evidence"):
    return client.post(reverse("evidence-upload", args=[case.pk]), {"file": SimpleUploadedFile(name, content)})


def download(client, case, item):
    return client.get(reverse("evidence-download", args=[case.pk, item.pk]))


def stored_path(settings, item):
    return Path(settings.EVIDENCE_ROOT) / str(item.case_id) / f"{item.pk}.enc"


def seed(world, case=None, name="notes.txt", content=b"synthetic evidence"):
    """Upload as the manager so other tests can try to download it."""
    uploader = Client()
    uploader.force_login(world.manager)
    upload(uploader, case or world.case_a, name, content)
    return Evidence.objects.order_by("-created_at").first()


# ---------- authorisation ----------
@pytest.mark.parametrize("user,status,stored", [
    ("client_a", 302, 1), ("analyst1", 302, 1), ("manager", 302, 1),
    ("client_b", 404, 0), ("analyst2", 404, 0), ("auditor", 404, 0),
])
def test_upload_matrix(client, world, user, status, stored):
    client.force_login(getattr(world, user))
    assert upload(client, world.case_a).status_code == status
    assert Evidence.objects.count() == stored


@pytest.mark.parametrize("user,status", [
    ("client_a", 200), ("analyst1", 200), ("manager", 200),
    ("client_b", 404), ("analyst2", 404), ("auditor", 404),
])
def test_download_matrix(client, world, user, status):
    item = seed(world)
    client.force_login(getattr(world, user))
    assert download(client, world.case_a, item).status_code == status


def test_evidence_id_from_another_case_is_404(client, world):
    foreign = seed(world, world.case_b)
    client.force_login(world.manager)  # can see both cases
    assert download(client, world.case_a, foreign).status_code == 404


def test_upload_to_closed_case_is_refused(client, world):
    Case.objects.filter(pk=world.case_a.pk).update(status=Case.Status.CLOSED)
    client.force_login(world.analyst1)
    upload(client, world.case_a)
    assert not Evidence.objects.exists()


# ---------- validation ----------
@pytest.mark.parametrize("name,content", [
    ("a.txt", b"hello"), ("a.log", b"line1\nline2\n"), ("a.csv", b"a,b\n1,2\n"), ("a.json", b'{"k": 1}'),
    ("a.pdf", b"%PDF-1.4\n%%EOF"), ("a.png", b"\x89PNG\r\n\x1a\nxxxx"),
    ("a.jpg", b"\xff\xd8\xff\xe0" + b"0" * 20), ("UPPER.JPEG", b"\xff\xd8\xff\xe0" + b"0" * 20),
])
def test_valid_files_are_accepted(client, world, name, content):
    client.force_login(world.analyst1)
    upload(client, world.case_a, name, content)
    assert Evidence.objects.count() == 1


@pytest.mark.parametrize("name,content", [
    ("shell.php", b"<?php echo 1;"),
    ("run.exe", b"MZ\x90\x00\x03"),
    ("archive.zip", b"PK\x03\x04"),
    ("noext", b"hello"),
    ("fake.png", b"%PDF-1.4 pretending to be an image"),
    ("fake.pdf", b"<html><script>alert(1)</script></html>"),
    ("binary.txt", b"abc\x00def"),
    ("latin1.txt", "caf\xe9".encode("latin-1")),
    ("bad.json", b"{not json"),
    ("empty.txt", b""),
])
def test_disguised_or_invalid_files_are_rejected(client, world, name, content):
    client.force_login(world.analyst1)
    assert upload(client, world.case_a, name, content).status_code == 302
    assert not Evidence.objects.exists()
    assert AuditEvent.objects.filter(action=Action.EVIDENCE_REJECTED).count() == 1


def test_oversize_file_rejected(client, world, settings):
    settings.EVIDENCE_MAX_BYTES = 100
    client.force_login(world.analyst1)
    upload(client, world.case_a, "big.txt", b"a" * 101)
    assert not Evidence.objects.exists()
    assert AuditEvent.objects.get(action=Action.EVIDENCE_REJECTED).detail["reason"] == "too_large"


def test_per_case_file_cap(client, world, settings):
    settings.EVIDENCE_MAX_FILES_PER_CASE = 2
    client.force_login(world.analyst1)
    for i in range(3):
        upload(client, world.case_a, f"f{i}.txt", b"data")
    assert Evidence.objects.count() == 2
    assert AuditEvent.objects.get(action=Action.EVIDENCE_REJECTED).detail["reason"] == "case_limit"


def test_upload_rate_limit(client, world, settings):
    settings.UPLOAD_RATE = {"MAX_ATTEMPTS": 3, "WINDOW_SECONDS": 3600}
    client.force_login(world.analyst1)
    for _ in range(3):
        upload(client, world.case_a, "x.php", b"<?php")
    resp = upload(client, world.case_a, "fine.txt", b"fine")
    assert resp.status_code == 429 and not Evidence.objects.exists()
    assert AuditEvent.objects.filter(action=Action.EVIDENCE_RATE_LIMITED).exists()


@pytest.mark.parametrize("raw,expected", [
    ("report.txt", "report.txt"),
    ("../../etc/passwd.txt", "passwd.txt"),
    ("..\\..\\win.txt", "win.txt"),
    ("a\r\nb.txt", "ab.txt"),
    ('we<ir>d"name?.txt', "weirdname.txt"),
    ("trailing.txt.", "trailing.txt"),
])
def test_clean_filename(raw, expected):
    assert clean_filename(raw) == expected


def test_traversal_filename_cannot_escape_storage(client, world, settings, tmp_path):
    client.force_login(world.analyst1)
    upload(client, world.case_a, "../../evil.txt", b"data")
    item = Evidence.objects.get()
    assert "/" not in item.original_name and ".." not in item.original_name
    path = stored_path(settings, item)
    assert Path(settings.EVIDENCE_ROOT) in path.parents and path.exists()
    assert not (tmp_path.parent / "evil.txt").exists()


# ---------- storage and retrieval ----------
def test_stored_file_is_encrypted_at_rest(client, world, settings):
    client.force_login(world.analyst1)
    upload(client, world.case_a, "notes.txt", b"PLAINTEXT-MARKER-12345")
    item = Evidence.objects.get()
    path = stored_path(settings, item)
    assert path.exists() and "notes" not in path.name and path.suffix == ".enc"
    assert b"PLAINTEXT-MARKER" not in path.read_bytes()


def test_download_round_trip_and_safe_headers(client, world):
    content = b"round trip content"
    item = seed(world, content=content)
    assert item.sha256 == hashlib.sha256(content).hexdigest() and item.size == len(content)
    client.force_login(world.client_a)
    resp = download(client, world.case_a, item)
    assert b"".join(resp.streaming_content) == content
    assert resp["Content-Disposition"].startswith("attachment")
    assert resp["Content-Type"].startswith("application/octet-stream")
    assert resp["X-Content-Type-Options"] == "nosniff"
    assert "sandbox" in resp["Content-Security-Policy"]
    assert "no-store" in resp["Cache-Control"]


def test_tampered_file_is_refused_and_audited(client, world, settings):
    item = seed(world)
    path = stored_path(settings, item)
    raw = bytearray(path.read_bytes())
    raw[40] = ord("A") if raw[40] != ord("A") else ord("B")  # flip one byte of the ciphertext
    path.write_bytes(bytes(raw))
    client.force_login(world.client_a)
    resp = download(client, world.case_a, item)
    assert resp.status_code == 500
    body = resp.content.decode()
    assert "Traceback" not in body and str(path) not in body
    assert AuditEvent.objects.filter(action=Action.EVIDENCE_INTEGRITY_FAILURE).exists()


def test_missing_file_is_refused_and_audited(client, world, settings):
    item = seed(world)
    stored_path(settings, item).unlink()
    client.force_login(world.client_a)
    assert download(client, world.case_a, item).status_code == 500
    assert AuditEvent.objects.get(action=Action.EVIDENCE_INTEGRITY_FAILURE).detail["reason"] == "missing"


# ---------- request-level controls ----------
def test_csrf_is_enforced_on_upload(world):
    strict = Client(enforce_csrf_checks=True)
    strict.force_login(world.analyst1)
    assert upload(strict, world.case_a).status_code == 403
    assert not Evidence.objects.exists()


def test_upload_endpoint_rejects_get(client, world):
    client.force_login(world.manager)
    assert client.get(reverse("evidence-upload", args=[world.case_a.pk])).status_code == 405


# ---------- auditing ----------
def test_audit_log_never_contains_filename_or_content(client, world):
    client.force_login(world.analyst1)
    upload(client, world.case_a, "SECRET-FILENAME-XYZ.txt", b"SECRET-CONTENT-ABC")
    download(client, world.case_a, Evidence.objects.get())
    actions = set(AuditEvent.objects.values_list("action", flat=True))
    assert {Action.EVIDENCE_UPLOADED, Action.EVIDENCE_DOWNLOADED} <= actions
    dump = json.dumps(list(AuditEvent.objects.values()), default=str)
    assert "SECRET-FILENAME-XYZ" not in dump and "SECRET-CONTENT-ABC" not in dump


# ---------- structural ----------
def test_views_do_not_query_evidence_directly():
    source = (Path(__file__).resolve().parent.parent / "cases" / "views.py").read_text()
    assert "Evidence.objects" not in source


def test_default_evidence_root_is_not_web_served():
    from config import settings as s
    root = Path(s.EVIDENCE_ROOT).resolve()
    for served in (Path(s.STATIC_ROOT).resolve(), (Path(s.BASE_DIR) / "templates").resolve()):
        assert served != root and served not in root.parents
