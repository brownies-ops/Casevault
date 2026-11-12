"""
Evidence handling: validation, encrypted storage, verified retrieval, abuse limits.
Files are encrypted with Fernet (authenticated encryption from the `cryptography`
library; no custom crypto). Keys come from the environment; MultiFernet allows rotation.
"""
import hashlib
import os
from collections import namedtuple
from datetime import timedelta
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from audit.actions import Action
from audit.models import AuditEvent

from .upload_rules import ALLOWED_TYPES, clean_filename, content_matches_extension, extension_of

Validated = namedtuple("Validated", "data safe_name content_type sha256")


class EvidenceRejected(Exception):
    def __init__(self, code, user_message, **detail):
        super().__init__(code)
        self.code, self.user_message, self.detail = code, user_message, detail


class EvidenceIntegrityError(Exception):
    """Stored file is missing, tampered with, or does not match its recorded hash."""


def _fernet():
    return MultiFernet([Fernet(k) for k in settings.EVIDENCE_ENCRYPTION_KEYS])


def _path(item):
    # Derived from server-generated UUIDs only: no user input ever reaches a path.
    return Path(settings.EVIDENCE_ROOT) / str(item.case_id) / f"{item.pk}.enc"


def too_many_attempts(user):
    cfg = settings.UPLOAD_RATE
    since = timezone.now() - timedelta(seconds=cfg["WINDOW_SECONDS"])
    attempts = AuditEvent.objects.filter(
        actor_id=user.pk, action__in=[Action.EVIDENCE_UPLOADED, Action.EVIDENCE_REJECTED], timestamp__gte=since
    ).count()
    return attempts >= cfg["MAX_ATTEMPTS"]


def validate_upload(uploaded, case):
    """Raise EvidenceRejected unless the file passes every check. Client-supplied Content-Type is ignored."""
    if case.evidence_items.count() >= settings.EVIDENCE_MAX_FILES_PER_CASE:
        raise EvidenceRejected("case_limit", "This case has reached its evidence file limit.")
    safe_name = clean_filename(uploaded.name)
    ext = extension_of(safe_name)
    if ext not in ALLOWED_TYPES:
        raise EvidenceRejected("type_not_allowed",
                               "File type not allowed. Permitted: " + ", ".join(sorted(ALLOWED_TYPES)) + ".",
                               ext=ext[:10])
    limit = settings.EVIDENCE_MAX_BYTES
    if uploaded.size > limit:
        raise EvidenceRejected("too_large", f"File too large (maximum {limit // (1024 * 1024)} MB).", size=uploaded.size)
    data = uploaded.read(limit + 1)  # bounded read: never trust the declared size alone
    if len(data) > limit:
        raise EvidenceRejected("too_large", "File too large.", size=len(data))
    if not data:
        raise EvidenceRejected("empty", "The file is empty.")
    if not content_matches_extension(ext, data):
        raise EvidenceRejected("content_mismatch", "The file content does not match its file type.", ext=ext[:10])
    return Validated(data, safe_name, ALLOWED_TYPES[ext], hashlib.sha256(data).hexdigest())


def save_evidence(case, user, validated):
    with transaction.atomic():  # a failed disk write rolls the database row back
        item = case.evidence_items.create(
            uploaded_by=user, original_name=validated.safe_name, content_type=validated.content_type,
            size=len(validated.data), sha256=validated.sha256,
        )
        path = _path(item)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(_fernet().encrypt(validated.data))
        try:
            os.chmod(tmp, 0o600)  # best effort (no-op semantics on Windows)
        except OSError:
            pass
        os.replace(tmp, path)  # atomic: never a half-written evidence file
    return item


def load_evidence(item):
    """Decrypt and verify. Fernet authenticates the ciphertext; we also check the recorded SHA-256."""
    try:
        token = _path(item).read_bytes()
    except OSError:
        raise EvidenceIntegrityError("missing")
    try:
        data = _fernet().decrypt(token)
    except InvalidToken:
        raise EvidenceIntegrityError("authentication_failed")
    if hashlib.sha256(data).hexdigest() != item.sha256:
        raise EvidenceIntegrityError("hash_mismatch")
    return data
