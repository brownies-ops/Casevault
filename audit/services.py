import hashlib
import ipaddress
import json
from collections import namedtuple
from datetime import timezone as dt_timezone

from django.conf import settings
from django.db import connection, transaction
from django.utils import timezone

from .models import AuditEvent

GENESIS_HASH = "0" * 64
ChainStatus = namedtuple("ChainStatus", "ok broken_at count head")


def _valid_ip(raw):
    try:
        return ipaddress.ip_address(raw) if raw else None
    except ValueError:
        return None


def client_ip(request):
    """
    The caller's address. REMOTE_ADDR is the TCP peer. Only when that peer is a configured trusted proxy
    (settings.TRUSTED_PROXY_CIDRS) is the X-Real-IP header it sets believed. From any other peer the
    header is ignored, because anyone can send it. Malformed values are never logged.
    """
    if request is None:
        return None
    peer = _valid_ip(request.META.get("REMOTE_ADDR"))
    if peer is None:
        return None
    if any(peer in network for network in getattr(settings, "TRUSTED_PROXY_CIDRS", [])):
        forwarded = _valid_ip(request.META.get("HTTP_X_REAL_IP"))
        if forwarded is not None:
            return forwarded.compressed
    return peer.compressed


def compute_hash(event):
    payload = json.dumps({
        "ts": event.timestamp.astimezone(dt_timezone.utc).isoformat(),
        "actor_id": event.actor_id,
        "actor_username": event.actor_username,
        "action": event.action,
        "target_type": event.target_type,
        "target_id": event.target_id,
        "ip": event.ip_address,
        "detail": event.detail,
    }, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((event.prev_hash + payload).encode()).hexdigest()


# Arbitrary constant naming the audit-chain lock (PostgreSQL advisory locks are keyed by integer).
AUDIT_APPEND_LOCK_KEY = 7204001


def _serialise_appends():
    """
    Make concurrent appenders queue up so the hash chain cannot fork. On PostgreSQL this takes a
    transaction-scoped advisory lock. It is used instead of SELECT ... FOR UPDATE because PostgreSQL requires
    UPDATE privilege for FOR UPDATE, and the application role is deliberately denied UPDATE on the audit table
    (audit/grants.py). SQLite (development and tests) serialises writers itself.
    """
    if connection.vendor == "postgresql":
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(%s)", [AUDIT_APPEND_LOCK_KEY])


def record(action, *, request=None, actor=None, target=None, detail=None):
    """Append one event. Fails closed: if the audit write fails, the caller's operation fails."""
    if actor is not None and not getattr(actor, "is_authenticated", False):
        actor = None
    with transaction.atomic():
        _serialise_appends()
        last = AuditEvent.objects.order_by("-id").first()
        event = AuditEvent(
            timestamp=timezone.now(),
            actor_id=getattr(actor, "pk", None),
            actor_username=actor.get_username() if actor is not None else "",
            action=action,
            target_type=target.__class__.__name__.lower() if target is not None else "",
            target_id=str(target.pk) if target is not None else "",
            ip_address=client_ip(request),
            detail=detail or {},
            prev_hash=last.hash if last else GENESIS_HASH,
        )
        event.hash = compute_hash(event)
        event.save()
    return event


def verify_chain():
    """Recompute every hash in order. Detects edits and mid-chain deletions."""
    prev, count = GENESIS_HASH, 0
    for event in AuditEvent.objects.order_by("id").iterator():
        if event.prev_hash != prev or event.hash != compute_hash(event):
            return ChainStatus(False, event.id, count, prev)
        prev, count = event.hash, count + 1
    return ChainStatus(True, None, count, prev)
