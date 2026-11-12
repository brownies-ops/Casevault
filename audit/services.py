import hashlib
import ipaddress
import json
from collections import namedtuple
from datetime import timezone as dt_timezone

from django.db import transaction
from django.utils import timezone

from .models import AuditEvent

GENESIS_HASH = "0" * 64
ChainStatus = namedtuple("ChainStatus", "ok broken_at count head")


def client_ip(request):
    """REMOTE_ADDR only. Behind a reverse proxy this needs trusted-proxy handling (deployment stage)."""
    if request is None:
        return None
    raw = request.META.get("REMOTE_ADDR")
    try:
        return ipaddress.ip_address(raw).compressed if raw else None
    except ValueError:
        return None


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


def record(action, *, request=None, actor=None, target=None, detail=None):
    """Append one event. Fails closed: if the audit write fails, the caller's operation fails."""
    if actor is not None and not getattr(actor, "is_authenticated", False):
        actor = None
    with transaction.atomic():
        # Lock the newest row so concurrent writers serialise and the chain cannot fork.
        last = AuditEvent.objects.select_for_update().order_by("-id").first()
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
