"""Optional Pilot 3 admission evidence. Never infer acceptance from an empty result."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from typing import Literal


def classify(rows, kind: Literal["text", "wav"], body: bytes) -> Literal["accepted", "conflict", "unknown"]:
    if len(rows) != 1 or not body:
        return "unknown"
    payload = rows[0].payload
    if not isinstance(payload, dict):
        return "unknown"
    envelope = payload.get("native_text_v1")
    if not isinstance(envelope, dict) or "ingress_sha256" in envelope:
        return "unknown"  # Hook rewrites require evidence of the original, not the replacement.
    media = envelope.get("media", [])
    if kind == "text":
        text = payload.get("text")
        matches = (not media and envelope.get("message_type", "text") == "text"
                   and isinstance(text, str) and text.encode("utf-8") == body)
    elif kind == "wav":
        matches = (envelope.get("message_type") == "voice" and payload.get("text") == ""
                   and isinstance(media, list) and len(media) == 1 and isinstance(media[0], dict)
                   and media[0].get("size") == len(body)
                   and media[0].get("sha256") == hashlib.sha256(body).hexdigest())
    else:
        return "unknown"
    return "accepted" if matches else "conflict"


Verdict = Literal["accepted", "conflict", "unknown", "blocked", "retry"]


@dataclass(frozen=True)
class Claim:
    route: str
    id: str
    kind: str
    size: int
    sha256: str
    long_voice: int = 0

    @property
    def request_id(self):
        return f"outbox1:{self.route}:{self.id}"


def route_for(adapter, session) -> str:
    """Bind to the authenticated enrollment, logical chat and selected profile, never a WS id."""
    if os.getenv("GADGET_OUTBOX") != "1" or not session.paired or not session.current():
        return ""
    try:
        from gateway.platforms.webhook_ingress import producer_scope, admit_producer  # noqa: F401
        if (not getattr(adapter._message_handler.__self__, "session_authority", None)
                or adapter._verdict(session) is not True or adapter.interprets(session)
                or adapter._routed(session)):
            return ""
        store = adapter._store
        rec = store.devices()[session.device_id]
        key = store.key_for(session.device_id)
        if not key or rec["pending"]:
            return ""
        material = json.dumps(["gadget/outbox/1", rec["enrolled_at"], session.device_id,
                               getattr(adapter, "_owner_profile", None), session.profile]).encode()
        return hmac.digest(key, material, "sha256").hex()[:32]
    except (AttributeError, ImportError, KeyError, TypeError, OSError):
        return ""


def authorized(adapter, session, claim):
    return bool(claim.route and session.outbox_route == claim.route == route_for(adapter, session))


def _evidence(authority, principal, claim, directory=None):
    from gateway.platforms.api_server_store import authority_store
    from gateway.session_ingress_media import restore_native_media
    rows = authority_store(authority).admissions.match(
        principal_id=principal, request_id=claim.request_id, include_retired=True)
    if not rows:
        return None
    if len(rows) != 1:
        return "unknown"
    row = rows[0]
    payload = row.payload
    envelope = payload.get("native_text_v1", {}) if isinstance(payload, dict) else {}
    if not envelope or "ingress_sha256" in envelope:
        return "unknown"
    if claim.kind == "text":
        text = payload.get("text")
        if not isinstance(text, str) or not text:
            return "conflict"
        data = text.encode()
        if classify(rows, "text", data) != "accepted":
            return "conflict"
        return "accepted" if (len(data), hashlib.sha256(data).hexdigest()) == (claim.size, claim.sha256) else "conflict"
    expected = (claim.size + 44, claim.sha256)
    if claim.long_voice:
        from .long_voice import evidence
        expected = evidence(directory, claim)
        if not expected:
            return "unknown"
    media = envelope.get("media") or []
    if (len(media) != 1 or envelope.get("message_type") != "voice" or payload.get("text") != ""
            or (media[0]["size"], media[0]["sha256"]) != expected):
        return "conflict"
    if row.status != "terminal":
        restore_native_media(media)
    return "accepted"


async def _check(session, claim):
    from gateway.platforms.webhook_ingress import producer_scope, _principal
    from gateway.session_envelope import prepare_native, restore_native_source
    adapter = session.hub.delegate
    if not authorized(adapter, session, claim):
        return "blocked"
    # Run the same profile, provenance and authorization checks before even a read.
    probe = adapter._event(session, claim.id, "status")
    probe.message_id = claim.request_id
    async with producer_scope(adapter, probe) as authority:
        payload = await prepare_native(authority.runner, probe)
        principal = _principal(restore_native_source(payload))
        result = await asyncio.to_thread(_evidence, authority, principal, claim, adapter._store.path.parent)
    return result if authorized(adapter, session, claim) else "blocked"


async def lookup(session, claim: Claim) -> Verdict:
    try:
        return await _check(session, claim) or "unknown"
    except Exception:
        return "unknown"


async def admit(adapter, session, event, claim: Claim) -> Verdict:
    from gateway.platforms.webhook_ingress import admit_producer
    from persistence import AuthorityRefusal
    if not authorized(adapter, session, claim) or event.message_id != claim.request_id:
        return "blocked"
    try:
        receipt = await admit_producer(adapter, event)
    except AuthorityRefusal as exc:
        if exc.reason == "queue_full":
            return "retry"
        return "blocked"
    if receipt is None:
        return "unknown"
    return await lookup(session, claim)
