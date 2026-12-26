"""Transactional Outbox + HMAC-SHA256 signed Webhook dispatcher per Shared Interface Contract v1."""

from __future__ import annotations

import datetime
import json
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.db.models import OutboxEvent, WebhookSubscription
from app.security.crypto import sign_webhook_payload

CONTRACT_EVENTS = (
    "candidate.created",
    "candidate.updated",
    "candidate.completed",
    "booking.created",
    "booking.cancelled",
    "handoff.requested",
    "consent.withdrawn",
    "dsar.completed",
    "security.anomaly_detected",
)


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


class OutboxService:
    """Enqueues signed contract events transactionally and dispatches them to subscribers."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    async def enqueue(
        self,
        session: AsyncSession,
        *,
        event_type: str,
        payload: dict[str, Any],
    ) -> OutboxEvent:
        ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
        envelope = {
            "event_type": event_type,
            "timestamp": ts,
            "data": payload,
        }
        body = json.dumps(envelope, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        sig = sign_webhook_payload(self.settings.webhook_signing_secret, ts, body.encode("utf-8"))
        ev = OutboxEvent(
            event_type=event_type,
            payload_json=body,
            signature_hex=sig,
            status="pending",
        )
        session.add(ev)
        await session.flush()
        return ev

    async def dispatch_pending(
        self,
        session: AsyncSession,
        *,
        http_client: httpx.AsyncClient | None = None,
    ) -> dict[str, int]:
        pending = (
            await session.execute(select(OutboxEvent).where(OutboxEvent.status == "pending").order_by(OutboxEvent.created_at))
        ).scalars().all()
        subs = (
            await session.execute(select(WebhookSubscription).where(WebhookSubscription.active.is_(True)))
        ).scalars().all()

        delivered = 0
        failed = 0
        skipped = 0

        close_client = http_client is None
        client = http_client or httpx.AsyncClient(timeout=5.0)
        try:
            for ev in pending:
                matching = [
                    s
                    for s in subs
                    if "*" in s.events_csv.split(",") or ev.event_type in s.events_csv.split(",")
                ]
                if not matching:
                    skipped += 1
                    continue

                envelope = json.loads(ev.payload_json)
                ts = envelope.get("timestamp", datetime.datetime.now(datetime.timezone.utc).isoformat())
                all_ok = True
                for sub in matching:
                    secret = sub.secret_override or self.settings.webhook_signing_secret
                    sig = sign_webhook_payload(secret, ts, ev.payload_json.encode("utf-8"))
                    headers = {
                        "Content-Type": "application/json",
                        "X-Webhook-Id": ev.id,
                        "X-Webhook-Event": ev.event_type,
                        "X-Webhook-Timestamp": ts,
                        "X-Webhook-Signature": f"sha256={sig}",
                    }
                    try:
                        resp = await client.post(sub.target_url, content=ev.payload_json.encode("utf-8"), headers=headers)
                        if resp.status_code >= 400:
                            all_ok = False
                            ev.last_error = f"HTTP {resp.status_code} from {sub.target_url}"
                    except Exception as exc:
                        all_ok = False
                        ev.last_error = str(exc)[:450]

                ev.attempts += 1
                if all_ok:
                    ev.status = "delivered"
                    ev.delivered_at = _utcnow()
                    delivered += 1
                else:
                    if ev.attempts >= 5:
                        ev.status = "failed"
                    failed += 1
        finally:
            if close_client:
                await client.aclose()

        return {"delivered": delivered, "failed": failed, "skipped_no_subscriber": skipped}
