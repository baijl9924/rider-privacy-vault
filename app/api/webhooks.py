"""Transactional Outbox & HMAC-SHA256 Webhook subscription and dispatch endpoints."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import OutboxEvent, WebhookSubscription
from app.schemas.contracts import OutboxEventItem, WebhookSubscribeRequest
from app.security.auth import StaffPrincipal, StaffRole
from app.security.deps import get_db_session, require_roles

router = APIRouter(prefix="/webhooks", tags=["Outbox & Webhooks (Contract v1)"])


@router.post("/subscriptions")
async def create_subscription(
    body: WebhookSubscribeRequest,
    request: Request,
    principal: StaffPrincipal = Depends(require_roles(StaffRole.ADMIN, StaffRole.OPS)),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    existing = (
        await session.execute(select(WebhookSubscription).where(WebhookSubscription.target_url == body.target_url))
    ).scalar_one_or_none()
    if existing:
        existing.events_csv = ",".join(body.events)
        existing.secret_override = body.secret_override
        existing.active = True
        sub = existing
    else:
        sub = WebhookSubscription(
            target_url=body.target_url,
            events_csv=",".join(body.events),
            secret_override=body.secret_override,
            active=True,
        )
        session.add(sub)
        await session.flush()

    await request.app.state.audit_service.record(
        session,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="config_change",
        resource_type="webhook_subscription",
        resource_id=sub.id,
        outcome="allowed",
        reason="upsert_webhook_subscription",
        details={"target_url": body.target_url, "events": body.events},
    )
    await session.commit()
    return {"id": sub.id, "target_url": sub.target_url, "events": sub.events_csv.split(","), "active": sub.active}


@router.get("/outbox", response_model=list[OutboxEventItem])
async def list_outbox(
    _principal: StaffPrincipal = Depends(require_roles(StaffRole.ADMIN, StaffRole.AUDITOR, StaffRole.OPS)),
    session: AsyncSession = Depends(get_db_session),
) -> list[OutboxEventItem]:
    rows = (await session.execute(select(OutboxEvent).order_by(desc(OutboxEvent.created_at)).limit(100))).scalars().all()
    return [
        OutboxEventItem(
            id=r.id,
            event_type=r.event_type,
            payload=json.loads(r.payload_json),
            signature_hex=r.signature_hex,
            status=r.status,
            attempts=r.attempts,
            last_error=r.last_error,
            created_at=r.created_at,
            delivered_at=r.delivered_at,
        )
        for r in rows
    ]


@router.post("/dispatch")
async def dispatch_outbox(
    request: Request,
    _principal: StaffPrincipal = Depends(require_roles(StaffRole.ADMIN, StaffRole.OPS)),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, int]:
    res = await request.app.state.outbox_service.dispatch_pending(session)
    await session.commit()
    return res
