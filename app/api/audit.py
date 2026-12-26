"""Audit ledger query, hash-chain integrity verification, and anomaly alert endpoints."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AuditLog, SecurityAlert
from app.schemas.contracts import (
    AuditLogItem,
    AuditVerifyIssue,
    AuditVerifyResponse,
    SecurityAlertItem,
)
from app.security.auth import AppError, StaffPrincipal, StaffRole
from app.security.deps import get_db_session, require_roles

router = APIRouter(prefix="/audit", tags=["Audit & Anomaly Alerts"])


@router.get("/logs", response_model=list[AuditLogItem])
async def list_audit_logs(
    action: str | None = Query(default=None),
    actor_id: str | None = Query(default=None),
    outcome: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
    _principal: StaffPrincipal = Depends(require_roles(StaffRole.AUDITOR, StaffRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> list[AuditLogItem]:
    """Query append-only audit logs (restricted to Auditor and Admin roles)."""
    stmt = select(AuditLog).order_by(desc(AuditLog.seq))
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if actor_id:
        stmt = stmt.where(AuditLog.actor_id == actor_id)
    if outcome:
        stmt = stmt.where(AuditLog.outcome == outcome)
    rows = (await session.execute(stmt.limit(limit))).scalars().all()
    return [
        AuditLogItem(
            seq=r.seq,
            event_id=r.event_id,
            timestamp=r.timestamp,
            actor_id=r.actor_id,
            actor_role=r.actor_role,
            action=r.action,
            resource_type=r.resource_type,
            resource_id=r.resource_id,
            city_id=r.city_id,
            station_id=r.station_id,
            outcome=r.outcome,
            reason=r.reason,
            details=json.loads(r.details_json or "{}"),
            prev_hash=r.prev_hash,
            entry_hash=r.entry_hash,
        )
        for r in rows
    ]


@router.get("/verify", response_model=AuditVerifyResponse)
async def verify_audit_chain(
    request: Request,
    _principal: StaffPrincipal = Depends(require_roles(StaffRole.AUDITOR, StaffRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> AuditVerifyResponse:
    """Verify full SHA-256 hash-chain integrity and pinpoint exact tampered row(s) if any."""
    report = await request.app.state.audit_service.verify_chain(session)
    return AuditVerifyResponse(
        valid=report["valid"],
        checked_count=report["checked_count"],
        last_seq=report["last_seq"],
        issues=[AuditVerifyIssue(**i) for i in report["issues"]],
    )


@router.get("/alerts", response_model=list[SecurityAlertItem])
async def list_alerts(
    _principal: StaffPrincipal = Depends(require_roles(StaffRole.AUDITOR, StaffRole.ADMIN, StaffRole.OPS)),
    session: AsyncSession = Depends(get_db_session),
) -> list[SecurityAlertItem]:
    rows = (
        await session.execute(select(SecurityAlert).order_by(desc(SecurityAlert.created_at)).limit(200))
    ).scalars().all()
    return [
        SecurityAlertItem(
            id=a.id,
            alert_type=a.alert_type,
            severity=a.severity,
            actor_id=a.actor_id,
            actor_role=a.actor_role,
            window_seconds=a.window_seconds,
            event_count=a.event_count,
            threshold=a.threshold,
            summary=a.summary,
            acknowledged=a.acknowledged,
            acknowledged_by=a.acknowledged_by,
            created_at=a.created_at,
        )
        for a in rows
    ]


@router.post("/alerts/{alert_id}/ack", response_model=SecurityAlertItem)
async def ack_alert(
    alert_id: str,
    request: Request,
    principal: StaffPrincipal = Depends(require_roles(StaffRole.AUDITOR, StaffRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> SecurityAlertItem:
    alert = (await session.execute(select(SecurityAlert).where(SecurityAlert.id == alert_id))).scalar_one_or_none()
    if alert is None:
        raise AppError(404, "ALERT_NOT_FOUND", f"Security alert '{alert_id}' not found.")
    alert.acknowledged = True
    alert.acknowledged_by = principal.user_id
    await request.app.state.audit_service.record(
        session,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="modify",
        resource_type="security_alert",
        resource_id=alert.id,
        outcome="allowed",
        reason="acknowledge_security_alert",
    )
    await session.commit()
    return SecurityAlertItem(
        id=alert.id,
        alert_type=alert.alert_type,
        severity=alert.severity,
        actor_id=alert.actor_id,
        actor_role=alert.actor_role,
        window_seconds=alert.window_seconds,
        event_count=alert.event_count,
        threshold=alert.threshold,
        summary=alert.summary,
        acknowledged=alert.acknowledged,
        acknowledged_by=alert.acknowledged_by,
        created_at=alert.created_at,
    )
