"""Retention policy configuration, automated TTL cleanup sweep, and deletion receipts."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import DeletionReceipt, RetentionPolicy
from app.schemas.contracts import (
    DeletionReceiptItem,
    RetentionPolicyItem,
    RetentionPolicyUpdateRequest,
    RetentionRunRequest,
    RetentionRunResponse,
)
from app.security.auth import StaffPrincipal, StaffRole
from app.security.deps import get_db_session, require_roles

router = APIRouter(prefix="/retention", tags=["Retention & Deletion"])


@router.get("/policies", response_model=list[RetentionPolicyItem])
async def list_policies(
    _principal: StaffPrincipal = Depends(require_roles(StaffRole.ADMIN, StaffRole.AUDITOR, StaffRole.OPS)),
    session: AsyncSession = Depends(get_db_session),
) -> list[RetentionPolicyItem]:
    rows = (await session.execute(select(RetentionPolicy).order_by(RetentionPolicy.category))).scalars().all()
    return [
        RetentionPolicyItem(
            category=r.category,
            retention_hours=r.retention_hours,
            action=r.action,
            description=r.description,
            updated_by=r.updated_by,
            updated_at=r.updated_at,
        )
        for r in rows
    ]


@router.put("/policies/{category}", response_model=RetentionPolicyItem)
async def update_policy(
    category: str,
    body: RetentionPolicyUpdateRequest,
    request: Request,
    principal: StaffPrincipal = Depends(require_roles(StaffRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> RetentionPolicyItem:
    row = await request.app.state.retention_service.update_policy(
        session,
        category=category,
        retention_hours=body.retention_hours,
        action=body.action,
        description=body.description,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
    )
    await session.commit()
    return RetentionPolicyItem(
        category=row.category,
        retention_hours=row.retention_hours,
        action=row.action,
        description=row.description,
        updated_by=row.updated_by,
        updated_at=row.updated_at,
    )


@router.post("/run", response_model=RetentionRunResponse)
async def run_retention_sweep(
    body: RetentionRunRequest,
    request: Request,
    principal: StaffPrincipal = Depends(require_roles(StaffRole.ADMIN, StaffRole.OPS)),
    session: AsyncSession = Depends(get_db_session),
) -> RetentionRunResponse:
    """Execute retention purge/anonymization sweep (accepts optional `as_of` timestamp for deterministic verification)."""
    result = await request.app.state.retention_service.run_sweep(
        session,
        executed_by=principal.user_id,
        actor_role=principal.role.value,
        as_of=body.as_of,
    )
    await session.commit()
    return RetentionRunResponse(**result)


@router.get("/receipts", response_model=list[DeletionReceiptItem])
async def list_deletion_receipts(
    _principal: StaffPrincipal = Depends(require_roles(StaffRole.ADMIN, StaffRole.AUDITOR, StaffRole.OPS)),
    session: AsyncSession = Depends(get_db_session),
) -> list[DeletionReceiptItem]:
    rows = (
        await session.execute(select(DeletionReceipt).order_by(desc(DeletionReceipt.executed_at)).limit(200))
    ).scalars().all()
    return [
        DeletionReceiptItem(
            id=r.id,
            target_type=r.target_type,
            target_id=r.target_id,
            trigger=r.trigger,
            shredded_tokens_count=r.shredded_tokens_count,
            deleted_messages_count=r.deleted_messages_count,
            executed_by=r.executed_by,
            audit_seq=r.audit_seq,
            executed_at=r.executed_at,
        )
        for r in rows
    ]
