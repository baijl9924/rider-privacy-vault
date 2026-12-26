"""Two-step approval workflow for viewing plaintext PII or executing bulk exports."""

from __future__ import annotations

import datetime

from fastapi import APIRouter, Depends, Request
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import ApprovalRequest
from app.schemas.contracts import ApprovalCreateRequest, ApprovalDecisionRequest, ApprovalResponse
from app.security.auth import AppError, StaffPrincipal, StaffRole
from app.security.deps import enforce_data_scope, get_db_session, require_roles, require_staff

router = APIRouter(prefix="/approvals", tags=["Approvals"])


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


def _to_resp(row: ApprovalRequest) -> ApprovalResponse:
    return ApprovalResponse(
        id=row.id,
        requester_id=row.requester_id,
        requester_role=row.requester_role,
        action_type=row.action_type,
        target_resource=row.target_resource,
        reason=row.reason,
        city_id=row.city_id,
        station_id=row.station_id,
        status=row.status,
        approver_id=row.approver_id,
        approver_role=row.approver_role,
        decision_note=row.decision_note,
        decided_at=row.decided_at,
        expires_at=row.expires_at,
        created_at=row.created_at,
    )


@router.post("", response_model=ApprovalResponse)
async def create_approval(
    body: ApprovalCreateRequest,
    request: Request,
    principal: StaffPrincipal = Depends(
        require_roles(StaffRole.RECRUITER, StaffRole.STATION_MANAGER, StaffRole.OPS, StaffRole.ADMIN)
    ),
    session: AsyncSession = Depends(get_db_session),
) -> ApprovalResponse:
    """Request approval to detokenize a PII token or perform a bulk candidate export."""
    await enforce_data_scope(
        request,
        session,
        principal,
        city_id=body.city_id,
        station_id=body.station_id,
        resource_type="approval",
        resource_id=body.target_resource,
        action="modify",
    )
    now = _utcnow()
    row = ApprovalRequest(
        requester_id=principal.user_id,
        requester_role=principal.role.value,
        action_type=body.action_type,
        target_resource=body.target_resource,
        reason=body.reason.strip(),
        city_id=body.city_id,
        station_id=body.station_id,
        status="pending",
        expires_at=now + datetime.timedelta(minutes=body.ttl_minutes),
        created_at=now,
    )
    session.add(row)
    await session.flush()

    await request.app.state.audit_service.record(
        session,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="modify",
        resource_type="approval",
        resource_id=row.id,
        city_id=body.city_id,
        station_id=body.station_id,
        outcome="allowed",
        reason=body.reason.strip(),
        details={"action_type": body.action_type, "target_resource": body.target_resource},
    )
    await session.commit()
    return _to_resp(row)


@router.post("/{approval_id}/decide", response_model=ApprovalResponse)
async def decide_approval(
    approval_id: str,
    body: ApprovalDecisionRequest,
    request: Request,
    principal: StaffPrincipal = Depends(
        require_roles(StaffRole.STATION_MANAGER, StaffRole.OPS, StaffRole.ADMIN)
    ),
    session: AsyncSession = Depends(get_db_session),
) -> ApprovalResponse:
    """Approve or reject a pending request (enforces separation of duties & data scope)."""
    row = (
        await session.execute(select(ApprovalRequest).where(ApprovalRequest.id == approval_id))
    ).scalar_one_or_none()
    if row is None:
        raise AppError(404, "APPROVAL_NOT_FOUND", f"Approval '{approval_id}' not found.")

    await enforce_data_scope(
        request,
        session,
        principal,
        city_id=row.city_id,
        station_id=row.station_id,
        resource_type="approval",
        resource_id=row.id,
        action="modify",
    )

    # Separation of duties: requester cannot self-approve
    if row.requester_id == principal.user_id:
        await request.app.state.audit_service.record(
            session,
            actor_id=principal.user_id,
            actor_role=principal.role.value,
            action="modify",
            resource_type="approval",
            resource_id=row.id,
            city_id=row.city_id,
            station_id=row.station_id,
            outcome="denied",
            reason="self_approval_forbidden",
        )
        await session.commit()
        raise AppError(403, "SELF_APPROVAL_FORBIDDEN", "Requester cannot approve their own PII access request.")

    # Bulk exports require Ops or Admin approval (station managers only approve single-station detokenize)
    if row.action_type == "export" and principal.role == StaffRole.STATION_MANAGER:
        await request.app.state.audit_service.record(
            session,
            actor_id=principal.user_id,
            actor_role=principal.role.value,
            action="modify",
            resource_type="approval",
            resource_id=row.id,
            city_id=row.city_id,
            station_id=row.station_id,
            outcome="denied",
            reason="station_manager_cannot_approve_bulk_export",
        )
        await session.commit()
        raise AppError(403, "FORBIDDEN_ROLE", "Bulk export approvals require Ops or Admin role.")

    if row.status != "pending":
        raise AppError(409, "APPROVAL_ALREADY_DECIDED", f"Approval is already '{row.status}'.")

    now = _utcnow()
    row.status = body.decision
    row.approver_id = principal.user_id
    row.approver_role = principal.role.value
    row.decision_note = body.note
    row.decided_at = now

    await request.app.state.audit_service.record(
        session,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="modify",
        resource_type="approval",
        resource_id=row.id,
        city_id=row.city_id,
        station_id=row.station_id,
        outcome="allowed",
        reason=f"approval_{body.decision}",
        details={"requester_id": row.requester_id, "action_type": row.action_type},
    )
    await session.commit()
    return _to_resp(row)


@router.get("", response_model=list[ApprovalResponse])
async def list_approvals(
    principal: StaffPrincipal = Depends(require_staff),
    session: AsyncSession = Depends(get_db_session),
) -> list[ApprovalResponse]:
    rows = (
        await session.execute(select(ApprovalRequest).order_by(desc(ApprovalRequest.created_at)).limit(100))
    ).scalars().all()
    filtered = [r for r in rows if principal.can_access_scope(r.city_id, r.station_id)]
    return [_to_resp(r) for r in filtered]
