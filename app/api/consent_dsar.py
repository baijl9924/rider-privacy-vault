"""Consent management (version/timestamp/channel + instant withdrawal deletion) and PIPL DSAR API."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Candidate, ConsentRecord, DSARRequest
from app.schemas.contracts import (
    ConsentRecordItem,
    ConsentRecordRequest,
    ConsentWithdrawRequest,
    DSARCreateRequest,
    DSARItem,
)
from app.security.auth import AppError, CandidatePrincipal, StaffPrincipal, StaffRole
from app.security.deps import (
    enforce_data_scope,
    get_db_session,
    require_staff_or_candidate,
)
from app.services.consent_dsar_service import compute_sla_status

router = APIRouter(tags=["Consent & DSAR"])


def _serialize_dsar(req: DSARRequest) -> DSARItem:
    sla_status, rem_hours = compute_sla_status(req)
    return DSARItem(
        id=req.id,
        candidate_id=req.candidate_id,
        request_type=req.request_type,
        channel=req.channel,
        status=req.status,
        due_at=req.due_at,
        sla_status=sla_status,
        remaining_hours=rem_hours,
        completed_at=req.completed_at,
        handled_by=req.handled_by,
        result=json.loads(req.result_json) if req.result_json else None,
        created_at=req.created_at,
    )


def _check_candidate_or_staff_access(
    principal: StaffPrincipal | CandidatePrincipal,
    target_candidate_id: str,
) -> tuple[str, str]:
    if isinstance(principal, CandidatePrincipal):
        if principal.candidate_id != target_candidate_id:
            raise AppError(403, "FORBIDDEN_CANDIDATE_SCOPE", "Candidate session may only access their own records.")
        return principal.candidate_id, "candidate"
    return principal.user_id, principal.role.value


@router.post("/consents", response_model=ConsentRecordItem)
async def record_consent(
    body: ConsentRecordRequest,
    request: Request,
    principal: StaffPrincipal | CandidatePrincipal = Depends(require_staff_or_candidate),
    session: AsyncSession = Depends(get_db_session),
) -> ConsentRecordItem:
    actor_id, actor_role = _check_candidate_or_staff_access(principal, body.candidate_id)
    if isinstance(principal, StaffPrincipal) and principal.role == StaffRole.AUDITOR:
        raise AppError(403, "FORBIDDEN_ROLE", "Auditor role is read-only.")
    rec = await request.app.state.consent_dsar_service.grant_consent(
        session,
        candidate_id=body.candidate_id,
        consent_version=body.consent_version,
        channel=body.channel,
        purpose=body.purpose,
        client_ip=body.client_ip,
        actor_id=actor_id,
        actor_role=actor_role,
    )
    await session.commit()
    return ConsentRecordItem(
        id=rec.id,
        candidate_id=rec.candidate_id,
        consent_version=rec.consent_version,
        channel=rec.channel,
        purpose=rec.purpose,
        status=rec.status,
        consented_at=rec.consented_at,
        withdrawn_at=rec.withdrawn_at,
    )


@router.get("/consents/{candidate_id}", response_model=list[ConsentRecordItem])
async def list_consents(
    candidate_id: str,
    request: Request,
    principal: StaffPrincipal | CandidatePrincipal = Depends(require_staff_or_candidate),
    session: AsyncSession = Depends(get_db_session),
) -> list[ConsentRecordItem]:
    _check_candidate_or_staff_access(principal, candidate_id)
    if isinstance(principal, StaffPrincipal):
        cand = (await session.execute(select(Candidate).where(Candidate.id == candidate_id))).scalar_one_or_none()
        if cand:
            await enforce_data_scope(
                request,
                session,
                principal,
                city_id=cand.city_id,
                station_id=cand.station_id,
                resource_type="consent",
                resource_id=candidate_id,
                action="view",
            )
    rows = (
        await session.execute(
            select(ConsentRecord).where(ConsentRecord.candidate_id == candidate_id).order_by(desc(ConsentRecord.consented_at))
        )
    ).scalars().all()
    return [
        ConsentRecordItem(
            id=r.id,
            candidate_id=r.candidate_id,
            consent_version=r.consent_version,
            channel=r.channel,
            purpose=r.purpose,
            status=r.status,
            consented_at=r.consented_at,
            withdrawn_at=r.withdrawn_at,
        )
        for r in rows
    ]


@router.post("/consents/withdraw")
async def withdraw_consent(
    body: ConsentWithdrawRequest,
    request: Request,
    principal: StaffPrincipal | CandidatePrincipal = Depends(require_staff_or_candidate),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    """Revoke consent and IMMEDIATELY shred PII vault tokens + anonymize candidate + log DeletionReceipt."""
    actor_id, actor_role = _check_candidate_or_staff_access(principal, body.candidate_id)
    if isinstance(principal, StaffPrincipal) and principal.role not in (StaffRole.ADMIN, StaffRole.OPS):
        raise AppError(403, "FORBIDDEN_ROLE", "Only candidate self-service, Ops, or Admin may execute consent withdrawal.")
    result = await request.app.state.consent_dsar_service.withdraw_consent(
        session,
        candidate_id=body.candidate_id,
        reason=body.reason,
        actor_id=actor_id,
        actor_role=actor_role,
    )
    await session.commit()
    return result


@router.post("/dsar", response_model=DSARItem)
async def submit_dsar(
    body: DSARCreateRequest,
    request: Request,
    principal: StaffPrincipal | CandidatePrincipal = Depends(require_staff_or_candidate),
    session: AsyncSession = Depends(get_db_session),
) -> DSARItem:
    """Submit a PIPL Data Subject Access Request (view / rectify / delete / export_copy) with SLA tracking."""
    actor_id, actor_role = _check_candidate_or_staff_access(principal, body.candidate_id)
    if isinstance(principal, StaffPrincipal) and principal.role == StaffRole.AUDITOR:
        raise AppError(403, "FORBIDDEN_ROLE", "Auditor role cannot submit DSAR modifications.")
    req = await request.app.state.consent_dsar_service.create_dsar(
        session,
        candidate_id=body.candidate_id,
        request_type=body.request_type,
        channel=body.channel,
        payload=body.payload,
        actor_id=actor_id,
        actor_role=actor_role,
    )
    await session.commit()
    return _serialize_dsar(req)


@router.get("/dsar", response_model=list[DSARItem])
async def list_dsar(
    principal: StaffPrincipal | CandidatePrincipal = Depends(require_staff_or_candidate),
    session: AsyncSession = Depends(get_db_session),
) -> list[DSARItem]:
    stmt = select(DSARRequest).order_by(desc(DSARRequest.created_at))
    if isinstance(principal, CandidatePrincipal):
        stmt = stmt.where(DSARRequest.candidate_id == principal.candidate_id)
    rows = (await session.execute(stmt.limit(200))).scalars().all()
    return [_serialize_dsar(r) for r in rows]


@router.get("/dsar/{request_id}", response_model=DSARItem)
async def get_dsar(
    request_id: str,
    principal: StaffPrincipal | CandidatePrincipal = Depends(require_staff_or_candidate),
    session: AsyncSession = Depends(get_db_session),
) -> DSARItem:
    req = (await session.execute(select(DSARRequest).where(DSARRequest.id == request_id))).scalar_one_or_none()
    if req is None:
        raise AppError(404, "DSAR_NOT_FOUND", f"DSAR '{request_id}' not found.")
    _check_candidate_or_staff_access(principal, req.candidate_id)
    return _serialize_dsar(req)


@router.post("/dsar/{request_id}/process", response_model=DSARItem)
async def process_dsar(
    request_id: str,
    request: Request,
    principal: StaffPrincipal | CandidatePrincipal = Depends(require_staff_or_candidate),
    session: AsyncSession = Depends(get_db_session),
) -> DSARItem:
    """Execute a DSAR ticket (view / rectify / delete / export_copy)."""
    req = (await session.execute(select(DSARRequest).where(DSARRequest.id == request_id))).scalar_one_or_none()
    if req is None:
        raise AppError(404, "DSAR_NOT_FOUND", f"DSAR '{request_id}' not found.")

    if isinstance(principal, CandidatePrincipal):
        if principal.candidate_id != req.candidate_id:
            raise AppError(403, "FORBIDDEN_CANDIDATE_SCOPE", "Cannot process another candidate's DSAR.")
        actor_id, actor_role = principal.candidate_id, "candidate"
        include_plaintext = True
    else:
        if principal.role not in (StaffRole.ADMIN, StaffRole.OPS):
            raise AppError(403, "FORBIDDEN_ROLE", "Only Ops, Admin, or verified Candidate may execute DSAR tickets.")
        actor_id, actor_role = principal.user_id, principal.role.value
        include_plaintext = principal.role == StaffRole.ADMIN

    processed = await request.app.state.consent_dsar_service.process_dsar(
        session,
        request_id=request_id,
        actor_id=actor_id,
        actor_role=actor_role,
        include_owner_plaintext=include_plaintext,
    )
    await session.commit()
    return _serialize_dsar(processed)
