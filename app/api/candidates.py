"""Shared Contract v1 Candidate endpoints with strict city/station scoping and approval-gated export."""

from __future__ import annotations

import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import ApprovalRequest, Candidate, ConsentRecord, VaultRecord
from app.schemas.contracts import (
    CandidateCreateRequest,
    CandidateExportRequest,
    CandidateResponse,
)
from app.security.auth import AppError, StaffPrincipal, StaffRole
from app.security.deps import enforce_data_scope, get_db_session, require_roles, require_staff
from app.services.retention_service import is_minor_birth_ym

router = APIRouter(prefix="/candidates", tags=["Candidates (Contract v1)"])


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


async def _serialize_candidate(session: AsyncSession, cand: Candidate) -> CandidateResponse:
    name_masked = cand.name_token
    phone_masked = cand.phone_token
    if cand.name_token != "ANONYMIZED":
        nr = (await session.execute(select(VaultRecord).where(VaultRecord.token == cand.name_token))).scalar_one_or_none()
        if nr:
            name_masked = nr.masked_preview
    if cand.phone_token != "ANONYMIZED":
        pr = (await session.execute(select(VaultRecord).where(VaultRecord.token == cand.phone_token))).scalar_one_or_none()
        if pr:
            phone_masked = pr.masked_preview
    return CandidateResponse(
        id=cand.id,
        name_token=cand.name_token,
        phone_token=cand.phone_token,
        name_masked=name_masked,
        phone_masked=phone_masked,
        birth_ym=cand.birth_ym,
        area_text=cand.area_text,
        job_type=cand.job_type,
        has_ebike=cand.has_ebike,
        start_text=cand.start_text,
        experience_text=cand.experience_text,
        health_cert=cand.health_cert,
        source_channel=cand.source_channel,
        city_id=cand.city_id,
        station_id=cand.station_id,
        status=cand.status,
        is_minor=cand.is_minor,
        consent_version=cand.consent_version,
        consent_at=cand.consent_at,
        retention_until=cand.retention_until,
        anonymized_at=cand.anonymized_at,
        created_at=cand.created_at,
        updated_at=cand.updated_at,
    )


@router.post("", response_model=CandidateResponse)
async def create_candidate(
    body: CandidateCreateRequest,
    request: Request,
    principal: StaffPrincipal = Depends(
        require_roles(StaffRole.RECRUITER, StaffRole.STATION_MANAGER, StaffRole.OPS, StaffRole.ADMIN)
    ),
    session: AsyncSession = Depends(get_db_session),
) -> CandidateResponse:
    """Create a candidate per Shared Contract v1 (auto-tokenizes name/phone into PII vault & applies retention TTL)."""
    await enforce_data_scope(
        request,
        session,
        principal,
        city_id=body.city_id,
        station_id=body.station_id,
        resource_type="candidate",
        resource_id="new",
        action="modify",
    )

    now = _utcnow()
    minor = is_minor_birth_ym(body.birth_ym, as_of=now)
    ret_svc = request.app.state.retention_service
    if minor:
        ttl_hours = await ret_svc.get_policy_hours(session, "minor_pii", 24)
    else:
        ttl_hours = await ret_svc.get_policy_hours(session, "non_hired_candidate", 90 * 24)
    retention_until = None if (body.status == "hired" and not minor) else (now + datetime.timedelta(hours=ttl_hours))

    vault_svc = request.app.state.vault_service
    name_token = body.name_token
    phone_token = body.phone_token

    if not name_token:
        if not body.name:
            raise AppError(400, "MISSING_NAME", "Provide either 'name' or 'name_token'.")
        nrec = await vault_svc.tokenize(
            session,
            pii_type="name",
            value=body.name,
            actor_id=principal.user_id,
            actor_role=principal.role.value,
            city_id=body.city_id,
            station_id=body.station_id,
            is_minor=minor,
            retention_until=retention_until,
        )
        name_token = nrec.token

    if not phone_token:
        if not body.phone:
            raise AppError(400, "MISSING_PHONE", "Provide either 'phone' or 'phone_token'.")
        prec = await vault_svc.tokenize(
            session,
            pii_type="phone",
            value=body.phone,
            actor_id=principal.user_id,
            actor_role=principal.role.value,
            city_id=body.city_id,
            station_id=body.station_id,
            is_minor=minor,
            retention_until=retention_until,
        )
        phone_token = prec.token

    cand = Candidate(
        name_token=name_token,
        phone_token=phone_token,
        birth_ym=body.birth_ym,
        area_text=body.area_text,
        job_type=body.job_type,
        has_ebike=body.has_ebike,
        start_text=body.start_text,
        experience_text=body.experience_text,
        health_cert=body.health_cert,
        source_channel=body.source_channel,
        city_id=body.city_id,
        station_id=body.station_id,
        status=body.status,
        consent_version=body.consent_version,
        consent_at=now if body.consent_version else None,
        is_minor=minor,
        retention_until=retention_until,
        created_at=now,
        updated_at=now,
    )
    session.add(cand)
    await session.flush()

    # Back-link owner_candidate_id on newly created vault records
    for tok in (name_token, phone_token):
        vr = (await session.execute(select(VaultRecord).where(VaultRecord.token == tok))).scalar_one_or_none()
        if vr and vr.owner_candidate_id is None:
            vr.owner_candidate_id = cand.id

    if body.consent_version:
        session.add(
            ConsentRecord(
                candidate_id=cand.id,
                consent_version=body.consent_version,
                channel="qr_scan" if body.source_channel == "qr_scan" else "web",
                status="granted",
                consented_at=now,
            )
        )

    await request.app.state.audit_service.record(
        session,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="modify",
        resource_type="candidate",
        resource_id=cand.id,
        city_id=cand.city_id,
        station_id=cand.station_id,
        outcome="allowed",
        reason="create_candidate",
        details={"is_minor": minor, "status": cand.status},
    )

    await request.app.state.outbox_service.enqueue(
        session,
        event_type="candidate.created",
        payload={
            "candidate_id": cand.id,
            "name_token": cand.name_token,
            "phone_token": cand.phone_token,
            "city_id": cand.city_id,
            "station_id": cand.station_id,
            "status": cand.status,
            "is_minor": minor,
        },
    )

    await session.commit()
    return await _serialize_candidate(session, cand)


@router.get("", response_model=list[CandidateResponse])
async def list_candidates(
    request: Request,
    city_id: str | None = Query(default=None),
    station_id: str | None = Query(default=None),
    principal: StaffPrincipal = Depends(require_staff),
    session: AsyncSession = Depends(get_db_session),
) -> list[CandidateResponse]:
    """List candidates strictly filtered by the caller's city/station data scope (masked PII only)."""
    if city_id or station_id:
        await enforce_data_scope(
            request,
            session,
            principal,
            city_id=city_id,
            station_id=station_id,
            resource_type="candidate_list",
            resource_id=f"{city_id or '*'}:{station_id or '*'}",
            action="view",
        )

    stmt = select(Candidate).order_by(desc(Candidate.created_at))
    if city_id:
        stmt = stmt.where(Candidate.city_id == city_id)
    if station_id:
        stmt = stmt.where(Candidate.station_id == station_id)

    rows = (await session.execute(stmt.limit(200))).scalars().all()
    scoped = [c for c in rows if principal.can_access_scope(c.city_id, c.station_id)]
    return [await _serialize_candidate(session, c) for c in scoped]


@router.get("/{candidate_id}", response_model=CandidateResponse)
async def get_candidate(
    candidate_id: str,
    request: Request,
    principal: StaffPrincipal = Depends(require_staff),
    session: AsyncSession = Depends(get_db_session),
) -> CandidateResponse:
    cand = (await session.execute(select(Candidate).where(Candidate.id == candidate_id))).scalar_one_or_none()
    if cand is None:
        raise AppError(404, "CANDIDATE_NOT_FOUND", f"Candidate '{candidate_id}' not found.")

    await enforce_data_scope(
        request,
        session,
        principal,
        city_id=cand.city_id,
        station_id=cand.station_id,
        resource_type="candidate",
        resource_id=cand.id,
        action="view",
    )

    await request.app.state.audit_service.record(
        session,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="view",
        resource_type="candidate",
        resource_id=cand.id,
        city_id=cand.city_id,
        station_id=cand.station_id,
        outcome="allowed",
        reason="view_masked_candidate",
    )
    await session.commit()
    return await _serialize_candidate(session, cand)


@router.post("/export")
async def export_candidates(
    body: CandidateExportRequest,
    request: Request,
    principal: StaffPrincipal = Depends(
        require_roles(StaffRole.RECRUITER, StaffRole.STATION_MANAGER, StaffRole.OPS, StaffRole.ADMIN)
    ),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    """Approval-gated candidate export with mandatory reason, data-scope check, audit, and burst anomaly detection."""
    await enforce_data_scope(
        request,
        session,
        principal,
        city_id=body.city_id,
        station_id=body.station_id,
        resource_type="candidate_export",
        resource_id=f"{body.city_id}:{body.station_id or '*'}",
        action="export",
    )

    clean_reason = (body.reason or "").strip()
    if len(clean_reason) < 4:
        await request.app.state.audit_service.record(
            session,
            actor_id=principal.user_id,
            actor_role=principal.role.value,
            action="export",
            resource_type="candidate_export",
            resource_id=f"{body.city_id}:{body.station_id or '*'}",
            city_id=body.city_id,
            station_id=body.station_id,
            outcome="denied",
            reason="missing_export_reason",
        )
        await session.commit()
        raise AppError(400, "REASON_REQUIRED", "Bulk export requires a business reason (>=4 characters).")

    # Approval required for all roles except Admin (who still gets audited + anomaly checked)
    if principal.role != StaffRole.ADMIN:
        approval = None
        if body.approval_id:
            approval = (
                await session.execute(select(ApprovalRequest).where(ApprovalRequest.id == body.approval_id))
            ).scalar_one_or_none()
        now = _utcnow()
        valid = (
            approval is not None
            and approval.status == "approved"
            and approval.action_type == "export"
            and approval.requester_id == principal.user_id
            and approval.city_id == body.city_id
            and approval.expires_at >= now
        )
        if not valid:
            await request.app.state.audit_service.record(
                session,
                actor_id=principal.user_id,
                actor_role=principal.role.value,
                action="export",
                resource_type="candidate_export",
                resource_id=f"{body.city_id}:{body.station_id or '*'}",
                city_id=body.city_id,
                station_id=body.station_id,
                outcome="denied",
                reason=clean_reason,
                details={"deny_code": "APPROVAL_REQUIRED"},
            )
            await session.commit()
            raise AppError(
                403,
                "APPROVAL_REQUIRED",
                "Bulk candidate export requires an approved export ticket from Ops or Admin.",
            )

    stmt = select(Candidate).where(Candidate.city_id == body.city_id)
    if body.station_id:
        stmt = stmt.where(Candidate.station_id == body.station_id)
    cands = (await session.execute(stmt)).scalars().all()

    exported = []
    for c in cands:
        if not principal.can_access_scope(c.city_id, c.station_id):
            continue
        item = (await _serialize_candidate(session, c)).model_dump(mode="json")
        if body.include_plaintext and c.anonymized_at is None:
            nr = (await session.execute(select(VaultRecord).where(VaultRecord.token == c.name_token))).scalar_one_or_none()
            pr = (await session.execute(select(VaultRecord).where(VaultRecord.token == c.phone_token))).scalar_one_or_none()
            item["name_plaintext"] = await request.app.state.vault_service.decrypt_for_dsar_owner(nr) if nr else None
            item["phone_plaintext"] = await request.app.state.vault_service.decrypt_for_dsar_owner(pr) if pr else None
        exported.append(item)

    await request.app.state.audit_service.record(
        session,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="export",
        resource_type="candidate_export",
        resource_id=f"{body.city_id}:{body.station_id or '*'}",
        city_id=body.city_id,
        station_id=body.station_id,
        outcome="allowed",
        reason=clean_reason,
        details={
            "exported_count": len(exported),
            "include_plaintext": body.include_plaintext,
            "approval_id": body.approval_id,
        },
    )
    await session.commit()
    return {
        "count": len(exported),
        "city_id": body.city_id,
        "station_id": body.station_id,
        "include_plaintext": body.include_plaintext,
        "records": exported,
    }
