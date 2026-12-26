"""PII Vault (tokenize/detokenize/mask) & KMS (status/rotate/rewrap) endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import VaultRecord
from app.schemas.contracts import (
    KMSRewrapResponse,
    KMSRotateResponse,
    KMSStatusResponse,
    VaultDetokenizeRequest,
    VaultDetokenizeResponse,
    VaultMaskResponse,
    VaultTokenizeRequest,
    VaultTokenizeResponse,
)
from app.security.auth import AppError, CandidatePrincipal, StaffPrincipal, StaffRole
from app.security.deps import (
    enforce_data_scope,
    get_db_session,
    require_roles,
    require_staff,
    require_staff_or_candidate,
)

router = APIRouter(tags=["PII Vault & KMS"])


@router.post("/vault/tokenize", response_model=VaultTokenizeResponse)
async def vault_tokenize(
    body: VaultTokenizeRequest,
    request: Request,
    principal: StaffPrincipal | CandidatePrincipal = Depends(require_staff_or_candidate),
    session: AsyncSession = Depends(get_db_session),
) -> VaultTokenizeResponse:
    """Encrypt PII with per-record DEK (AES-256-GCM or SM4-GCM) wrapped by KMS and return opaque token."""
    if isinstance(principal, StaffPrincipal):
        if principal.role == StaffRole.AUDITOR:
            await request.app.state.audit_service.record(
                session,
                actor_id=principal.user_id,
                actor_role=principal.role.value,
                action="modify",
                resource_type="vault_record",
                resource_id="new",
                outcome="denied",
                reason="auditor_read_only",
            )
            await session.commit()
            raise AppError(403, "FORBIDDEN_ROLE", "Auditor role is read-only and cannot write vault records.")
        if body.city_id or body.station_id:
            await enforce_data_scope(
                request,
                session,
                principal,
                city_id=body.city_id,
                station_id=body.station_id,
                resource_type="vault_record",
                resource_id="new",
                action="modify",
            )
        actor_id, actor_role = principal.user_id, principal.role.value
    else:
        actor_id, actor_role = principal.candidate_id, "candidate"

    rec = await request.app.state.vault_service.tokenize(
        session,
        pii_type=body.type,
        value=body.value,
        actor_id=actor_id,
        actor_role=actor_role,
        owner_candidate_id=body.owner_candidate_id,
        city_id=body.city_id,
        station_id=body.station_id,
        algorithm=body.algorithm,
    )
    await session.commit()
    return VaultTokenizeResponse(
        token=rec.token,
        type=rec.pii_type,
        masked=rec.masked_preview,
        key_version=rec.key_version,
        algorithm=rec.algorithm,
    )


@router.post("/vault/detokenize", response_model=VaultDetokenizeResponse)
async def vault_detokenize(
    body: VaultDetokenizeRequest,
    request: Request,
    principal: StaffPrincipal = Depends(require_staff),
    session: AsyncSession = Depends(get_db_session),
) -> VaultDetokenizeResponse:
    """Controlled plaintext retrieval enforcing RBAC, city/station scope, approval ticket, reason, and audit."""
    rec, plaintext = await request.app.state.vault_service.detokenize(
        session,
        token=body.token,
        reason=body.reason,
        principal=principal,
        approval_id=body.approval_id,
    )
    await session.commit()
    return VaultDetokenizeResponse(
        token=rec.token,
        type=rec.pii_type,
        value=plaintext,
        masked=rec.masked_preview,
        key_version=rec.key_version,
        algorithm=rec.algorithm,
    )


@router.get("/vault/mask/{token}", response_model=VaultMaskResponse)
async def vault_mask(
    token: str,
    request: Request,
    principal: StaffPrincipal = Depends(require_staff),
    session: AsyncSession = Depends(get_db_session),
) -> VaultMaskResponse:
    """Return masked preview (`138****8000` / `王**`) without decrypting plaintext."""
    rec = (await session.execute(select(VaultRecord).where(VaultRecord.token == token))).scalar_one_or_none()
    if rec is None:
        raise AppError(404, "TOKEN_NOT_FOUND", f"Vault token '{token}' not found.")
    await enforce_data_scope(
        request,
        session,
        principal,
        city_id=rec.city_id,
        station_id=rec.station_id,
        resource_type="vault_record",
        resource_id=token,
        action="view",
    )
    return VaultMaskResponse(
        token=rec.token,
        type=rec.pii_type,
        masked=rec.masked_preview,
        shredded=rec.shredded,
    )


@router.get("/kms/status", response_model=KMSStatusResponse)
async def kms_status(
    request: Request,
    _principal: StaffPrincipal = Depends(require_roles(StaffRole.ADMIN, StaffRole.AUDITOR)),
) -> KMSStatusResponse:
    kms = request.app.state.kms
    return KMSStatusResponse(
        provider=kms.provider_name,
        active_version=kms.get_active_version(),
        available_versions=kms.list_versions(),
    )


@router.post("/kms/rotate", response_model=KMSRotateResponse)
async def kms_rotate(
    request: Request,
    principal: StaffPrincipal = Depends(require_roles(StaffRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> KMSRotateResponse:
    """Rotate active KMS KEK version (old versions remain available so existing vault data stays decryptable)."""
    kms = request.app.state.kms
    prev_ver = kms.get_active_version()
    new_ver = kms.rotate_key()
    await request.app.state.audit_service.record(
        session,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action="config_change",
        resource_type="kms",
        resource_id=f"kek_v{new_ver}",
        outcome="allowed",
        reason="rotate_kms_kek",
        details={"previous_version": prev_ver, "new_version": new_ver, "provider": kms.provider_name},
    )
    await session.commit()
    return KMSRotateResponse(
        provider=kms.provider_name,
        previous_version=prev_ver,
        new_version=new_ver,
        available_versions=kms.list_versions(),
    )


@router.post("/kms/rewrap", response_model=KMSRewrapResponse)
async def kms_rewrap(
    request: Request,
    principal: StaffPrincipal = Depends(require_roles(StaffRole.ADMIN)),
    session: AsyncSession = Depends(get_db_session),
) -> KMSRewrapResponse:
    """Re-wrap active DEKs from older KEK versions under the latest KMS KEK version."""
    count, target_ver = await request.app.state.vault_service.rewrap_all_to_latest(
        session,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
    )
    await session.commit()
    return KMSRewrapResponse(rewrapped_count=count, target_version=target_ver)
