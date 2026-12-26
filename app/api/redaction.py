"""HTTP endpoints wrapping the standalone pii-redactor Python SDK."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.schemas.contracts import RedactRequest, RedactResponse, RestoreRequest, RestoreResponse
from app.security.auth import AppError, CandidatePrincipal, StaffPrincipal, StaffRole
from app.security.deps import get_db_session, require_staff, require_staff_or_candidate

router = APIRouter(tags=["PII Redaction"])


@router.post("/redact", response_model=RedactResponse)
async def redact_text(
    body: RedactRequest,
    request: Request,
    _principal: StaffPrincipal | CandidatePrincipal = Depends(require_staff_or_candidate),
) -> RedactResponse:
    """Detect and replace Chinese/foreign PII with `〔类型_序号〕` placeholders before LLM inference."""
    res = request.app.state.redactor.redact(body.text)
    d = res.to_dict()
    return RedactResponse(**d)


@router.post("/restore", response_model=RestoreResponse)
async def restore_text(
    body: RestoreRequest,
    request: Request,
    principal: StaffPrincipal = Depends(require_staff),
    session: AsyncSession = Depends(get_db_session),
) -> RestoreResponse:
    """Controlled restoration of placeholders (plaintext restore requires non-auditor role & reason)."""
    if not body.masked_only:
        if principal.role == StaffRole.AUDITOR:
            await request.app.state.audit_service.record(
                session,
                actor_id=principal.user_id,
                actor_role=principal.role.value,
                action="view",
                resource_type="redaction_restore",
                resource_id="placeholder_map",
                outcome="denied",
                reason=body.reason or "auditor_forbidden_restore",
            )
            await session.commit()
            raise AppError(403, "FORBIDDEN_ROLE", "Auditor role cannot restore plaintext PII.")
        if len((body.reason or "").strip()) < 4:
            await request.app.state.audit_service.record(
                session,
                actor_id=principal.user_id,
                actor_role=principal.role.value,
                action="view",
                resource_type="redaction_restore",
                resource_id="placeholder_map",
                outcome="denied",
                reason="missing_reason",
            )
            await session.commit()
            raise AppError(400, "REASON_REQUIRED", "Plaintext restoration requires a business reason (>=4 chars).")
        await request.app.state.audit_service.record(
            session,
            actor_id=principal.user_id,
            actor_role=principal.role.value,
            action="view",
            resource_type="redaction_restore",
            resource_id="placeholder_map",
            outcome="allowed",
            reason=body.reason.strip(),
            details={"placeholder_count": len(body.placeholder_map)},
        )
        await session.commit()

    restored = request.app.state.redactor.restore(
        body.redacted_text,
        body.placeholder_map,
        authorized=not body.masked_only,
        masked_only=body.masked_only,
    )
    return RestoreResponse(text=restored, masked_only=body.masked_only)
