"""Authentication endpoints for Staff Bearer JWT and Candidate Session Token."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request

from app.config import Settings
from app.schemas.contracts import (
    CandidateSessionRequest,
    CandidateSessionResponse,
    StaffTokenIssueRequest,
    StaffTokenResponse,
)
from app.security.auth import AppError, create_candidate_session_token, create_staff_jwt
from app.security.deps import get_app_settings

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/staff/token", response_model=StaffTokenResponse)
async def issue_staff_token(
    body: StaffTokenIssueRequest,
    settings: Settings = Depends(get_app_settings),
) -> StaffTokenResponse:
    """Issue a signed Staff Bearer JWT (dev/testing helper; replace with IdP/SSO in production)."""
    if settings.environment == "production":
        raise AppError(403, "TOKEN_ISSUER_DISABLED", "Local dev token issuer is disabled in production.")
    tok = create_staff_jwt(
        secret=settings.jwt_secret,
        user_id=body.user_id,
        role=body.role,
        cities=body.cities,
        stations=body.stations,
        exp_minutes=settings.jwt_exp_minutes,
        algorithm=settings.jwt_algorithm,
    )
    return StaffTokenResponse(
        access_token=tok,
        role=body.role,
        expires_in=settings.jwt_exp_minutes * 60,
    )


@router.post("/candidate/session", response_model=CandidateSessionResponse)
async def issue_candidate_session(
    body: CandidateSessionRequest,
    settings: Settings = Depends(get_app_settings),
) -> CandidateSessionResponse:
    """Issue a scoped Candidate Session Token for H5/mini-program self-service consent & DSAR."""
    sid = f"sess_{uuid.uuid4().hex[:16]}"
    tok = create_candidate_session_token(
        secret=settings.jwt_secret,
        candidate_id=body.candidate_id,
        session_id=sid,
        exp_minutes=settings.candidate_session_exp_minutes,
        algorithm=settings.jwt_algorithm,
    )
    return CandidateSessionResponse(
        session_id=sid,
        session_token=tok,
        candidate_id=body.candidate_id,
        expires_in=settings.candidate_session_exp_minutes * 60,
    )
