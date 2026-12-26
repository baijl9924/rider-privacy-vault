"""Reusable FastAPI dependencies for RBAC (5 roles) and City/Station data-scope enforcement."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable

from fastapi import Depends, Header, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.security.auth import (
    AppError,
    CandidatePrincipal,
    StaffPrincipal,
    StaffRole,
    decode_candidate_session_token,
    decode_staff_jwt,
)


def get_app_settings(request: Request) -> Settings:
    return request.app.state.settings


async def get_db_session(request: Request) -> AsyncIterator[AsyncSession]:
    async with request.app.state.db.session_factory() as session:
        yield session


def require_staff(
    request: Request,
    authorization: str | None = Header(default=None),
) -> StaffPrincipal:
    """FastAPI dependency: authenticate staff via `Authorization: Bearer <jwt>`."""
    if not authorization or not authorization.lower().startswith("bearer "):
        raise AppError(401, "UNAUTHORIZED", "Missing or malformed Bearer JWT.")
    token = authorization.split(" ", 1)[1].strip()
    settings: Settings = request.app.state.settings
    return decode_staff_jwt(token, settings.jwt_secret, settings.jwt_algorithm)


def require_candidate(
    request: Request,
    x_session_token: str | None = Header(default=None, alias="X-Session-Token"),
    authorization: str | None = Header(default=None),
) -> CandidatePrincipal:
    """FastAPI dependency: authenticate candidate via `X-Session-Token` or `Authorization: Session <tok>`."""
    token = x_session_token
    if not token and authorization:
        low = authorization.lower()
        if low.startswith("session ") or low.startswith("bearer "):
            token = authorization.split(" ", 1)[1].strip()
    if not token:
        raise AppError(401, "UNAUTHORIZED_CANDIDATE", "Missing candidate session token.")
    settings: Settings = request.app.state.settings
    return decode_candidate_session_token(token, settings.jwt_secret, settings.jwt_algorithm)


def require_staff_or_candidate(
    request: Request,
    authorization: str | None = Header(default=None),
    x_session_token: str | None = Header(default=None, alias="X-Session-Token"),
) -> StaffPrincipal | CandidatePrincipal:
    """Accept either candidate session token or staff Bearer JWT."""
    settings: Settings = request.app.state.settings
    if x_session_token:
        return decode_candidate_session_token(x_session_token, settings.jwt_secret, settings.jwt_algorithm)
    if authorization and authorization.lower().startswith("session "):
        tok = authorization.split(" ", 1)[1].strip()
        return decode_candidate_session_token(tok, settings.jwt_secret, settings.jwt_algorithm)
    if authorization and authorization.lower().startswith("bearer "):
        tok = authorization.split(" ", 1)[1].strip()
        try:
            return decode_staff_jwt(tok, settings.jwt_secret, settings.jwt_algorithm)
        except AppError as staff_err:
            if staff_err.code == "INVALID_TOKEN_TYPE":
                return decode_candidate_session_token(tok, settings.jwt_secret, settings.jwt_algorithm)
            raise
    raise AppError(401, "UNAUTHORIZED", "Authentication credentials required.")


def require_roles(*allowed: StaffRole) -> Callable[..., StaffPrincipal]:
    """FastAPI dependency factory enforcing RBAC role membership."""

    async def _dependency(
        request: Request,
        principal: StaffPrincipal = Depends(require_staff),
        session: AsyncSession = Depends(get_db_session),
    ) -> StaffPrincipal:
        if principal.role not in allowed:
            audit_svc = request.app.state.audit_service
            await audit_svc.record(
                session,
                actor_id=principal.user_id,
                actor_role=principal.role.value,
                action="view",
                resource_type="endpoint",
                resource_id=request.url.path,
                outcome="denied",
                reason=f"Role '{principal.role.value}' not in {[r.value for r in allowed]}",
                details={"method": request.method, "allowed_roles": [r.value for r in allowed]},
            )
            await session.commit()
            raise AppError(
                403,
                "FORBIDDEN_ROLE",
                f"Role '{principal.role.value}' is not authorized to perform this action.",
            )
        return principal

    return _dependency


async def enforce_data_scope(
    request: Request,
    session: AsyncSession,
    principal: StaffPrincipal,
    *,
    city_id: str | None,
    station_id: str | None,
    resource_type: str,
    resource_id: str,
    action: str = "view",
) -> None:
    """Enforce city/station data isolation and audit every cross-scope denial."""
    if principal.can_access_scope(city_id, station_id):
        return
    audit_svc = request.app.state.audit_service
    await audit_svc.record(
        session,
        actor_id=principal.user_id,
        actor_role=principal.role.value,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        city_id=city_id,
        station_id=station_id,
        outcome="denied",
        reason="Cross-city or cross-station data scope violation",
        details={
            "allowed_cities": sorted(principal.cities),
            "allowed_stations": sorted(principal.stations),
        },
    )
    await session.commit()
    raise AppError(
        403,
        "SCOPE_DENIED",
        f"Access denied: target city='{city_id}' station='{station_id}' is outside your assigned data scope.",
    )
