"""Staff Bearer JWT and Candidate Session Token authentication."""

from __future__ import annotations

import datetime
import uuid
from dataclasses import dataclass
from enum import Enum

import jwt


class StaffRole(str, Enum):
    RECRUITER = "recruiter"
    STATION_MANAGER = "station_manager"
    OPS = "ops"
    ADMIN = "admin"
    AUDITOR = "auditor"


class AppError(Exception):
    """Unified application error serialized as `{code, message}` per Shared Contract v1."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


@dataclass(frozen=True)
class StaffPrincipal:
    user_id: str
    role: StaffRole
    cities: frozenset[str]
    stations: frozenset[str]

    @property
    def is_global_scope(self) -> bool:
        return self.role in (StaffRole.ADMIN, StaffRole.AUDITOR) or ("*" in self.cities)

    def can_access_scope(self, city_id: str | None, station_id: str | None) -> bool:
        if self.is_global_scope:
            return True
        if city_id and "*" not in self.cities and city_id not in self.cities:
            return False
        # Ops has city-wide scope across all stations in allowed cities
        if self.role == StaffRole.OPS:
            return True
        if station_id and "*" not in self.stations and station_id not in self.stations:
            return False
        return True


@dataclass(frozen=True)
class CandidatePrincipal:
    candidate_id: str
    session_id: str


def create_staff_jwt(
    *,
    secret: str,
    user_id: str,
    role: StaffRole | str,
    cities: list[str] | None = None,
    stations: list[str] | None = None,
    exp_minutes: int = 120,
    algorithm: str = "HS256",
) -> str:
    now = datetime.datetime.now(datetime.timezone.utc)
    role_val = role.value if isinstance(role, StaffRole) else StaffRole(role).value
    payload = {
        "sub": user_id,
        "token_type": "staff",
        "role": role_val,
        "cities": list(cities or []),
        "stations": list(stations or []),
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int((now + datetime.timedelta(minutes=exp_minutes)).timestamp()),
    }
    return jwt.encode(payload, secret, algorithm=algorithm)


def decode_staff_jwt(token: str, secret: str, algorithm: str = "HS256") -> StaffPrincipal:
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != algorithm:
            raise AppError(401, "INVALID_TOKEN_ALG", "Unsupported or disallowed JWT algorithm.")
        payload = jwt.decode(
            token,
            secret,
            algorithms=[algorithm],
            options={"require": ["sub", "role", "exp", "iat"]},
        )
    except AppError:
        raise
    except jwt.ExpiredSignatureError as exc:
        raise AppError(401, "TOKEN_EXPIRED", "Staff Bearer JWT has expired.") from exc
    except jwt.PyJWTError as exc:
        raise AppError(401, "INVALID_TOKEN", "Invalid staff Bearer JWT.") from exc

    tok_kind = payload.get("token_type") or payload.get("typ") or payload.get("type")
    if tok_kind != "staff":
        raise AppError(401, "INVALID_TOKEN_TYPE", "Expected a staff Bearer JWT.")

    try:
        role = StaffRole(payload["role"])
    except ValueError as exc:
        raise AppError(403, "INVALID_ROLE", "Unrecognized staff role claim.") from exc

    return StaffPrincipal(
        user_id=str(payload["sub"]),
        role=role,
        cities=frozenset(payload.get("cities") or []),
        stations=frozenset(payload.get("stations") or []),
    )


def create_candidate_session_token(
    *,
    secret: str,
    candidate_id: str,
    session_id: str,
    exp_minutes: int = 60,
    algorithm: str = "HS256",
) -> str:
    now = datetime.datetime.now(datetime.timezone.utc)
    payload = {
        "sub": candidate_id,
        "sid": session_id,
        "token_type": "candidate_session",
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int((now + datetime.timedelta(minutes=exp_minutes)).timestamp()),
    }
    return jwt.encode(payload, secret, algorithm=algorithm)


def decode_candidate_session_token(token: str, secret: str, algorithm: str = "HS256") -> CandidatePrincipal:
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != algorithm:
            raise AppError(401, "INVALID_SESSION_ALG", "Unsupported session token algorithm.")
        payload = jwt.decode(
            token,
            secret,
            algorithms=[algorithm],
            options={"require": ["sub", "exp", "iat"]},
        )
    except AppError:
        raise
    except jwt.ExpiredSignatureError as exc:
        raise AppError(401, "SESSION_EXPIRED", "Candidate session token has expired.") from exc
    except jwt.PyJWTError as exc:
        raise AppError(401, "INVALID_SESSION", "Invalid candidate session token.") from exc

    tok_kind = payload.get("token_type") or payload.get("typ") or payload.get("type")
    if tok_kind not in ("candidate_session", "candidate"):
        raise AppError(401, "INVALID_TOKEN_TYPE", "Expected a candidate session token.")

    sid = payload.get("sid") or payload.get("session_id")
    if not sid:
        raise AppError(401, "INVALID_SESSION", "Candidate session token missing session identifier.")

    return CandidatePrincipal(
        candidate_id=str(payload["sub"]),
        session_id=str(sid),
    )
