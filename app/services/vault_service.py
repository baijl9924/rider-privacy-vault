"""PII Vault service: envelope encryption (AES-256-GCM / SM4-GCM), masking, RBAC+approval detokenize, rewrap."""

from __future__ import annotations

import datetime
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from pii_redactor import mask_value, normalize_digits

from app.config import Settings
from app.db.models import ApprovalRequest, VaultRecord
from app.security.auth import AppError, StaffPrincipal, StaffRole
from app.security.crypto import (
    SUPPORTED_ALGORITHMS,
    aead_decrypt,
    aead_encrypt,
    b64d,
    b64e,
    compute_blind_index,
    generate_dek,
)
from app.security.kms import KMSAdapter
from app.services.audit_service import AuditService


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


class VaultService:
    """Manages isolated PII tokenization, controlled detokenization, shredding, and key rotation."""

    def __init__(self, settings: Settings, kms: KMSAdapter, audit: AuditService) -> None:
        self.settings = settings
        self.kms = kms
        self.audit = audit

    async def tokenize(
        self,
        session: AsyncSession,
        *,
        pii_type: str,
        value: str,
        actor_id: str,
        actor_role: str,
        owner_candidate_id: str | None = None,
        city_id: str | None = None,
        station_id: str | None = None,
        algorithm: str | None = None,
        is_minor: bool = False,
        retention_until: datetime.datetime | None = None,
    ) -> VaultRecord:
        alg = (algorithm or self.settings.default_cipher).upper()
        if alg not in SUPPORTED_ALGORITHMS:
            raise AppError(400, "UNSUPPORTED_ALGORITHM", f"Algorithm must be one of {SUPPORTED_ALGORITHMS}.")

        clean_val = value.strip()
        if not clean_val:
            raise AppError(400, "EMPTY_VALUE", "Value to tokenize cannot be empty.")

        token = f"tok_{pii_type}_{uuid.uuid4().hex[:20]}"
        aad = f"{token}|{pii_type}".encode("utf-8")

        dek = generate_dek(alg)
        nonce, ciphertext = aead_encrypt(dek, clean_val.encode("utf-8"), aad=aad, algorithm=alg)
        key_version, wrapped_dek_b64, dek_nonce_b64 = self.kms.wrap_dek(dek, aad=aad)

        masked = mask_value(pii_type, clean_val)
        blind_idx = compute_blind_index(
            self.settings.blind_index_secret,
            pii_type,
            normalize_digits(clean_val).replace(" ", "").replace("-", "").upper(),
        )

        rec = VaultRecord(
            token=token,
            pii_type=pii_type,
            algorithm=alg,
            key_version=key_version,
            ciphertext_b64=b64e(ciphertext),
            nonce_b64=b64e(nonce),
            wrapped_dek_b64=wrapped_dek_b64,
            dek_nonce_b64=dek_nonce_b64,
            masked_preview=masked,
            blind_index=blind_idx,
            owner_candidate_id=owner_candidate_id,
            city_id=city_id,
            station_id=station_id,
            is_minor=is_minor,
            retention_until=retention_until,
        )
        session.add(rec)
        await session.flush()

        await self.audit.record(
            session,
            actor_id=actor_id,
            actor_role=actor_role,
            action="modify",
            resource_type="vault_record",
            resource_id=token,
            city_id=city_id,
            station_id=station_id,
            outcome="allowed",
            reason="tokenize_pii",
            details={"pii_type": pii_type, "algorithm": alg, "key_version": key_version, "masked": masked},
        )
        return rec

    async def detokenize(
        self,
        session: AsyncSession,
        *,
        token: str,
        reason: str,
        principal: StaffPrincipal,
        approval_id: str | None = None,
    ) -> tuple[VaultRecord, str]:
        """Controlled plaintext retrieval enforcing reason, RBAC, scope, approval ticket, and audit."""
        clean_reason = (reason or "").strip()

        rec = (await session.execute(select(VaultRecord).where(VaultRecord.token == token))).scalar_one_or_none()
        rec_city = rec.city_id if rec else None
        rec_station = rec.station_id if rec else None

        # Gate 1: Auditors are strictly prohibited from reading plaintext PII
        if principal.role == StaffRole.AUDITOR:
            await self.audit.record(
                session,
                actor_id=principal.user_id,
                actor_role=principal.role.value,
                action="view",
                resource_type="vault_record",
                resource_id=token,
                city_id=rec_city,
                station_id=rec_station,
                outcome="denied",
                reason=clean_reason or "auditor_forbidden_plaintext",
                details={"deny_code": "FORBIDDEN_ROLE"},
            )
            await session.commit()
            raise AppError(403, "FORBIDDEN_ROLE", "Auditor role is not permitted to detokenize plaintext PII.")

        # Gate 2: Mandatory non-empty business reason (AC #3: audited even when rejected!)
        if len(clean_reason) < 4:
            await self.audit.record(
                session,
                actor_id=principal.user_id,
                actor_role=principal.role.value,
                action="view",
                resource_type="vault_record",
                resource_id=token,
                city_id=rec_city,
                station_id=rec_station,
                outcome="denied",
                reason="missing_or_short_reason",
                details={"deny_code": "REASON_REQUIRED"},
            )
            await session.commit()
            raise AppError(
                400,
                "REASON_REQUIRED",
                "A concrete business reason (>=4 characters) is mandatory for detokenization.",
            )

        if rec is None:
            await self.audit.record(
                session,
                actor_id=principal.user_id,
                actor_role=principal.role.value,
                action="view",
                resource_type="vault_record",
                resource_id=token,
                outcome="denied",
                reason=clean_reason,
                details={"deny_code": "TOKEN_NOT_FOUND"},
            )
            await session.commit()
            raise AppError(404, "TOKEN_NOT_FOUND", f"Vault token '{token}' does not exist.")

        # Gate 3: City / Station Data-Scope check (AC #6)
        if not principal.can_access_scope(rec.city_id, rec.station_id):
            await self.audit.record(
                session,
                actor_id=principal.user_id,
                actor_role=principal.role.value,
                action="view",
                resource_type="vault_record",
                resource_id=token,
                city_id=rec.city_id,
                station_id=rec.station_id,
                outcome="denied",
                reason=clean_reason,
                details={"deny_code": "SCOPE_DENIED"},
            )
            await session.commit()
            raise AppError(
                403,
                "SCOPE_DENIED",
                f"Data scope violation: cannot detokenize record in city='{rec.city_id}', station='{rec.station_id}'.",
            )

        # Gate 4: Approval gate for non-admin plaintext retrieval (recruiters, station_managers, ops)
        if principal.role != StaffRole.ADMIN:
            approval = None
            if approval_id:
                approval = (
                    await session.execute(select(ApprovalRequest).where(ApprovalRequest.id == approval_id))
                ).scalar_one_or_none()
            now = _utcnow()
            valid_approval = (
                approval is not None
                and approval.status == "approved"
                and approval.action_type == "detokenize"
                and approval.requester_id == principal.user_id
                and approval.target_resource in (token, rec.owner_candidate_id or "", "*")
                and approval.expires_at >= now
            )
            if not valid_approval:
                await self.audit.record(
                    session,
                    actor_id=principal.user_id,
                    actor_role=principal.role.value,
                    action="view",
                    resource_type="vault_record",
                    resource_id=token,
                    city_id=rec.city_id,
                    station_id=rec.station_id,
                    outcome="denied",
                    reason=clean_reason,
                    details={"deny_code": "APPROVAL_REQUIRED", "approval_id": approval_id},
                )
                await session.commit()
                raise AppError(
                    403,
                    "APPROVAL_REQUIRED",
                    "Viewing plaintext PII requires a valid approved ticket (POST /api/v1/approvals).",
                )

        if rec.shredded:
            await self.audit.record(
                session,
                actor_id=principal.user_id,
                actor_role=principal.role.value,
                action="view",
                resource_type="vault_record",
                resource_id=token,
                city_id=rec.city_id,
                station_id=rec.station_id,
                outcome="denied",
                reason=clean_reason,
                details={"deny_code": "TOKEN_SHREDDED"},
            )
            await session.commit()
            raise AppError(410, "TOKEN_SHREDDED", "PII record has been permanently deleted/shredded.")

        aad = f"{rec.token}|{rec.pii_type}".encode("utf-8")
        dek = self.kms.unwrap_dek(rec.key_version, rec.wrapped_dek_b64, rec.dek_nonce_b64, aad=aad)
        plaintext = aead_decrypt(
            dek,
            b64d(rec.nonce_b64),
            b64d(rec.ciphertext_b64),
            aad=aad,
            algorithm=rec.algorithm,
        ).decode("utf-8")

        await self.audit.record(
            session,
            actor_id=principal.user_id,
            actor_role=principal.role.value,
            action="view",
            resource_type="vault_record",
            resource_id=token,
            city_id=rec.city_id,
            station_id=rec.station_id,
            outcome="allowed",
            reason=clean_reason,
            details={"pii_type": rec.pii_type, "key_version": rec.key_version, "approval_id": approval_id},
        )
        return rec, plaintext

    async def decrypt_for_dsar_owner(self, rec: VaultRecord) -> str:
        """Internal decrypt exclusively for verified data subject's own DSAR view/export_copy."""
        if rec.shredded:
            return "[DELETED]"
        aad = f"{rec.token}|{rec.pii_type}".encode("utf-8")
        dek = self.kms.unwrap_dek(rec.key_version, rec.wrapped_dek_b64, rec.dek_nonce_b64, aad=aad)
        return aead_decrypt(
            dek,
            b64d(rec.nonce_b64),
            b64d(rec.ciphertext_b64),
            aad=aad,
            algorithm=rec.algorithm,
        ).decode("utf-8")

    async def shred_record(self, rec: VaultRecord, as_of: datetime.datetime | None = None) -> None:
        """Cryptographically erase ciphertext and wrapped DEK so data is irrecoverable."""
        rec.ciphertext_b64 = "SHREDDED"
        rec.nonce_b64 = "SHREDDED"
        rec.wrapped_dek_b64 = "SHREDDED"
        rec.dek_nonce_b64 = "SHREDDED"
        rec.blind_index = "0" * 64
        rec.masked_preview = "[DELETED]"
        rec.shredded = True
        rec.deleted_at = as_of or _utcnow()

    async def rewrap_all_to_latest(self, session: AsyncSession, actor_id: str, actor_role: str) -> tuple[int, int]:
        """Re-wrap all active vault DEKs under the current KMS KEK version without changing ciphertexts."""
        target_version = self.kms.get_active_version()
        rows = (
            await session.execute(
                select(VaultRecord).where(
                    VaultRecord.shredded.is_(False),
                    VaultRecord.key_version < target_version,
                )
            )
        ).scalars().all()

        count = 0
        for rec in rows:
            aad = f"{rec.token}|{rec.pii_type}".encode("utf-8")
            dek = self.kms.unwrap_dek(rec.key_version, rec.wrapped_dek_b64, rec.dek_nonce_b64, aad=aad)
            new_ver, new_wrapped, new_nonce = self.kms.wrap_dek(dek, aad=aad)
            rec.key_version = new_ver
            rec.wrapped_dek_b64 = new_wrapped
            rec.dek_nonce_b64 = new_nonce
            count += 1

        await self.audit.record(
            session,
            actor_id=actor_id,
            actor_role=actor_role,
            action="config_change",
            resource_type="kms",
            resource_id=f"rewrap_v{target_version}",
            outcome="allowed",
            reason="rewrap_deks_to_latest_kek",
            details={"rewrapped_count": count, "target_version": target_version},
        )
        return count, target_version
