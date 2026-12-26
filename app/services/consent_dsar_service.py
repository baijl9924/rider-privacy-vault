"""Consent ledger, instant withdrawal deletion, and PIPL DSAR workflow with SLA tracking."""

from __future__ import annotations

import datetime
import hashlib
import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Candidate, ConsentRecord, DeletionReceipt, DSARRequest, VaultRecord
from app.security.auth import AppError
from app.services.audit_service import AuditService
from app.services.outbox_service import OutboxService
from app.services.retention_service import RetentionService
from app.services.vault_service import VaultService


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


def compute_sla_status(req: DSARRequest, now: datetime.datetime | None = None) -> tuple[str, float]:
    ref = now or _utcnow()
    if req.status == "completed":
        return "completed", 0.0
    rem = (req.due_at - ref).total_seconds() / 3600.0
    if rem < 0:
        return "overdue", round(rem, 2)
    if rem <= 24.0:
        return "due_soon", round(rem, 2)
    return "on_track", round(rem, 2)


class ConsentDSARService:
    """Manages versioned consent records, immediate withdrawal purge, and DSAR lifecycle."""

    def __init__(
        self,
        vault: VaultService,
        audit: AuditService,
        retention: RetentionService,
        outbox: OutboxService,
    ) -> None:
        self.vault = vault
        self.audit = audit
        self.retention = retention
        self.outbox = outbox

    async def grant_consent(
        self,
        session: AsyncSession,
        *,
        candidate_id: str,
        consent_version: str,
        channel: str,
        purpose: str,
        client_ip: str | None,
        actor_id: str,
        actor_role: str,
    ) -> ConsentRecord:
        now = _utcnow()
        ip_hash = hashlib.sha256(client_ip.encode("utf-8")).hexdigest() if client_ip else None
        rec = ConsentRecord(
            candidate_id=candidate_id,
            consent_version=consent_version,
            channel=channel,
            purpose=purpose,
            status="granted",
            ip_hash=ip_hash,
            consented_at=now,
        )
        session.add(rec)

        cand = (await session.execute(select(Candidate).where(Candidate.id == candidate_id))).scalar_one_or_none()
        if cand:
            cand.consent_version = consent_version
            cand.consent_at = now

        await self.audit.record(
            session,
            actor_id=actor_id,
            actor_role=actor_role,
            action="modify",
            resource_type="consent",
            resource_id=candidate_id,
            city_id=cand.city_id if cand else None,
            station_id=cand.station_id if cand else None,
            outcome="allowed",
            reason="consent_granted",
            details={"consent_version": consent_version, "channel": channel, "purpose": purpose},
        )
        await session.flush()
        return rec

    async def withdraw_consent(
        self,
        session: AsyncSession,
        *,
        candidate_id: str,
        reason: str,
        actor_id: str,
        actor_role: str,
    ) -> dict[str, Any]:
        """Revoke all active consents and IMMEDIATELY shred & anonymize candidate PII."""
        now = _utcnow()
        consents = (
            await session.execute(
                select(ConsentRecord).where(
                    ConsentRecord.candidate_id == candidate_id,
                    ConsentRecord.status == "granted",
                )
            )
        ).scalars().all()
        for c in consents:
            c.status = "withdrawn"
            c.withdrawn_at = now

        cand = (await session.execute(select(Candidate).where(Candidate.id == candidate_id))).scalar_one_or_none()
        if cand is None:
            # Cross-service flow: candidate profile lives in Agent/Workbench while Vault holds tokens & consents
            vault_rows = (
                await session.execute(
                    select(VaultRecord).where(
                        VaultRecord.owner_candidate_id == candidate_id,
                        VaultRecord.shredded.is_(False),
                    )
                )
            ).scalars().all()
            if not consents and not vault_rows:
                raise AppError(404, "CANDIDATE_NOT_FOUND", f"Candidate '{candidate_id}' not found.")
            for vr in vault_rows:
                await self.vault.shred_record(vr, as_of=now)
            audit_entry = await self.audit.record(
                session,
                actor_id=actor_id,
                actor_role=actor_role,
                action="delete",
                resource_type="candidate",
                resource_id=candidate_id,
                outcome="allowed",
                reason=reason,
                details={
                    "trigger": "consent_withdrawn",
                    "shredded_tokens": len(vault_rows),
                    "deleted_messages": 0,
                    "cross_service_vault_only": True,
                    "as_of": now.isoformat(),
                },
            )
            receipt = DeletionReceipt(
                target_type="candidate",
                target_id=candidate_id,
                trigger="consent_withdrawn",
                shredded_tokens_count=len(vault_rows),
                deleted_messages_count=0,
                executed_by=actor_id,
                audit_seq=audit_entry.seq,
                executed_at=now,
            )
            session.add(receipt)
            await session.flush()
        else:
            receipt = await self.retention.purge_candidate_immediately(
                session,
                candidate=cand,
                trigger="consent_withdrawn",
                executed_by=actor_id,
                actor_role=actor_role,
                reason=reason,
                as_of=now,
            )

        await self.outbox.enqueue(
            session,
            event_type="consent.withdrawn",
            payload={
                "candidate_id": candidate_id,
                "receipt_id": receipt.id,
                "shredded_tokens_count": receipt.shredded_tokens_count,
                "executed_at": now.isoformat(),
            },
        )
        return {
            "candidate_id": candidate_id,
            "withdrawn_consents": len(consents),
            "receipt_id": receipt.id,
            "shredded_tokens_count": receipt.shredded_tokens_count,
            "deleted_messages_count": receipt.deleted_messages_count,
            "executed_at": now,
        }

    async def create_dsar(
        self,
        session: AsyncSession,
        *,
        candidate_id: str,
        request_type: str,
        channel: str,
        payload: dict[str, Any],
        actor_id: str,
        actor_role: str,
    ) -> DSARRequest:
        cand = (await session.execute(select(Candidate).where(Candidate.id == candidate_id))).scalar_one_or_none()
        if cand is None:
            raise AppError(404, "CANDIDATE_NOT_FOUND", f"Candidate '{candidate_id}' not found.")

        now = _utcnow()
        # PIPL statutory 15-day response SLA; delete requests get expedited 24h internal SLA
        sla_hours = 24 if request_type == "delete" else 15 * 24
        req = DSARRequest(
            candidate_id=candidate_id,
            request_type=request_type,
            channel=channel,
            payload_json=json.dumps(payload, ensure_ascii=False),
            status="open",
            due_at=now + datetime.timedelta(hours=sla_hours),
            created_at=now,
        )
        session.add(req)
        await session.flush()

        await self.audit.record(
            session,
            actor_id=actor_id,
            actor_role=actor_role,
            action="modify",
            resource_type="dsar_request",
            resource_id=req.id,
            city_id=cand.city_id,
            station_id=cand.station_id,
            outcome="allowed",
            reason=f"dsar_submitted:{request_type}",
            details={"candidate_id": candidate_id, "due_at": req.due_at.isoformat()},
        )
        return req

    async def process_dsar(
        self,
        session: AsyncSession,
        *,
        request_id: str,
        actor_id: str,
        actor_role: str,
        include_owner_plaintext: bool = True,
    ) -> DSARRequest:
        req = (await session.execute(select(DSARRequest).where(DSARRequest.id == request_id))).scalar_one_or_none()
        if req is None:
            raise AppError(404, "DSAR_NOT_FOUND", f"DSAR ticket '{request_id}' not found.")

        cand = (await session.execute(select(Candidate).where(Candidate.id == req.candidate_id))).scalar_one_or_none()
        if cand is None:
            raise AppError(404, "CANDIDATE_NOT_FOUND", f"Candidate '{req.candidate_id}' not found.")

        now = _utcnow()
        payload = json.loads(req.payload_json or "{}")
        result: dict[str, Any] = {}

        if req.request_type in ("view", "export_copy"):
            name_rec = (
                await session.execute(select(VaultRecord).where(VaultRecord.token == cand.name_token))
            ).scalar_one_or_none()
            phone_rec = (
                await session.execute(select(VaultRecord).where(VaultRecord.token == cand.phone_token))
            ).scalar_one_or_none()
            consents = (
                await session.execute(select(ConsentRecord).where(ConsentRecord.candidate_id == cand.id))
            ).scalars().all()

            profile = {
                "candidate_id": cand.id,
                "name": (
                    await self.vault.decrypt_for_dsar_owner(name_rec)
                    if (include_owner_plaintext and name_rec)
                    else (name_rec.masked_preview if name_rec else cand.name_token)
                ),
                "phone": (
                    await self.vault.decrypt_for_dsar_owner(phone_rec)
                    if (include_owner_plaintext and phone_rec)
                    else (phone_rec.masked_preview if phone_rec else cand.phone_token)
                ),
                "birth_ym": cand.birth_ym,
                "area_text": cand.area_text,
                "job_type": cand.job_type,
                "has_ebike": cand.has_ebike,
                "health_cert": cand.health_cert,
                "status": cand.status,
                "city_id": cand.city_id,
                "station_id": cand.station_id,
                "retention_until": cand.retention_until.isoformat() if cand.retention_until else None,
                "consents": [
                    {
                        "version": c.consent_version,
                        "channel": c.channel,
                        "status": c.status,
                        "consented_at": c.consented_at.isoformat(),
                    }
                    for c in consents
                ],
            }
            if req.request_type == "export_copy":
                bundle_json = json.dumps(profile, sort_keys=True, ensure_ascii=False)
                result = {
                    "format": "application/json",
                    "generated_at": now.isoformat(),
                    "sha256_checksum": hashlib.sha256(bundle_json.encode("utf-8")).hexdigest(),
                    "portable_bundle": profile,
                }
            else:
                result = {"profile": profile}

            await self.audit.record(
                session,
                actor_id=actor_id,
                actor_role=actor_role,
                action="export" if req.request_type == "export_copy" else "view",
                resource_type="dsar_request",
                resource_id=req.id,
                city_id=cand.city_id,
                station_id=cand.station_id,
                outcome="allowed",
                reason=f"dsar_processed:{req.request_type}",
                details={"candidate_id": cand.id},
            )

        elif req.request_type == "rectify":
            updated_fields: list[str] = []
            if "name" in payload and payload["name"]:
                old_rec = (
                    await session.execute(select(VaultRecord).where(VaultRecord.token == cand.name_token))
                ).scalar_one_or_none()
                new_rec = await self.vault.tokenize(
                    session,
                    pii_type="name",
                    value=str(payload["name"]),
                    actor_id=actor_id,
                    actor_role=actor_role,
                    owner_candidate_id=cand.id,
                    city_id=cand.city_id,
                    station_id=cand.station_id,
                    retention_until=cand.retention_until,
                )
                if old_rec:
                    await self.vault.shred_record(old_rec, as_of=now)
                cand.name_token = new_rec.token
                updated_fields.append("name")
            if "phone" in payload and payload["phone"]:
                old_rec = (
                    await session.execute(select(VaultRecord).where(VaultRecord.token == cand.phone_token))
                ).scalar_one_or_none()
                new_rec = await self.vault.tokenize(
                    session,
                    pii_type="phone",
                    value=str(payload["phone"]),
                    actor_id=actor_id,
                    actor_role=actor_role,
                    owner_candidate_id=cand.id,
                    city_id=cand.city_id,
                    station_id=cand.station_id,
                    retention_until=cand.retention_until,
                )
                if old_rec:
                    await self.vault.shred_record(old_rec, as_of=now)
                cand.phone_token = new_rec.token
                updated_fields.append("phone")
            for scalar in ("area_text", "job_type", "start_text", "experience_text", "health_cert"):
                if scalar in payload and payload[scalar] is not None:
                    setattr(cand, scalar, payload[scalar])
                    updated_fields.append(scalar)
            cand.updated_at = now
            result = {"rectified_fields": updated_fields, "updated_at": now.isoformat()}
            await self.audit.record(
                session,
                actor_id=actor_id,
                actor_role=actor_role,
                action="modify",
                resource_type="dsar_request",
                resource_id=req.id,
                city_id=cand.city_id,
                station_id=cand.station_id,
                outcome="allowed",
                reason="dsar_processed:rectify",
                details={"candidate_id": cand.id, "updated_fields": updated_fields},
            )

        elif req.request_type == "delete":
            receipt = await self.retention.purge_candidate_immediately(
                session,
                candidate=cand,
                trigger="dsar_delete",
                executed_by=actor_id,
                actor_role=actor_role,
                reason=f"DSAR deletion request {req.id}",
                as_of=now,
            )
            result = {
                "receipt_id": receipt.id,
                "shredded_tokens_count": receipt.shredded_tokens_count,
                "deleted_messages_count": receipt.deleted_messages_count,
                "executed_at": now.isoformat(),
            }

        req.status = "completed"
        req.completed_at = now
        req.handled_by = actor_id
        req.result_json = json.dumps(result, ensure_ascii=False)

        await self.outbox.enqueue(
            session,
            event_type="dsar.completed",
            payload={"dsar_id": req.id, "candidate_id": cand.id, "request_type": req.request_type},
        )
        await session.flush()
        return req
