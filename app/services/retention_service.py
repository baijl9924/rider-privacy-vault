"""Data retention policies, automatic TTL deletion/anonymization, minor <=24h purge, and deletion receipts."""

from __future__ import annotations

import datetime

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Candidate, ChatMessage, DeletionReceipt, RetentionPolicy, VaultRecord
from app.security.auth import AppError
from app.services.audit_service import AuditService
from app.services.vault_service import VaultService

DEFAULT_POLICIES: list[dict] = [
    {
        "category": "non_hired_candidate",
        "retention_hours": 90 * 24,  # 90 days
        "action": "anonymize",
        "description": "Non-hired candidate PII is shredded and profile anonymized after 90 days.",
    },
    {
        "category": "raw_chat_message",
        "retention_hours": 30 * 24,  # 30 days
        "action": "delete",
        "description": "Raw/redacted recruitment chat transcripts purged after 30 days.",
    },
    {
        "category": "minor_pii",
        "retention_hours": 24,  # <= 24 hours mandatory
        "action": "delete",
        "description": "Detected minor (<18) personal information must be deleted within 24 hours.",
    },
    {
        "category": "audit_log",
        "retention_hours": 180 * 24,  # >= 6 months mandatory
        "action": "retain",
        "description": "Tamper-evident hash-chained audit logs retained for at least 6 months (180 days).",
    },
]


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


def is_minor_birth_ym(birth_ym: str | None, as_of: datetime.datetime | None = None) -> bool:
    """Return True if `birth_ym` (YYYY-MM) indicates age strictly below 18 years."""
    if not birth_ym or len(birth_ym) != 7 or birth_ym[4] != "-":
        return False
    try:
        year = int(birth_ym[:4])
        month = int(birth_ym[5:7])
        if not (1900 <= year <= 2100 and 1 <= month <= 12):
            return False
    except ValueError:
        return False
    ref = as_of or _utcnow()
    age_years = (ref.year - year) - (1 if ref.month < month else 0)
    return age_years < 18


class RetentionService:
    """Enforces field/category retention windows, minor 24h deletion, and immediate consent-withdrawal purge."""

    def __init__(self, vault: VaultService, audit: AuditService) -> None:
        self.vault = vault
        self.audit = audit

    async def seed_default_policies(self, session: AsyncSession) -> None:
        for item in DEFAULT_POLICIES:
            existing = (
                await session.execute(select(RetentionPolicy).where(RetentionPolicy.category == item["category"]))
            ).scalar_one_or_none()
            if existing is None:
                session.add(RetentionPolicy(**item))
        await session.flush()

    async def get_policy_hours(self, session: AsyncSession, category: str, fallback_hours: int) -> int:
        row = (
            await session.execute(select(RetentionPolicy).where(RetentionPolicy.category == category))
        ).scalar_one_or_none()
        return row.retention_hours if row else fallback_hours

    async def update_policy(
        self,
        session: AsyncSession,
        *,
        category: str,
        retention_hours: int,
        action: str,
        description: str | None,
        actor_id: str,
        actor_role: str,
    ) -> RetentionPolicy:
        # Compliance guardrails
        if category == "audit_log" and retention_hours < 180 * 24:
            raise AppError(
                400,
                "AUDIT_RETENTION_TOO_SHORT",
                "Audit log retention period must be at least 180 days (4320 hours / 6 months).",
            )
        if category == "minor_pii" and retention_hours > 24:
            raise AppError(
                400,
                "MINOR_RETENTION_TOO_LONG",
                "Minor PII retention period cannot exceed 24 hours.",
            )

        row = (
            await session.execute(select(RetentionPolicy).where(RetentionPolicy.category == category))
        ).scalar_one_or_none()
        if row is None:
            row = RetentionPolicy(
                category=category,
                retention_hours=retention_hours,
                action=action,
                description=description or "",
                updated_by=actor_id,
            )
            session.add(row)
        else:
            row.retention_hours = retention_hours
            row.action = action
            if description is not None:
                row.description = description
            row.updated_by = actor_id
            row.updated_at = _utcnow()

        await self.audit.record(
            session,
            actor_id=actor_id,
            actor_role=actor_role,
            action="config_change",
            resource_type="retention_policy",
            resource_id=category,
            outcome="allowed",
            reason="update_retention_policy",
            details={"retention_hours": retention_hours, "action": action},
        )
        return row

    async def purge_candidate_immediately(
        self,
        session: AsyncSession,
        *,
        candidate: Candidate,
        trigger: str,
        executed_by: str,
        actor_role: str,
        reason: str,
        as_of: datetime.datetime | None = None,
    ) -> DeletionReceipt:
        """Shred all vault tokens, anonymize candidate record, delete chat messages, and record DeletionReceipt."""
        now = as_of or _utcnow()

        # 1. Shred all vault tokens linked to candidate (by owner_candidate_id or direct token references)
        token_ids = [t for t in (candidate.name_token, candidate.phone_token) if t and t != "ANONYMIZED"]
        vault_rows = (
            await session.execute(
                select(VaultRecord).where(
                    VaultRecord.shredded.is_(False),
                    or_(
                        VaultRecord.owner_candidate_id == candidate.id,
                        VaultRecord.token.in_(token_ids) if token_ids else False,
                    ),
                )
            )
        ).scalars().all()
        for vr in vault_rows:
            await self.vault.shred_record(vr, as_of=now)

        # 2. Delete / scrub associated raw chat messages
        chat_rows = (
            await session.execute(
                select(ChatMessage).where(
                    ChatMessage.candidate_id == candidate.id,
                    ChatMessage.deleted_at.is_(None),
                )
            )
        ).scalars().all()
        for msg in chat_rows:
            msg.redacted_text = f"[DELETED:{trigger}]"
            msg.encrypted_raw_b64 = None
            msg.deleted_at = now

        # 3. Anonymize candidate record
        candidate.name_token = "ANONYMIZED"
        candidate.phone_token = "ANONYMIZED"
        candidate.birth_ym = None
        candidate.area_text = "ANONYMIZED"
        candidate.start_text = None
        candidate.experience_text = None
        candidate.anonymized_at = now
        candidate.updated_at = now

        # 4. Append immutable audit entry
        audit_entry = await self.audit.record(
            session,
            actor_id=executed_by,
            actor_role=actor_role,
            action="delete",
            resource_type="candidate",
            resource_id=candidate.id,
            city_id=candidate.city_id,
            station_id=candidate.station_id,
            outcome="allowed",
            reason=reason,
            details={
                "trigger": trigger,
                "shredded_tokens": len(vault_rows),
                "deleted_messages": len(chat_rows),
                "as_of": now.isoformat(),
            },
        )

        # 5. Persist deletion receipt
        receipt = DeletionReceipt(
            target_type="minor_profile" if trigger == "minor_24h" else "candidate",
            target_id=candidate.id,
            trigger=trigger,
            shredded_tokens_count=len(vault_rows),
            deleted_messages_count=len(chat_rows),
            executed_by=executed_by,
            audit_seq=audit_entry.seq,
            executed_at=now,
        )
        session.add(receipt)
        await session.flush()
        return receipt

    async def run_sweep(
        self,
        session: AsyncSession,
        *,
        executed_by: str,
        actor_role: str,
        as_of: datetime.datetime | None = None,
    ) -> dict:
        """Execute scheduled retention sweep at timestamp `as_of` (supports time fast-forward testing)."""
        now = as_of.replace(tzinfo=None) if (as_of and as_of.tzinfo) else (as_of or _utcnow())
        receipt_ids: list[str] = []
        expired_candidates = 0
        expired_minors = 0
        expired_chats = 0
        shredded_tokens = 0

        # 1. Expired candidates (minor <=24h and non-hired 90d)
        cand_rows = (
            await session.execute(
                select(Candidate).where(
                    Candidate.anonymized_at.is_(None),
                    Candidate.retention_until.is_not(None),
                    Candidate.retention_until <= now,
                )
            )
        ).scalars().all()

        for cand in cand_rows:
            if cand.status == "hired" and not cand.is_minor:
                continue
            trigger = "minor_24h" if cand.is_minor else "ttl_expired"
            receipt = await self.purge_candidate_immediately(
                session,
                candidate=cand,
                trigger=trigger,
                executed_by=executed_by,
                actor_role=actor_role,
                reason=f"Retention policy sweep ({trigger})",
                as_of=now,
            )
            receipt_ids.append(receipt.id)
            shredded_tokens += receipt.shredded_tokens_count
            expired_chats += receipt.deleted_messages_count
            if cand.is_minor:
                expired_minors += 1
            else:
                expired_candidates += 1

        # 2. Standalone expired chat messages (30d policy)
        orphan_chats = (
            await session.execute(
                select(ChatMessage).where(
                    ChatMessage.deleted_at.is_(None),
                    ChatMessage.retention_until <= now,
                )
            )
        ).scalars().all()
        if orphan_chats:
            for msg in orphan_chats:
                msg.redacted_text = "[DELETED:ttl_expired]"
                msg.encrypted_raw_b64 = None
                msg.deleted_at = now
            audit_entry = await self.audit.record(
                session,
                actor_id=executed_by,
                actor_role=actor_role,
                action="delete",
                resource_type="chat_message_batch",
                resource_id=f"batch_{len(orphan_chats)}",
                outcome="allowed",
                reason="Chat transcript 30-day retention sweep",
                details={"deleted_messages": len(orphan_chats), "as_of": now.isoformat()},
            )
            chat_receipt = DeletionReceipt(
                target_type="chat_message",
                target_id=f"batch_{len(orphan_chats)}",
                trigger="ttl_expired",
                shredded_tokens_count=0,
                deleted_messages_count=len(orphan_chats),
                executed_by=executed_by,
                audit_seq=audit_entry.seq,
                executed_at=now,
            )
            session.add(chat_receipt)
            await session.flush()
            receipt_ids.append(chat_receipt.id)
            expired_chats += len(orphan_chats)

        # 3. Standalone expired vault records not tied to an already-anonymized candidate
        orphan_vault = (
            await session.execute(
                select(VaultRecord).where(
                    VaultRecord.shredded.is_(False),
                    VaultRecord.retention_until.is_not(None),
                    VaultRecord.retention_until <= now,
                )
            )
        ).scalars().all()
        for vr in orphan_vault:
            await self.vault.shred_record(vr, as_of=now)
            audit_entry = await self.audit.record(
                session,
                actor_id=executed_by,
                actor_role=actor_role,
                action="delete",
                resource_type="vault_record",
                resource_id=vr.token,
                city_id=vr.city_id,
                station_id=vr.station_id,
                outcome="allowed",
                reason="Standalone vault record TTL expired",
                details={"trigger": "minor_24h" if vr.is_minor else "ttl_expired"},
            )
            vr_receipt = DeletionReceipt(
                target_type="vault_record",
                target_id=vr.token,
                trigger="minor_24h" if vr.is_minor else "ttl_expired",
                shredded_tokens_count=1,
                deleted_messages_count=0,
                executed_by=executed_by,
                audit_seq=audit_entry.seq,
                executed_at=now,
            )
            session.add(vr_receipt)
            await session.flush()
            receipt_ids.append(vr_receipt.id)
            shredded_tokens += 1

        return {
            "as_of": now,
            "expired_candidates_anonymized": expired_candidates,
            "expired_minors_purged": expired_minors,
            "expired_chat_messages_deleted": expired_chats,
            "shredded_vault_tokens": shredded_tokens,
            "receipt_ids": receipt_ids,
        }
