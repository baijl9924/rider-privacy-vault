"""Append-only SHA-256 hash-chained audit ledger, tamper detector, and anomaly alerting."""

from __future__ import annotations

import asyncio
import datetime
import hashlib
import json
import time
from collections import defaultdict, deque
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.db.models import AuditLog, SecurityAlert

GENESIS_HASH = "0" * 64


def compute_audit_entry_hash(
    *,
    seq: int,
    event_id: str,
    timestamp: str,
    actor_id: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    city_id: str | None,
    station_id: str | None,
    outcome: str,
    reason: str,
    details_json: str,
    prev_hash: str,
) -> str:
    """Compute canonical deterministic SHA-256 hash over every immutable audit field."""
    canonical = json.dumps(
        {
            "seq": seq,
            "event_id": event_id,
            "timestamp": timestamp,
            "actor_id": actor_id,
            "actor_role": actor_role,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "city_id": city_id,
            "station_id": station_id,
            "outcome": outcome,
            "reason": reason,
            "details_json": details_json,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class SlidingWindowTracker:
    """Sliding-window event counter with Redis sorted-set backend and in-memory fallback."""

    def __init__(self, redis_url: str | None = None) -> None:
        self._redis_url = redis_url
        self._redis = None
        self._mem: dict[str, deque[float]] = defaultdict(deque)
        if redis_url:
            try:
                import redis.asyncio as aioredis

                self._redis = aioredis.from_url(redis_url, decode_responses=True)
            except Exception:
                self._redis = None

    async def hit(self, key: str, window_seconds: int) -> int:
        now = time.time()
        cutoff = now - window_seconds
        if self._redis is not None:
            try:
                rkey = f"anomaly:{key}"
                pipe = self._redis.pipeline()
                pipe.zadd(rkey, {f"{now:.6f}-{time.monotonic_ns()}": now})
                pipe.zremrangebyscore(rkey, "-inf", cutoff)
                pipe.zcard(rkey)
                pipe.expire(rkey, window_seconds + 60)
                _, _, count, _ = await pipe.execute()
                return int(count)
            except Exception:
                # Graceful fallback to in-memory counter if Redis is unavailable
                pass

        dq = self._mem[key]
        dq.append(now)
        while dq and dq[0] < cutoff:
            dq.popleft()
        return len(dq)

    async def close(self) -> None:
        if self._redis is not None:
            try:
                await self._redis.aclose()
            except Exception:
                pass


class AuditService:
    """Append-only hash-chain audit logger with real-time anomaly detection."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._lock = asyncio.Lock()
        self.tracker = SlidingWindowTracker(settings.redis_url)

    async def record(
        self,
        session: AsyncSession,
        *,
        actor_id: str,
        actor_role: str,
        action: str,
        resource_type: str,
        resource_id: str,
        outcome: str = "allowed",
        reason: str = "",
        city_id: str | None = None,
        station_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditLog:
        """Append a single tamper-evident entry to the hash chain and check anomaly rules."""
        async with self._lock:
            last_row = (
                await session.execute(select(AuditLog).order_by(desc(AuditLog.seq)).limit(1))
            ).scalar_one_or_none()

            next_seq = 1 if last_row is None else last_row.seq + 1
            prev_hash = GENESIS_HASH if last_row is None else last_row.entry_hash
            ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
            details_json = json.dumps(details or {}, sort_keys=True, ensure_ascii=False, separators=(",", ":"))

            import uuid

            event_id = str(uuid.uuid4())
            entry_hash = compute_audit_entry_hash(
                seq=next_seq,
                event_id=event_id,
                timestamp=ts,
                actor_id=actor_id,
                actor_role=actor_role,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
                city_id=city_id,
                station_id=station_id,
                outcome=outcome,
                reason=reason,
                details_json=details_json,
                prev_hash=prev_hash,
            )

            entry = AuditLog(
                seq=next_seq,
                event_id=event_id,
                timestamp=ts,
                actor_id=actor_id,
                actor_role=actor_role,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
                city_id=city_id,
                station_id=station_id,
                outcome=outcome,
                reason=reason,
                details_json=details_json,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )
            session.add(entry)
            await session.flush()

            # Check anomaly detection rules in sliding window
            await self._evaluate_anomalies(
                session,
                actor_id=actor_id,
                actor_role=actor_role,
                action=action,
                resource_type=resource_type,
                outcome=outcome,
            )
            return entry

    async def _evaluate_anomalies(
        self,
        session: AsyncSession,
        *,
        actor_id: str,
        actor_role: str,
        action: str,
        resource_type: str,
        outcome: str,
    ) -> None:
        win = self.settings.anomaly_window_seconds
        if outcome == "denied":
            cnt = await self.tracker.hit(f"denied:{actor_id}", win)
            if cnt >= self.settings.anomaly_denied_threshold:
                session.add(
                    SecurityAlert(
                        alert_type="denied_spike",
                        severity="high",
                        actor_id=actor_id,
                        actor_role=actor_role,
                        window_seconds=win,
                        event_count=cnt,
                        threshold=self.settings.anomaly_denied_threshold,
                        summary=f"Actor '{actor_id}' triggered {cnt} denied access attempts within {win}s.",
                    )
                )
        elif action == "view" and resource_type == "vault_record":
            cnt = await self.tracker.hit(f"view:{actor_id}", win)
            if cnt >= self.settings.anomaly_view_threshold:
                session.add(
                    SecurityAlert(
                        alert_type="burst_view",
                        severity="high",
                        actor_id=actor_id,
                        actor_role=actor_role,
                        window_seconds=win,
                        event_count=cnt,
                        threshold=self.settings.anomaly_view_threshold,
                        summary=f"Actor '{actor_id}' performed {cnt} plaintext PII views within {win}s (threshold={self.settings.anomaly_view_threshold}).",
                    )
                )
        elif action == "export":
            cnt = await self.tracker.hit(f"export:{actor_id}", win)
            if cnt >= self.settings.anomaly_export_threshold:
                session.add(
                    SecurityAlert(
                        alert_type="burst_export",
                        severity="critical",
                        actor_id=actor_id,
                        actor_role=actor_role,
                        window_seconds=win,
                        event_count=cnt,
                        threshold=self.settings.anomaly_export_threshold,
                        summary=f"Actor '{actor_id}' performed {cnt} bulk exports within {win}s (threshold={self.settings.anomaly_export_threshold}).",
                    )
                )

    async def verify_chain(self, session: AsyncSession) -> dict[str, Any]:
        """Walk the entire audit ledger and pinpoint any tampered row, broken link, or deleted gap."""
        rows = (await session.execute(select(AuditLog).order_by(AuditLog.seq.asc()))).scalars().all()
        issues: list[dict[str, Any]] = []
        expected_prev = GENESIS_HASH
        expected_seq = 1

        for row in rows:
            if row.seq != expected_seq:
                issues.append(
                    {
                        "seq": expected_seq,
                        "event_id": None,
                        "issue_type": "sequence_gap",
                        "detail": f"Expected seq={expected_seq} but encountered seq={row.seq} (possible row deletion).",
                    }
                )
                expected_seq = row.seq

            if row.prev_hash != expected_prev:
                issues.append(
                    {
                        "seq": row.seq,
                        "event_id": row.event_id,
                        "issue_type": "prev_hash_broken",
                        "detail": f"Row seq={row.seq} prev_hash does not match preceding entry_hash.",
                    }
                )

            recomputed = compute_audit_entry_hash(
                seq=row.seq,
                event_id=row.event_id,
                timestamp=row.timestamp,
                actor_id=row.actor_id,
                actor_role=row.actor_role,
                action=row.action,
                resource_type=row.resource_type,
                resource_id=row.resource_id,
                city_id=row.city_id,
                station_id=row.station_id,
                outcome=row.outcome,
                reason=row.reason,
                details_json=row.details_json,
                prev_hash=row.prev_hash,
            )
            if recomputed != row.entry_hash:
                issues.append(
                    {
                        "seq": row.seq,
                        "event_id": row.event_id,
                        "issue_type": "hash_mismatch",
                        "detail": f"Row seq={row.seq} (event_id={row.event_id}) content was modified after write.",
                    }
                )

            expected_prev = row.entry_hash
            expected_seq += 1

        return {
            "valid": len(issues) == 0,
            "checked_count": len(rows),
            "last_seq": rows[-1].seq if rows else 0,
            "issues": issues,
        }
