"""Redaction (`〔类型_序号〕`) and controlled reversible restoration engine."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field

from pii_redactor.detector import PIIDetector, PIIEntity, PIIType
from pii_redactor.patterns import mask_value

_PLACEHOLDER_RE = re.compile(r"〔(姓名|手机号|身份证号|银行卡号|详细地址)_(\d+)〕")


@dataclass
class RedactionResult:
    """Structured output of redacting a text payload."""

    redacted_text: str
    entities: list[PIIEntity] = field(default_factory=list)
    placeholder_map: dict[str, dict[str, str]] = field(default_factory=dict)
    counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "redacted_text": self.redacted_text,
            "entities": [
                {
                    "type": e.pii_type.value,
                    "text": e.text,
                    "start": e.start,
                    "end": e.end,
                    "normalized": e.normalized,
                    "confidence": e.confidence,
                }
                for e in self.entities
            ],
            "placeholder_map": self.placeholder_map,
            "counts": self.counts,
        }


class PIIRedactor:
    """Replaces PII spans with `〔类型_序号〕` placeholders and supports controlled restoration."""

    def __init__(self, detector: PIIDetector | None = None) -> None:
        self.detector = detector or PIIDetector()

    def redact(
        self,
        text: str,
        existing_map: dict[str, dict[str, str]] | None = None,
    ) -> RedactionResult:
        """Detect and replace PII spans with `〔类型_序号〕` placeholders.

        Identical normalized entities within a session reuse the same placeholder index.
        """
        entities = self.detector.detect(text)
        placeholder_map: dict[str, dict[str, str]] = {}
        reverse_lookup: dict[tuple[str, str], str] = {}
        counters: dict[str, int] = defaultdict(int)

        if existing_map:
            for ph, meta in existing_map.items():
                placeholder_map[ph] = dict(meta)
                t = meta["type"]
                reverse_lookup[(t, meta["normalized"])] = ph
                m = _PLACEHOLDER_RE.fullmatch(ph)
                if m:
                    counters[t] = max(counters[t], int(m.group(2)))

        if not entities:
            return RedactionResult(
                redacted_text=text,
                entities=[],
                placeholder_map=placeholder_map,
                counts={},
            )

        out_parts: list[str] = []
        cursor = 0
        counts: dict[str, int] = defaultdict(int)

        for ent in entities:
            out_parts.append(text[cursor : ent.start])
            key = (ent.pii_type.value, ent.normalized)
            if key in reverse_lookup:
                ph = reverse_lookup[key]
            else:
                counters[ent.pii_type.value] += 1
                ph = f"〔{ent.pii_type.value}_{counters[ent.pii_type.value]}〕"
                reverse_lookup[key] = ph
                placeholder_map[ph] = {
                    "type": ent.pii_type.value,
                    "value": ent.text,
                    "normalized": ent.normalized,
                    "masked": mask_value(ent.pii_type.value, ent.text),
                }
            out_parts.append(ph)
            counts[ent.pii_type.value] += 1
            cursor = ent.end

        out_parts.append(text[cursor:])
        return RedactionResult(
            redacted_text="".join(out_parts),
            entities=entities,
            placeholder_map=placeholder_map,
            counts=dict(counts),
        )

    def restore(
        self,
        redacted_text: str,
        placeholder_map: dict[str, dict[str, str]],
        *,
        authorized: bool = False,
        allowed_types: set[str] | None = None,
        masked_only: bool = False,
        audit_hook: Callable[[list[str], bool], None] | None = None,
    ) -> str:
        """Controlled restoration of `〔类型_序号〕` placeholders.

        Requires `authorized=True` when `masked_only=False` so callers cannot
        accidentally re-inject plaintext PII without an explicit authorization check.
        """
        if not masked_only and not authorized:
            if audit_hook:
                audit_hook([], False)
            raise PermissionError("Explicit authorization is required to restore plaintext PII.")

        restored_keys: list[str] = []

        def _repl(match: re.Match[str]) -> str:
            ph = match.group(0)
            pii_type = match.group(1)
            meta = placeholder_map.get(ph)
            if not meta:
                return ph
            if allowed_types is not None and pii_type not in allowed_types:
                return ph
            restored_keys.append(ph)
            if masked_only:
                return meta.get("masked") or mask_value(pii_type, meta["value"])
            return meta["value"]

        result = _PLACEHOLDER_RE.sub(_repl, redacted_text)
        if audit_hook:
            audit_hook(restored_keys, True)
        return result

    def assert_no_high_risk_pii(self, text: str) -> list[PIIEntity]:
        """Return any unredacted phone/ID/bank-card entities remaining before an LLM call."""
        remaining = [
            e
            for e in self.detector.detect(text)
            if e.pii_type in (PIIType.PHONE, PIIType.ID_CARD, PIIType.BANK_CARD)
        ]
        return remaining
