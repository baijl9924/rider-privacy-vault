"""OpenAI-compatible LLM Guardrail Client ensuring mandatory PII redaction before model inference."""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from pii_redactor import PIIRedactor

from app.config import Settings


@dataclass
class GuardedLLMResponse:
    redacted_user_prompt: str
    model_reply: str
    entities_redacted: int
    provider_used: str


class LLMGuardService:
    """Guarantees NO raw PII ever crosses the boundary to any external or local OpenAI-compatible LLM."""

    def __init__(self, settings: Settings, redactor: PIIRedactor | None = None) -> None:
        self.settings = settings
        self.redactor = redactor or PIIRedactor()

    async def chat_completion(
        self,
        user_text: str,
        *,
        system_prompt: str = "你是骑手招聘信息收集助手，仅基于脱敏文本礼貌回复求职者，不索取多余敏感信息。",
    ) -> GuardedLLMResponse:
        # Step 1: Mandatory PII redaction BEFORE model call
        red = self.redactor.redact(user_text)
        safe_prompt = red.redacted_text

        # Step 2: Outbound leak gate — double check no high-risk PII slipped through
        leaked = self.redactor.assert_no_high_risk_pii(safe_prompt)
        if leaked:
            raise RuntimeError(f"Outbound PII leak guard blocked unredacted entities: {[e.pii_type.value for e in leaked]}")

        # Step 3: Local mock (default) or configurable OpenAI-compatible endpoint (vLLM / DeepSeek / Qwen)
        if self.settings.llm_provider == "openai_compatible" and self.settings.llm_base_url:
            headers = {"Content-Type": "application/json"}
            if self.settings.llm_api_key:
                headers["Authorization"] = f"Bearer {self.settings.llm_api_key}"
            body = {
                "model": self.settings.llm_model,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": safe_prompt},
                ],
                "temperature": 0.2,
            }
            async with httpx.AsyncClient(timeout=20.0) as client:
                resp = await client.post(
                    f"{self.settings.llm_base_url.rstrip('/')}/chat/completions",
                    json=body,
                    headers=headers,
                )
                resp.raise_for_status()
                data = resp.json()
                reply = data["choices"][0]["message"]["content"]
            return GuardedLLMResponse(
                redacted_user_prompt=safe_prompt,
                model_reply=reply,
                entities_redacted=len(red.entities),
                provider_used=f"openai_compatible:{self.settings.llm_model}",
            )

        # Deterministic local mock LLM (zero external network calls; never sends synthetic PII abroad)
        reply = (
            "已安全接收并脱敏记录您的信息。"
            "请问您意向全职还是兼职？是否自备电动车？"
        )
        return GuardedLLMResponse(
            redacted_user_prompt=safe_prompt,
            model_reply=reply,
            entities_redacted=len(red.entities),
            provider_used="local_mock",
        )
