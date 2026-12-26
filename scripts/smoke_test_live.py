#!/usr/bin/env python3
"""Live HTTP smoke test against a running Rider Privacy Vault instance (local uvicorn or Docker Compose)."""

from __future__ import annotations

import argparse
import json
import sys

import httpx


def main() -> int:
    parser = argparse.ArgumentParser(description="Run end-to-end live HTTP smoke test.")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000", help="Running API base URL.")
    args = parser.parse_args()

    with httpx.Client(base_url=args.base_url.rstrip("/"), timeout=15.0) as client:
        # 1. Healthz & OpenAPI
        h = client.get("/healthz")
        assert h.status_code == 200 and h.json()["status"] == "ok", f"healthz failed: {h.text}"
        spec = client.get("/openapi.json")
        assert spec.status_code == 200 and "/api/v1/vault/tokenize" in spec.json()["paths"]

        # 2. Issue staff JWTs
        admin_tok = client.post(
            "/api/v1/auth/staff/token",
            json={"user_id": "smoke_admin", "role": "admin", "cities": ["*"], "stations": ["*"]},
        ).json()["access_token"]
        aud_tok = client.post(
            "/api/v1/auth/staff/token",
            json={"user_id": "smoke_auditor", "role": "auditor", "cities": ["*"], "stations": ["*"]},
        ).json()["access_token"]

        # 3. Tokenize -> KMS Rotate -> Detokenize old token
        t_resp = client.post(
            "/api/v1/vault/tokenize",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"type": "phone", "value": "13812348000", "city_id": "bj", "station_id": "bj_s1"},
        )
        assert t_resp.status_code == 200, t_resp.text
        t_data = t_resp.json()
        assert t_data["masked"] == "138****8000"

        rot = client.post("/api/v1/kms/rotate", headers={"Authorization": f"Bearer {admin_tok}"})
        assert rot.status_code == 200 and rot.json()["new_version"] > rot.json()["previous_version"]

        d_resp = client.post(
            "/api/v1/vault/detokenize",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"token": t_data["token"], "reason": "Live smoke test post-rotation verification"},
        )
        assert d_resp.status_code == 200 and d_resp.json()["value"] == "13812348000"

        # 4. Redaction endpoint
        r_resp = client.post(
            "/api/v1/redact",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={"text": "你好我叫王志浩，电话138-1234-8000，住北京市朝阳区望京SOHO T1座1205室"},
        )
        assert r_resp.status_code == 200
        assert "〔姓名_1〕" in r_resp.json()["redacted_text"]
        assert "〔手机号_1〕" in r_resp.json()["redacted_text"]

        # 5. Audit chain verification
        v_resp = client.get("/api/v1/audit/verify", headers={"Authorization": f"Bearer {aud_tok}"})
        assert v_resp.status_code == 200 and v_resp.json()["valid"] is True

        print(
            json.dumps(
                {
                    "status": "PASS",
                    "base_url": args.base_url,
                    "openapi_paths": len(spec.json()["paths"]),
                    "masked_phone": t_data["masked"],
                    "kms_rotated_to": rot.json()["new_version"],
                    "audit_checked_entries": v_resp.json()["checked_count"],
                    "audit_chain_valid": v_resp.json()["valid"],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
