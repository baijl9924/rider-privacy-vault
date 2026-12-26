#!/usr/bin/env python3
"""Automated OWASP Top 10 & Penetration Self-Test Suite (AC #7)."""

from __future__ import annotations

import asyncio
import base64
import json
import pathlib
import sqlite3
import sys
import tempfile

import httpx
import jwt

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
PKG = ROOT / "packages" / "pii_redactor"
if str(PKG) not in sys.path:
    sys.path.insert(0, str(PKG))

from app.config import Settings
from app.main import create_app
from app.security.auth import create_staff_jwt
from app.security.crypto import sign_webhook_payload, verify_webhook_signature


async def run_pentest() -> dict:
    results = []

    with tempfile.TemporaryDirectory() as tmpdir:
        db_file = pathlib.Path(tmpdir) / "pentest.db"
        kms_file = pathlib.Path(tmpdir) / "kms.json"
        cfg = Settings(
            environment="development",
            database_url=f"sqlite+aiosqlite:///{db_file}",
            kms_keystore_path=str(kms_file),
            jwt_secret="pentest-super-secret-key-at-least-32-bytes-long",
            webhook_signing_secret="pentest-webhook-hmac-secret-key",
            anomaly_view_threshold=3,
        )
        app = create_app(cfg)

        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                admin_jwt = create_staff_jwt(secret=cfg.jwt_secret, user_id="admin1", role="admin", cities=["*"], stations=["*"])
                rec_bj = create_staff_jwt(secret=cfg.jwt_secret, user_id="rec_bj", role="recruiter", cities=["bj"], stations=["bj_st1"])
                aud_jwt = create_staff_jwt(secret=cfg.jwt_secret, user_id="aud1", role="auditor", cities=["*"], stations=["*"])

                # 1. A01 Broken Access Control: Cross-city IDOR attempt
                create_res = await client.post(
                    "/api/v1/candidates",
                    headers={"Authorization": f"Bearer {admin_jwt}"},
                    json={"name": "赵子轩", "phone": "13900112233", "city_id": "sh", "station_id": "sh_st1", "birth_ym": "1995-05"},
                )
                sh_cand_id = create_res.json()["id"]
                idor_res = await client.get(
                    f"/api/v1/candidates/{sh_cand_id}",
                    headers={"Authorization": f"Bearer {rec_bj}"},
                )
                results.append(
                    {
                        "id": "PT-01",
                        "owasp": "A01:2021 Broken Access Control",
                        "test": "Cross-city IDOR (BJ recruiter accessing SH candidate)",
                        "expected": "HTTP 403 SCOPE_DENIED",
                        "actual": f"HTTP {idor_res.status_code} {idor_res.json().get('code')}",
                        "passed": idor_res.status_code == 403 and idor_res.json().get("code") == "SCOPE_DENIED",
                    }
                )

                # 2. A01: Privilege escalation — Auditor attempting detokenize
                phone_tok = create_res.json()["phone_token"]
                esc_res = await client.post(
                    "/api/v1/vault/detokenize",
                    headers={"Authorization": f"Bearer {aud_jwt}"},
                    json={"token": phone_tok, "reason": "Unauthorized auditor check"},
                )
                results.append(
                    {
                        "id": "PT-02",
                        "owasp": "A01:2021 Broken Access Control",
                        "test": "Auditor attempting plaintext detokenize",
                        "expected": "HTTP 403 FORBIDDEN_ROLE",
                        "actual": f"HTTP {esc_res.status_code} {esc_res.json().get('code')}",
                        "passed": esc_res.status_code == 403 and esc_res.json().get("code") == "FORBIDDEN_ROLE",
                    }
                )

                # 3. A02 Cryptographic Failures: Direct DB file & SQL table inspection for plaintext leakage
                conn = sqlite3.connect(db_file)
                raw_dump = "\n".join(conn.iterdump())
                conn.close()
                raw_bytes = db_file.read_bytes()
                leaked_in_db = ("13900112233" in raw_dump) or ("赵子轩" in raw_dump) or (b"13900112233" in raw_bytes)
                results.append(
                    {
                        "id": "PT-03",
                        "owasp": "A02:2021 Cryptographic Failures",
                        "test": "Raw SQLite file & SQL dump inspection for plaintext PII",
                        "expected": "Zero occurrences of plaintext phone/name in DB",
                        "actual": "0 occurrences found" if not leaked_in_db else "PLAINTEXT LEAKED",
                        "passed": not leaked_in_db,
                    }
                )

                # 4. A03 Injection: SQL Injection attempt in candidate query & vault token lookup
                sqli_payload = "' OR '1'='1' UNION SELECT * FROM vault_records --"
                sqli_res = await client.get(
                    "/api/v1/candidates",
                    params={"city_id": sqli_payload},
                    headers={"Authorization": f"Bearer {admin_jwt}"},
                )
                results.append(
                    {
                        "id": "PT-04",
                        "owasp": "A03:2021 Injection",
                        "test": "SQLi payload in /api/v1/candidates?city_id=...",
                        "expected": "Parameterized query returns empty list [] (no SQL error / no dump)",
                        "actual": f"HTTP {sqli_res.status_code}, rows={len(sqli_res.json())}",
                        "passed": sqli_res.status_code == 200 and sqli_res.json() == [],
                    }
                )

                # 5. A04 Insecure Design: Self-approval separation-of-duties bypass attempt
                ops_sh = create_staff_jwt(secret=cfg.jwt_secret, user_id="ops_sh_1", role="ops", cities=["sh"], stations=["*"])
                ap_req = await client.post(
                    "/api/v1/approvals",
                    headers={"Authorization": f"Bearer {ops_sh}"},
                    json={"action_type": "detokenize", "target_resource": phone_tok, "reason": "Verify contact", "city_id": "sh", "station_id": "sh_st1"},
                )
                ap_id = ap_req.json()["id"]
                self_ap = await client.post(
                    f"/api/v1/approvals/{ap_id}/decide",
                    headers={"Authorization": f"Bearer {ops_sh}"},
                    json={"decision": "approved", "note": "Self-approve attempt"},
                )
                results.append(
                    {
                        "id": "PT-05",
                        "owasp": "A04:2021 Insecure Design",
                        "test": "Requester attempting to self-approve PII detokenize ticket",
                        "expected": "HTTP 403 SELF_APPROVAL_FORBIDDEN",
                        "actual": f"HTTP {self_ap.status_code} {self_ap.json().get('code')}",
                        "passed": self_ap.status_code == 403 and self_ap.json().get("code") == "SELF_APPROVAL_FORBIDDEN",
                    }
                )

                # 6. A05 Security Misconfiguration: Security response headers & no stack trace
                hdrs = create_res.headers
                has_sec_hdrs = (
                    hdrs.get("x-content-type-options") == "nosniff"
                    and hdrs.get("x-frame-options") == "DENY"
                    and hdrs.get("cache-control") == "no-store"
                )
                results.append(
                    {
                        "id": "PT-06",
                        "owasp": "A05:2021 Security Misconfiguration",
                        "test": "HTTP hardening headers (nosniff, X-Frame-Options: DENY, Cache-Control: no-store)",
                        "expected": "All hardening headers present",
                        "actual": f"nosniff={hdrs.get('x-content-type-options')}, frame={hdrs.get('x-frame-options')}, cache={hdrs.get('cache-control')}",
                        "passed": has_sec_hdrs,
                    }
                )

                # 7. A07 Identification & Authentication Failures: JWT alg=none forgery + wrong secret
                header_b64 = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
                payload_b64 = base64.urlsafe_b64encode(
                    b'{"sub":"hacker","token_type":"staff","role":"admin","cities":["*"],"stations":["*"],"iat":1700000000,"exp":9999999999}'
                ).decode().rstrip("=")
                none_jwt = f"{header_b64}.{payload_b64}."
                none_res = await client.get("/api/v1/kms/status", headers={"Authorization": f"Bearer {none_jwt}"})
                bad_sig_jwt = jwt.encode(
                    {"sub": "hacker", "token_type": "staff", "role": "admin", "iat": 1700000000, "exp": 9999999999},
                    "wrong-secret-key-at-least-32-bytes-long!",
                    algorithm="HS256",
                )
                bad_sig_res = await client.get("/api/v1/kms/status", headers={"Authorization": f"Bearer {bad_sig_jwt}"})
                results.append(
                    {
                        "id": "PT-07",
                        "owasp": "A07:2021 Identification & Auth Failures",
                        "test": "Forged JWT (alg=none & invalid HMAC signature)",
                        "expected": "Both rejected with HTTP 401",
                        "actual": f"alg=none -> {none_res.status_code}, bad_sig -> {bad_sig_res.status_code}",
                        "passed": none_res.status_code == 401 and bad_sig_res.status_code == 401,
                    }
                )

                # 8. A08 Software & Data Integrity Failures: Tampered Webhook HMAC + Audit Log Tampering
                ts = "2026-12-26T00:00:00Z"
                body = b'{"event_type":"candidate.created","data":{"id":"1"}}'
                good_sig = "sha256=" + sign_webhook_payload(cfg.webhook_signing_secret, ts, body)
                tampered_body = b'{"event_type":"candidate.created","data":{"id":"2"}}'
                sig_ok = verify_webhook_signature(cfg.webhook_signing_secret, ts, body, good_sig)
                sig_reject = not verify_webhook_signature(cfg.webhook_signing_secret, ts, tampered_body, good_sig)
                results.append(
                    {
                        "id": "PT-08",
                        "owasp": "A08:2021 Software & Data Integrity Failures",
                        "test": "HMAC-SHA256 webhook signature rejects tampered payload",
                        "expected": "Valid payload passes, tampered payload fails verification",
                        "actual": f"valid={sig_ok}, tampered_rejected={sig_reject}",
                        "passed": sig_ok and sig_reject,
                    }
                )

                # 9. A09 Security Logging & Monitoring Failures: Direct SQL audit tamper detection
                conn = sqlite3.connect(db_file)
                conn.execute("UPDATE audit_logs SET reason = 'FORGED_REASON' WHERE seq = 2")
                conn.commit()
                conn.close()
                ver_res = await client.get("/api/v1/audit/verify", headers={"Authorization": f"Bearer {aud_jwt}"})
                vdata = ver_res.json()
                tampered_seqs = [i["seq"] for i in vdata.get("issues", [])]
                results.append(
                    {
                        "id": "PT-09",
                        "owasp": "A09:2021 Security Logging & Monitoring",
                        "test": "Direct SQL modification of audit_logs row seq=2 detected by hash chain",
                        "expected": "valid=false and seq=2 pinpointed",
                        "actual": f"valid={vdata.get('valid')}, flagged_seqs={tampered_seqs}",
                        "passed": (not vdata.get("valid")) and (2 in tampered_seqs),
                    }
                )

                # 10. LLM PII Leakage Prevention: Agent session redacts PII before LLM call
                sess_res = await client.post("/api/v1/agent/sessions")
                sid = sess_res.json()["session_id"]
                stok = sess_res.json()["session_token"]
                msg_res = await client.post(
                    f"/api/v1/agent/sessions/{sid}/messages",
                    headers={"X-Session-Token": stok},
                    json={"text": "我叫张明远，手机138-1234-5678，住北京市朝阳区望京SOHO T1座1205室"},
                )
                red_prompt = msg_res.json()["redacted_input_sent_to_llm"]
                no_leak = (
                    "张明远" not in red_prompt
                    and "138-1234-5678" not in red_prompt
                    and "1205室" not in red_prompt
                    and "〔姓名_1〕" in red_prompt
                    and "〔手机号_1〕" in red_prompt
                )
                results.append(
                    {
                        "id": "PT-10",
                        "owasp": "LLM06:2025 Sensitive Information Disclosure",
                        "test": "Outbound LLM prompt redacts name, phone, detailed address into 〔类型_序号〕",
                        "expected": "Zero raw PII in redacted_input_sent_to_llm",
                        "actual": red_prompt,
                        "passed": no_leak,
                    }
                )

    passed = sum(1 for r in results if r["passed"])
    return {
        "total_checks": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "status": "PASS" if passed == len(results) else "FAIL",
        "results": results,
    }


def main() -> int:
    report = asyncio.run(run_pentest())
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
