"""Tests for Module 1: PII Vault (AES-256-GCM / SM4-GCM), direct DB no-plaintext assertion, KMS rotation, AC #1 & #3."""

from __future__ import annotations

import base64
import json
import sqlite3

import httpx
import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from app.security.kms import HashiCorpVaultKMSAdapter


async def test_tokenize_detokenize_and_direct_db_no_plaintext(test_env):
    client = test_env["client"]
    admin = test_env["staff_headers"]("admin_1", "admin")

    # Tokenize synthetic name and phone
    r_name = await client.post(
        "/api/v1/vault/tokenize",
        headers=admin,
        json={"type": "name", "value": "王志浩", "city_id": "bj", "station_id": "bj_s1"},
    )
    assert r_name.status_code == 200
    name_data = r_name.json()
    assert name_data["masked"] == "王**"
    assert name_data["algorithm"] == "AES-256-GCM"
    assert name_data["key_version"] == 1

    r_phone = await client.post(
        "/api/v1/vault/tokenize",
        headers=admin,
        json={"type": "phone", "value": "13812348000", "city_id": "bj", "station_id": "bj_s1"},
    )
    assert r_phone.status_code == 200
    phone_data = r_phone.json()
    assert phone_data["masked"] == "138****8000"

    # AC #1: Direct SQL table + raw DB file inspection MUST NOT contain plaintext PII
    conn = sqlite3.connect(test_env["db_file"])
    rows = conn.execute("SELECT * FROM vault_records").fetchall()
    sql_dump = "\n".join(conn.iterdump())
    conn.close()
    assert len(rows) == 2
    assert "王志浩" not in sql_dump
    assert "13812348000" not in sql_dump
    raw_db_bytes = test_env["db_file"].read_bytes()
    assert b"13812348000" not in raw_db_bytes
    assert "王志浩".encode("utf-8") not in raw_db_bytes

    # KMS keystore file is physically separate from the database
    assert test_env["kms_file"].exists()
    assert test_env["kms_file"] != test_env["db_file"]

    # Detokenize succeeds with valid reason
    det = await client.post(
        "/api/v1/vault/detokenize",
        headers=admin,
        json={"token": phone_data["token"], "reason": "Verify interview contact"},
    )
    assert det.status_code == 200
    assert det.json()["value"] == "13812348000"
    assert det.json()["masked"] == "138****8000"


async def test_sm4_gcm_national_cipher_and_standard_vector(test_env):
    # Verify OpenSSL SM4 matches GB/T 32907-2016 standard test vector
    key = bytes.fromhex("0123456789abcdeffedcba9876543210")
    pt = bytes.fromhex("0123456789abcdeffedcba9876543210")
    ct = Cipher(algorithms.SM4(key), modes.ECB()).encryptor()
    out = ct.update(pt) + ct.finalize()
    assert out.hex() == "681edf34d206965e86b3e94f536e4246"

    # End-to-end SM4-GCM vault round-trip
    client = test_env["client"]
    admin = test_env["staff_headers"]("admin_sm4", "admin")
    tok = await client.post(
        "/api/v1/vault/tokenize",
        headers=admin,
        json={"type": "id_card", "value": "110105199003071239", "algorithm": "SM4-GCM", "city_id": "bj", "station_id": "bj_s1"},
    )
    assert tok.status_code == 200
    data = tok.json()
    assert data["algorithm"] == "SM4-GCM"
    assert data["masked"] == "110105********1239"

    det = await client.post(
        "/api/v1/vault/detokenize",
        headers=admin,
        json={"token": data["token"], "reason": "SM4 compliance check"},
    )
    assert det.status_code == 200
    assert det.json()["value"] == "110105199003071239"
    assert det.json()["algorithm"] == "SM4-GCM"


async def test_kms_key_rotation_and_rewrap_preserves_old_data_decryption(test_env):
    """AC #1: After rotating KEK to v2/v3, data encrypted under v1 MUST still decrypt cleanly."""
    client = test_env["client"]
    admin = test_env["staff_headers"]("admin_rot", "admin")

    t1 = (
        await client.post(
            "/api/v1/vault/tokenize",
            headers=admin,
            json={"type": "phone", "value": "13900001111", "city_id": "bj", "station_id": "bj_s1"},
        )
    ).json()
    assert t1["key_version"] == 1

    # Rotate KEK 1 -> 2
    rot1 = (await client.post("/api/v1/kms/rotate", headers=admin)).json()
    assert rot1["previous_version"] == 1
    assert rot1["new_version"] == 2
    assert rot1["available_versions"] == [1, 2]

    # Tokenize new value under v2
    t2 = (
        await client.post(
            "/api/v1/vault/tokenize",
            headers=admin,
            json={"type": "phone", "value": "13900002222", "city_id": "bj", "station_id": "bj_s1"},
        )
    ).json()
    assert t2["key_version"] == 2

    # Rotate again 2 -> 3
    rot2 = (await client.post("/api/v1/kms/rotate", headers=admin)).json()
    assert rot2["new_version"] == 3

    # Old v1 and v2 records still decrypt after rotation to v3
    d1 = await client.post(
        "/api/v1/vault/detokenize",
        headers=admin,
        json={"token": t1["token"], "reason": "Verify v1 after rotate to v3"},
    )
    d2 = await client.post(
        "/api/v1/vault/detokenize",
        headers=admin,
        json={"token": t2["token"], "reason": "Verify v2 after rotate to v3"},
    )
    assert d1.status_code == 200 and d1.json()["value"] == "13900001111"
    assert d2.status_code == 200 and d2.json()["value"] == "13900002222"

    # Re-wrap historical DEKs to v3 and confirm still decryptable
    rw = await client.post("/api/v1/kms/rewrap", headers=admin)
    assert rw.status_code == 200
    assert rw.json()["rewrapped_count"] == 2
    assert rw.json()["target_version"] == 3

    d1_after = await client.post(
        "/api/v1/vault/detokenize",
        headers=admin,
        json={"token": t1["token"], "reason": "Verify v1 after rewrap to v3"},
    )
    assert d1_after.status_code == 200
    assert d1_after.json()["key_version"] == 3
    assert d1_after.json()["value"] == "13900001111"


async def test_detokenize_denied_missing_reason_and_unauthorized_both_audited(test_env):
    """AC #3: Detokenize without permission OR without reason is rejected AND both are written to audit log."""
    client = test_env["client"]
    admin = test_env["staff_headers"]("admin_1", "admin")
    recruiter = test_env["staff_headers"]("rec_1", "recruiter", cities=["bj"], stations=["bj_s1"])
    auditor = test_env["staff_headers"]("aud_1", "auditor")

    tok = (
        await client.post(
            "/api/v1/vault/tokenize",
            headers=admin,
            json={"type": "phone", "value": "13855556666", "city_id": "bj", "station_id": "bj_s1"},
        )
    ).json()["token"]

    # Case A: Missing reason (even by admin) -> 400 + audited
    r_no_reason = await client.post(
        "/api/v1/vault/detokenize",
        headers=admin,
        json={"token": tok, "reason": "   "},
    )
    assert r_no_reason.status_code == 400
    assert r_no_reason.json()["code"] == "REASON_REQUIRED"

    # Case B: Unauthorized (recruiter without approval) -> 403 + audited
    r_no_approval = await client.post(
        "/api/v1/vault/detokenize",
        headers=recruiter,
        json={"token": tok, "reason": "Calling candidate directly"},
    )
    assert r_no_approval.status_code == 403
    assert r_no_approval.json()["code"] == "APPROVAL_REQUIRED"

    # Case C: Auditor forbidden from plaintext -> 403 + audited
    r_aud = await client.post(
        "/api/v1/vault/detokenize",
        headers=auditor,
        json={"token": tok, "reason": "Audit spot check"},
    )
    assert r_aud.status_code == 403
    assert r_aud.json()["code"] == "FORBIDDEN_ROLE"

    # Inspect audit logs to confirm ALL THREE denials were recorded
    logs = (await client.get("/api/v1/audit/logs", headers=auditor, params={"outcome": "denied"})).json()
    deny_codes = {entry["details"].get("deny_code") for entry in logs if entry["resource_id"] == tok}
    assert "REASON_REQUIRED" in deny_codes
    assert "APPROVAL_REQUIRED" in deny_codes
    assert "FORBIDDEN_ROLE" in deny_codes


def test_hashicorp_vault_kms_adapter_protocol(monkeypatch):
    """Verify HashiCorpVaultKMSAdapter speaks exact Vault Transit HTTP API."""
    stored = {}
    version = {"v": 1}

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("X-Vault-Token") == "test-vault-tok"
        path = request.url.path
        if path.endswith("/encrypt/rider-pii-kek"):
            body = json.loads(request.content)
            ct = f"vault:v{version['v']}:{body['plaintext']}"
            stored[ct] = body["plaintext"]
            return httpx.Response(200, json={"data": {"ciphertext": ct, "key_version": version["v"]}})
        if path.endswith("/decrypt/rider-pii-kek"):
            body = json.loads(request.content)
            return httpx.Response(200, json={"data": {"plaintext": stored[body["ciphertext"]]}})
        if path.endswith("/rotate"):
            version["v"] += 1
            return httpx.Response(200, json={"data": {}})
        if path.endswith("/keys/rider-pii-kek"):
            return httpx.Response(
                200,
                json={"data": {"latest_version": version["v"], "keys": {str(i): {} for i in range(1, version["v"] + 1)}}},
            )
        return httpx.Response(404)

    adapter = HashiCorpVaultKMSAdapter("http://vault.mock:8200", "test-vault-tok", "rider-pii-kek")
    monkeypatch.setattr(adapter, "_client", lambda: httpx.Client(transport=httpx.MockTransport(handler), base_url="http://vault.mock:8200", headers={"X-Vault-Token": "test-vault-tok"}))

    dek = b"0123456789abcdef0123456789abcdef"
    ver, wrapped, nonce = adapter.wrap_dek(dek, aad=b"tok_1|phone")
    assert ver == 1 and wrapped.startswith("vault:v1:")
    assert adapter.unwrap_dek(ver, wrapped, nonce, aad=b"tok_1|phone") == dek
    assert adapter.rotate_key() == 2
    assert adapter.list_versions() == [1, 2]
    # Historical v1 wrapped DEK still unwraps after Vault rotation
    assert adapter.unwrap_dek(1, wrapped, nonce, aad=b"tok_1|phone") == dek
