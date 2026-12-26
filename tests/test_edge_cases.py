"""Parametrized & edge-case tests expanding coverage to 45+ scenarios across crypto, RBAC, PII, retention, and DSAR."""

from __future__ import annotations

import base64
import datetime
import json
import subprocess
import sys

import pytest
from cryptography.exceptions import InvalidTag

from pii_redactor import PIIRedactor, mask_address, mask_bank_card, mask_id_card, mask_name, mask_phone, mask_value
from app.security.crypto import aead_decrypt, aead_encrypt, generate_dek
from app.services.retention_service import is_minor_birth_ym


@pytest.mark.parametrize("algorithm", ["AES-256-GCM", "SM4-GCM"])
def test_aead_tampered_ciphertext_or_aad_rejected(algorithm):
    key = generate_dek(algorithm)
    aad = b"tok_test|phone"
    nonce, ct = aead_encrypt(key, b"13812348000", aad=aad, algorithm=algorithm)
    assert aead_decrypt(key, nonce, ct, aad=aad, algorithm=algorithm) == b"13812348000"

    # Flip 1 bit in ciphertext -> InvalidTag
    tampered = bytearray(ct)
    tampered[0] ^= 0x01
    with pytest.raises(InvalidTag):
        aead_decrypt(key, nonce, bytes(tampered), aad=aad, algorithm=algorithm)

    # Wrong AAD -> InvalidTag
    with pytest.raises(InvalidTag):
        aead_decrypt(key, nonce, ct, aad=b"tok_other|phone", algorithm=algorithm)


@pytest.mark.parametrize(
    "pii_type,raw,expected",
    [
        ("phone", "13812348000", "138****8000"),
        ("phone", "+86 139-5555-9999", "139****9999"),
        ("name", "王小明", "王**"),
        ("name", "李明", "李*"),
        ("name", "阿卜杜拉·买买提", "阿**"),
        ("name", "Robert O'Connor", "R***** O*******"),
        ("id_card", "110105199003071239", "110105********1239"),
        ("bank_card", "6222021000259259074", "6222***********9074"),
        ("address", "北京市朝阳区望京SOHO T1座1205室", "北京市朝阳区****"),
    ],
)
def test_masking_matrix(pii_type, raw, expected):
    assert mask_value(pii_type, raw) == expected


@pytest.mark.parametrize(
    "birth_ym,expected_minor",
    [
        ("2012-01", True),
        ("2009-12", True),
        ("2008-06", False),  # 2026-12 - 2008-06 = 18.5y -> adult
        ("1995-03", False),
        (None, False),
        ("invalid", False),
    ],
)
def test_minor_birth_ym_boundary(birth_ym, expected_minor):
    ref = datetime.datetime(2026, 12, 26)
    assert is_minor_birth_ym(birth_ym, as_of=ref) is expected_minor


@pytest.mark.parametrize(
    "sample_text,expected_placeholder",
    [
        ("手机：１３８１２３４８０００", "〔手机号_1〕"),
        ("电话 86-188-1234-5678", "〔手机号_1〕"),
        ("身份证 110105-19900307-1239", "〔身份证号_1〕"),
        ("工资卡 6222 0210 0025 9259 074", "〔银行卡号_1〕"),
        ("我叫欧阳明远，想做全职骑手", "〔姓名_1〕"),
        ("Hi, My name is Jean-Luc Picard.", "〔姓名_1〕"),
        ("住在深圳市南山区高新南一道6号TCL大厦B座8楼", "〔详细地址_1〕"),
    ],
)
def test_pii_redactor_edge_cases(sample_text, expected_placeholder):
    res = PIIRedactor().redact(sample_text)
    assert expected_placeholder in res.redacted_text


def test_pii_redactor_cli_json():
    proc = subprocess.run(
        [sys.executable, "-m", "pii_redactor.cli", "--json", "我叫张明远，手机13812348000"],
        capture_output=True,
        text=True,
        check=True,
    )
    data = json.loads(proc.stdout)
    assert "〔姓名_1〕" in data["redacted_text"]
    assert "〔手机号_1〕" in data["redacted_text"]


@pytest.mark.parametrize("role", ["recruiter", "station_manager", "ops", "auditor"])
async def test_non_admin_roles_cannot_rotate_kms_or_update_retention(test_env, role):
    client = test_env["client"]
    hdr = test_env["staff_headers"](f"user_{role}", role, cities=["bj"], stations=["bj_s1"])

    r_rot = await client.post("/api/v1/kms/rotate", headers=hdr)
    assert r_rot.status_code == 403 and r_rot.json()["code"] == "FORBIDDEN_ROLE"

    r_pol = await client.put(
        "/api/v1/retention/policies/raw_chat_message",
        headers=hdr,
        json={"retention_hours": 720, "action": "delete"},
    )
    assert r_pol.status_code == 403 and r_pol.json()["code"] == "FORBIDDEN_ROLE"


async def test_vault_mask_endpoint_respects_data_scope(test_env):
    client = test_env["client"]
    admin = test_env["staff_headers"]("admin_1", "admin")
    rec_bj = test_env["staff_headers"]("rec_bj", "recruiter", cities=["bj"], stations=["bj_s1"])
    rec_sh = test_env["staff_headers"]("rec_sh", "recruiter", cities=["sh"], stations=["sh_s1"])

    tok = (
        await client.post(
            "/api/v1/vault/tokenize",
            headers=admin,
            json={"type": "phone", "value": "13812348000", "city_id": "bj", "station_id": "bj_s1"},
        )
    ).json()["token"]

    ok = await client.get(f"/api/v1/vault/mask/{tok}", headers=rec_bj)
    assert ok.status_code == 200 and ok.json()["masked"] == "138****8000"

    denied = await client.get(f"/api/v1/vault/mask/{tok}", headers=rec_sh)
    assert denied.status_code == 403 and denied.json()["code"] == "SCOPE_DENIED"


async def test_auth_endpoints_issue_usable_tokens(test_env):
    client = test_env["client"]
    s_tok = await client.post(
        "/api/v1/auth/staff/token",
        json={"user_id": "auth_test_admin", "role": "admin", "cities": ["*"], "stations": ["*"]},
    )
    assert s_tok.status_code == 200
    jwt_str = s_tok.json()["access_token"]

    status = await client.get("/api/v1/kms/status", headers={"Authorization": f"Bearer {jwt_str}"})
    assert status.status_code == 200 and status.json()["provider"] == "local_file_kms"

    c_tok = await client.post("/api/v1/auth/candidate/session", json={"candidate_id": "cand-self-1"})
    assert c_tok.status_code == 200 and c_tok.json()["candidate_id"] == "cand-self-1"
