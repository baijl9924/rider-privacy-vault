"""Authenticated field-level encryption (AES-256-GCM & national SM4-GCM) and HMAC helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SUPPORTED_ALGORITHMS = ("AES-256-GCM", "SM4-GCM")


def generate_dek(algorithm: str = "AES-256-GCM") -> bytes:
    """Generate a cryptographically random Data Encryption Key (DEK)."""
    alg = algorithm.upper()
    if alg == "AES-256-GCM":
        return os.urandom(32)  # 256-bit key
    if alg == "SM4-GCM":
        return os.urandom(16)  # 128-bit key per GB/T 32907-2016
    raise ValueError(f"Unsupported encryption algorithm: {algorithm}")


def aead_encrypt(
    key: bytes,
    plaintext: bytes,
    aad: bytes = b"",
    algorithm: str = "AES-256-GCM",
) -> tuple[bytes, bytes]:
    """Encrypt bytes with AEAD (AES-256-GCM or SM4-GCM). Returns (nonce_12B, ciphertext_with_16B_tag)."""
    alg = algorithm.upper()
    nonce = os.urandom(12)
    if alg == "AES-256-GCM":
        if len(key) != 32:
            raise ValueError("AES-256-GCM requires a 32-byte key.")
        ct = AESGCM(key).encrypt(nonce, plaintext, aad or None)
        return nonce, ct
    if alg == "SM4-GCM":
        if len(key) != 16:
            raise ValueError("SM4-GCM requires a 16-byte key.")
        encryptor = Cipher(algorithms.SM4(key), modes.GCM(nonce)).encryptor()
        if aad:
            encryptor.authenticate_additional_data(aad)
        ct = encryptor.update(plaintext) + encryptor.finalize()
        return nonce, ct + encryptor.tag
    raise ValueError(f"Unsupported encryption algorithm: {algorithm}")


def aead_decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext_with_tag: bytes,
    aad: bytes = b"",
    algorithm: str = "AES-256-GCM",
) -> bytes:
    """Decrypt and verify authentication tag using AES-256-GCM or SM4-GCM."""
    alg = algorithm.upper()
    if alg == "AES-256-GCM":
        if len(key) != 32:
            raise ValueError("AES-256-GCM requires a 32-byte key.")
        return AESGCM(key).decrypt(nonce, ciphertext_with_tag, aad or None)
    if alg == "SM4-GCM":
        if len(key) != 16:
            raise ValueError("SM4-GCM requires a 16-byte key.")
        if len(ciphertext_with_tag) < 16:
            raise ValueError("Ciphertext too short to contain GCM tag.")
        ct, tag = ciphertext_with_tag[:-16], ciphertext_with_tag[-16:]
        decryptor = Cipher(algorithms.SM4(key), modes.GCM(nonce, tag)).decryptor()
        if aad:
            decryptor.authenticate_additional_data(aad)
        return decryptor.update(ct) + decryptor.finalize()
    raise ValueError(f"Unsupported encryption algorithm: {algorithm}")


def compute_blind_index(secret: str, pii_type: str, normalized_value: str) -> str:
    """Compute a non-reversible keyed HMAC-SHA256 blind index for dedup/lookup without storing plaintext."""
    msg = f"{pii_type}:{normalized_value}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def sign_webhook_payload(secret: str, timestamp: str, body_bytes: bytes) -> str:
    """Compute HMAC-SHA256 signature over `<timestamp>.<body>` per Shared Interface Contract v1."""
    signed_content = timestamp.encode("utf-8") + b"." + body_bytes
    return hmac.new(secret.encode("utf-8"), signed_content, hashlib.sha256).hexdigest()


def verify_webhook_signature(secret: str, timestamp: str, body_bytes: bytes, signature_header: str) -> bool:
    """Constant-time verification of `X-Webhook-Signature: sha256=<hex>`."""
    expected = sign_webhook_payload(secret, timestamp, body_bytes)
    provided = signature_header.removeprefix("sha256=").strip()
    return hmac.compare_digest(expected, provided)


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))
