"""Pluggable Key Management Service (KMS) adapter layer with key/data separation and rotation."""

from __future__ import annotations

import base64
import datetime
import json
import os
import pathlib
import threading
from abc import ABC, abstractmethod

import httpx

from app.security.crypto import aead_decrypt, aead_encrypt, b64d, b64e


class KMSAdapter(ABC):
    """Abstract KMS interface allowing drop-in replacement (Local File KMS / HashiCorp Vault / Cloud KMS)."""

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Human-readable adapter identifier."""

    @abstractmethod
    def get_active_version(self) -> int:
        """Return currently active KEK version."""

    @abstractmethod
    def list_versions(self) -> list[int]:
        """List all available KEK versions."""

    @abstractmethod
    def wrap_dek(self, dek: bytes, aad: bytes = b"") -> tuple[int, str, str]:
        """Wrap a DEK using the active KEK. Returns (key_version, wrapped_dek_b64, nonce_b64)."""

    @abstractmethod
    def unwrap_dek(self, key_version: int, wrapped_dek_b64: str, nonce_b64: str, aad: bytes = b"") -> bytes:
        """Unwrap a DEK encrypted under a specific historical or active KEK version."""

    @abstractmethod
    def rotate_key(self) -> int:
        """Generate and activate a new KEK version while retaining older versions for decryption."""


class LocalFileKMSAdapter(KMSAdapter):
    """Local file-backed KMS storing versioned 256-bit KEKs strictly outside the data database."""

    def __init__(self, keystore_path: str) -> None:
        self._path = pathlib.Path(keystore_path).resolve()
        self._lock = threading.RLock()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._ensure_initialized()

    @property
    def provider_name(self) -> str:
        return "local_file_kms"

    def _ensure_initialized(self) -> None:
        with self._lock:
            if not self._path.exists():
                initial_kek = os.urandom(32)
                state = {
                    "active_version": 1,
                    "keys": {
                        "1": {
                            "material_b64": b64e(initial_kek),
                            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                        }
                    },
                }
                self._write_state(state)

    def _read_state(self) -> dict:
        with self._lock:
            return json.loads(self._path.read_text(encoding="utf-8"))

    def _write_state(self, state: dict) -> None:
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        tmp.replace(self._path)

    def get_active_version(self) -> int:
        return int(self._read_state()["active_version"])

    def list_versions(self) -> list[int]:
        state = self._read_state()
        return sorted(int(k) for k in state["keys"].keys())

    def _get_kek(self, version: int) -> bytes:
        state = self._read_state()
        entry = state["keys"].get(str(version))
        if not entry:
            raise KeyError(f"KMS key version {version} not found.")
        return b64d(entry["material_b64"])

    def wrap_dek(self, dek: bytes, aad: bytes = b"") -> tuple[int, str, str]:
        with self._lock:
            version = self.get_active_version()
            kek = self._get_kek(version)
            nonce, wrapped = aead_encrypt(kek, dek, aad=aad, algorithm="AES-256-GCM")
            return version, b64e(wrapped), b64e(nonce)

    def unwrap_dek(self, key_version: int, wrapped_dek_b64: str, nonce_b64: str, aad: bytes = b"") -> bytes:
        with self._lock:
            kek = self._get_kek(key_version)
            return aead_decrypt(kek, b64d(nonce_b64), b64d(wrapped_dek_b64), aad=aad, algorithm="AES-256-GCM")

    def rotate_key(self) -> int:
        with self._lock:
            state = self._read_state()
            new_version = max(int(k) for k in state["keys"].keys()) + 1
            state["keys"][str(new_version)] = {
                "material_b64": b64e(os.urandom(32)),
                "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            }
            state["active_version"] = new_version
            self._write_state(state)
            return new_version


class HashiCorpVaultKMSAdapter(KMSAdapter):
    """HashiCorp Vault Transit Engine adapter via HTTP API."""

    def __init__(self, vault_addr: str, vault_token: str, transit_key: str = "rider-pii-kek") -> None:
        self._addr = vault_addr.rstrip("/")
        self._token = vault_token
        self._key = transit_key
        self._headers = {"X-Vault-Token": self._token}

    @property
    def provider_name(self) -> str:
        return "hashicorp_vault_transit"

    def _client(self) -> httpx.Client:
        return httpx.Client(base_url=self._addr, headers=self._headers, timeout=10.0)

    def get_active_version(self) -> int:
        with self._client() as c:
            resp = c.get(f"/v1/transit/keys/{self._key}")
            resp.raise_for_status()
            return int(resp.json()["data"]["latest_version"])

    def list_versions(self) -> list[int]:
        with self._client() as c:
            resp = c.get(f"/v1/transit/keys/{self._key}")
            resp.raise_for_status()
            keys = resp.json()["data"]["keys"]
            return sorted(int(k) for k in keys.keys())

    def wrap_dek(self, dek: bytes, aad: bytes = b"") -> tuple[int, str, str]:
        payload = {"plaintext": base64.b64encode(dek).decode("ascii")}
        if aad:
            payload["context"] = base64.b64encode(aad).decode("ascii")
        with self._client() as c:
            resp = c.post(f"/v1/transit/encrypt/{self._key}", json=payload)
            resp.raise_for_status()
            data = resp.json()["data"]
            ciphertext = data["ciphertext"]  # format: vault:v<n>:...
            version = int(data.get("key_version") or ciphertext.split(":")[1].lstrip("v"))
            return version, ciphertext, "vault-managed"

    def unwrap_dek(self, key_version: int, wrapped_dek_b64: str, nonce_b64: str, aad: bytes = b"") -> bytes:
        payload = {"ciphertext": wrapped_dek_b64}
        if aad:
            payload["context"] = base64.b64encode(aad).decode("ascii")
        with self._client() as c:
            resp = c.post(f"/v1/transit/decrypt/{self._key}", json=payload)
            resp.raise_for_status()
            pt_b64 = resp.json()["data"]["plaintext"]
            return base64.b64decode(pt_b64)

    def rotate_key(self) -> int:
        with self._client() as c:
            resp = c.post(f"/v1/transit/keys/{self._key}/rotate")
            resp.raise_for_status()
        return self.get_active_version()


def build_kms_adapter(
    provider: str,
    keystore_path: str,
    vault_addr: str = "",
    vault_token: str = "",
    vault_transit_key: str = "rider-pii-kek",
) -> KMSAdapter:
    if provider == "vault":
        return HashiCorpVaultKMSAdapter(
            vault_addr=vault_addr,
            vault_token=vault_token,
            transit_key=vault_transit_key,
        )
    return LocalFileKMSAdapter(keystore_path=keystore_path)
