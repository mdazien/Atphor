"""
key_vault.py
------------
Reboot-persistent encrypted Key Vault stored in `./atphor_vault/`.
- Keys are encrypted at rest with a Master Passphrase (PBKDF2-HMAC-SHA256)
  inside `keys_vault.enc`, never saved as raw plaintext keys.
- Atomic writes (temp file -> flush -> fsync -> replace) ensure keys survive
  crashes and full OS reboots without file corruption.
"""

import base64
import json
import os
import secrets
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from crypto_engine import (
    AtphorError,
    TamperError,
    decrypt_text,
    derive_key_from_passphrase,
    encrypt_text,
    generate_key,
)

DEFAULT_VAULT_DIR = Path("./atphor_vault")


def _now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _atomic_save(path: Path, data: bytes) -> None:
    """Save safely so crashes or power loss never corrupt the vault."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


class KeyVault:
    def __init__(self, vault_dir: str | Path = DEFAULT_VAULT_DIR) -> None:
        self.vault_dir = Path(vault_dir)
        self.enc_path = self.vault_dir / "keys_vault.enc"
        self.meta_path = self.vault_dir / "vault_meta.json"
        self.log_path = self.vault_dir / "activity.log"
        self._master_key: bytes | None = None
        self._meta: dict | None = None
        self._keys: dict[str, dict] = {}

    @property
    def is_initialized(self) -> bool:
        return self.enc_path.is_file() and self.meta_path.is_file()

    @property
    def is_unlocked(self) -> bool:
        return self._master_key is not None

    def log_event(self, action: str, status: str, key_id: str = "-", detail: str = "") -> None:
        """Record non-sensitive operational logs (never logs keys or plaintexts)."""
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        line = f"{_now_utc()} | {action:<18} | {status:<7} | key={key_id:<18} | {detail}\n"
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(line)
            f.flush()

    def read_logs(self, limit: int = 50) -> list[str]:
        if not self.log_path.is_file():
            return []
        lines = self.log_path.read_text(encoding="utf-8").splitlines()
        return list(reversed(lines[-limit:]))

    def initialize(self, master_passphrase: str, overwrite: bool = False) -> None:
        if len(master_passphrase) < 6:
            raise AtphorError("Master passphrase must be at least 6 characters.")
        if self.is_initialized and not overwrite:
            raise AtphorError("Vault already exists! Unlock it instead.")

        salt = secrets.token_bytes(16)
        self._master_key = derive_key_from_passphrase(master_passphrase, salt)
        self._meta = {
            "kdf": "PBKDF2-HMAC-SHA256",
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "created_at": _now_utc(),
            "key_index": [],
        }
        self._keys = {}
        self._save_to_disk()
        self.log_event("VAULT_INIT", "SUCCESS", detail="Created encrypted vault")

    def unlock(self, master_passphrase: str, is_reboot_test: bool = False) -> int:
        if not self.is_initialized:
            raise AtphorError("Vault not initialized yet.")
        meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
        salt = base64.b64decode(meta["salt_b64"])
        master_key = derive_key_from_passphrase(master_passphrase, salt)
        token = self.enc_path.read_text(encoding="utf-8")

        action = "REBOOT_RELOAD" if is_reboot_test else "VAULT_UNLOCK"
        try:
            vault_json, _ = decrypt_text(token, master_key)
        except TamperError as exc:
            self.log_event(action, "FAILED", detail="Wrong passphrase or tampered vault")
            raise AtphorError("Wrong Master Passphrase or vault corrupted.") from exc

        self._master_key = master_key
        self._meta = meta
        self._keys = json.loads(vault_json)
        self.log_event(action, "SUCCESS", detail=f"Loaded {len(self._keys)} keys")
        return len(self._keys)

    def lock(self) -> None:
        self._master_key = None
        self._keys.clear()
        self.log_event("VAULT_LOCK", "SUCCESS")

    def _save_to_disk(self) -> None:
        assert self._master_key is not None and self._meta is not None
        enc_token = encrypt_text(json.dumps(self._keys, indent=2), self._master_key, "VAULT")
        self._meta["key_index"] = [
            {
                "key_id": kid,
                "algorithm": info["algorithm"],
                "created_at": info["created_at"],
                "label": info["label"],
            }
            for kid, info in self._keys.items()
        ]
        _atomic_save(self.enc_path, enc_token.encode("utf-8"))
        _atomic_save(self.meta_path, json.dumps(self._meta, indent=2).encode("utf-8"))

    def create_key(self, label: str = "default") -> str:
        if not self.is_unlocked:
            raise AtphorError("Vault is locked. Unlock it first.")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
        key_id = f"ATP-{stamp}-{secrets.token_hex(3).upper()}"
        while key_id in self._keys:
            key_id = f"ATP-{stamp}-{secrets.token_hex(3).upper()}"

        self._keys[key_id] = {
            "key_id": key_id,
            "algorithm": "SHA256-CTR+HMAC",
            "created_at": _now_utc(),
            "label": label.strip() or "default",
            "key_b64": base64.b64encode(generate_key()).decode("ascii"),
        }
        self._save_to_disk()
        self.log_event("KEY_CREATED", "SUCCESS", key_id=key_id, detail=f"label={label}")
        return key_id

    def get_key(self, key_id: str) -> bytes:
        if not self.is_unlocked:
            raise AtphorError("Vault is locked. Unlock it first.")
        if key_id not in self._keys:
            raise AtphorError(f"Key '{key_id}' not found in vault.")
        return base64.b64decode(self._keys[key_id]["key_b64"])

    def list_keys(self) -> list[dict]:
        if not self.is_initialized:
            return []
        meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
        return list(reversed(meta.get("key_index", [])))
