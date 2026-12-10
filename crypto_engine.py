"""
crypto_engine.py
----------------
Simple pure-Python encryption & tamper-detection engine (standard library only).

How it works (easy to explain in Viva):
1. Key generation : secrets.token_bytes(32) creates a 256-bit random key.
2. Encryption     : SHA-256 Counter Mode -> hashes (enc_key + nonce + counter)
                    to generate a keystream and XORs it with the plaintext.
3. Tamper check   : HMAC-SHA256 computes a 32-byte authentication tag over the
                    header + ciphertext. Any tampering changes the tag and fails.
4. Passphrase KDF : PBKDF2-HMAC-SHA256 stretches passwords (100,000 rounds).
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import tempfile
from pathlib import Path

CHUNK_SIZE = 64 * 1024  # 64 KB chunks (exact multiple of 32 bytes for streaming)
PBKDF2_ROUNDS = 100_000


class AtphorError(Exception):
    """Base error for Atphor."""


class TamperError(AtphorError):
    """Raised when data was modified or the wrong key/passphrase was used."""


def generate_key() -> bytes:
    """Create a random 256-bit (32-byte) key."""
    return secrets.token_bytes(32)


def derive_key_from_passphrase(passphrase: str, salt: bytes) -> bytes:
    """Turn a Master Passphrase + random salt into a strong 32-byte key."""
    if not passphrase:
        raise AtphorError("Passphrase cannot be empty.")
    return hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt, PBKDF2_ROUNDS, dklen=32
    )


def _split_subkeys(master_key: bytes) -> tuple[bytes, bytes]:
    """Derive two separate keys: one for encryption, one for HMAC."""
    if len(master_key) != 32:
        raise AtphorError("Key must be 32 bytes (256-bit).")
    enc_key = hashlib.sha256(master_key + b"enc").digest()
    mac_key = hashlib.sha256(master_key + b"mac").digest()
    return enc_key, mac_key


def _apply_keystream(
    data: bytes, enc_key: bytes, nonce: bytes, counter: int = 0
) -> tuple[bytes, int]:
    """XOR `data` with SHA-256(enc_key + nonce + counter) blocks."""
    out = bytearray()
    for i in range(0, len(data), 32):
        block = data[i : i + 32]
        keystream = hashlib.sha256(
            enc_key + nonce + counter.to_bytes(8, "big")
        ).digest()
        out.extend(b ^ k for b, k in zip(block, keystream))
        counter += 1
    return bytes(out), counter


def encrypt_bytes(plaintext: bytes, key: bytes, key_id: str) -> str:
    """Encrypt bytes and return a portable ATPHOR1 token string."""
    enc_key, mac_key = _split_subkeys(key)
    nonce = secrets.token_bytes(16)
    ciphertext, _ = _apply_keystream(plaintext, enc_key, nonce)

    auth_data = key_id.encode("utf-8") + b"|" + nonce + ciphertext
    tag = hmac.new(mac_key, auth_data, hashlib.sha256).digest()

    package = {
        "key_id": key_id,
        "nonce": nonce.hex(),
        "ct": base64.b64encode(ciphertext).decode("ascii"),
        "tag": tag.hex(),
    }
    encoded = base64.urlsafe_b64encode(json.dumps(package).encode("utf-8")).decode("ascii")
    return f"ATPHOR1.{encoded}"


def inspect_token_key_id(token: str) -> str:
    """Read `key_id` from an ATPHOR1 token without decrypting it."""
    token = token.strip()
    if not token.startswith("ATPHOR1."):
        raise AtphorError("Invalid token format (must start with 'ATPHOR1.').")
    try:
        raw = base64.urlsafe_b64decode(token[8:].encode("ascii"))
        package = json.loads(raw.decode("utf-8"))
        return str(package["key_id"])
    except Exception as exc:
        raise AtphorError("Corrupted or invalid Atphor token.") from exc


def decrypt_bytes(token: str, key: bytes) -> tuple[bytes, str]:
    """Verify HMAC tag and decrypt an ATPHOR1 token back to original bytes."""
    token = token.strip()
    if not token.startswith("ATPHOR1."):
        raise AtphorError("Invalid token format (must start with 'ATPHOR1.').")
    try:
        raw = base64.urlsafe_b64decode(token[8:].encode("ascii"))
        package = json.loads(raw.decode("utf-8"))
        key_id = str(package["key_id"])
        nonce = bytes.fromhex(package["nonce"])
        ciphertext = base64.b64decode(package["ct"])
        expected_tag = bytes.fromhex(package["tag"])
    except Exception as exc:
        raise AtphorError("Corrupted or invalid Atphor token.") from exc

    enc_key, mac_key = _split_subkeys(key)
    auth_data = key_id.encode("utf-8") + b"|" + nonce + ciphertext
    actual_tag = hmac.new(mac_key, auth_data, hashlib.sha256).digest()

    if not hmac.compare_digest(actual_tag, expected_tag):
        raise TamperError("Authentication failed! Data was tampered with or wrong key.")

    plaintext, _ = _apply_keystream(ciphertext, enc_key, nonce)
    return plaintext, key_id


def encrypt_text(text: str, key: bytes, key_id: str) -> str:
    return encrypt_bytes(text.encode("utf-8"), key, key_id)


def decrypt_text(token: str, key: bytes) -> tuple[str, str]:
    data, key_id = decrypt_bytes(token, key)
    return data.decode("utf-8"), key_id


def inspect_file_header(encrypted_path: str | Path) -> dict:
    """Read key_id and original filename from an encrypted `.atphor` file."""
    path = Path(encrypted_path)
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")
    with path.open("rb") as f:
        header_line = f.readline()
    try:
        header = json.loads(header_line.decode("utf-8"))
        if header.get("magic") != "ATPHOR1":
            raise ValueError("Missing ATPHOR1 signature.")
        return header
    except Exception as exc:
        raise AtphorError("Not a valid Atphor encrypted file.") from exc


def encrypt_file(
    input_path: str | Path, output_path: str | Path, key: bytes, key_id: str
) -> Path:
    """Stream-encrypt a file in 64 KB chunks and append a 32-byte HMAC tag."""
    src = Path(input_path)
    dest = Path(output_path)
    if not src.is_file():
        raise FileNotFoundError(f"Input file not found: {src}")
    dest.parent.mkdir(parents=True, exist_ok=True)

    enc_key, mac_key = _split_subkeys(key)
    nonce = secrets.token_bytes(16)
    header = {
        "magic": "ATPHOR1",
        "key_id": key_id,
        "filename": src.name,
        "nonce": nonce.hex(),
    }
    header_bytes = (json.dumps(header) + "\n").encode("utf-8")

    mac = hmac.new(mac_key, header_bytes, hashlib.sha256)
    counter = 0

    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".atphor_", dir=dest.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(tmp_fd, "wb") as out_f, src.open("rb") as in_f:
            out_f.write(header_bytes)
            while chunk := in_f.read(CHUNK_SIZE):
                ct_chunk, counter = _apply_keystream(chunk, enc_key, nonce, counter)
                mac.update(ct_chunk)
                out_f.write(ct_chunk)
            out_f.write(mac.digest())
            out_f.flush()
            os.fsync(out_f.fileno())
        os.replace(tmp_path, dest)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return dest


def decrypt_file(
    input_path: str | Path, output_path: str | Path, key: bytes
) -> tuple[Path, dict]:
    """
    Stream-decrypt a `.atphor` file into a temp file, verify HMAC-SHA256 tag,
    and only save the output file if verification passes.
    """
    src = Path(input_path)
    dest = Path(output_path)
    if not src.is_file():
        raise FileNotFoundError(f"Encrypted file not found: {src}")
    dest.parent.mkdir(parents=True, exist_ok=True)

    enc_key, mac_key = _split_subkeys(key)
    total_size = src.stat().st_size

    with src.open("rb") as in_f:
        header_bytes = in_f.readline()
        try:
            header = json.loads(header_bytes.decode("utf-8"))
            nonce = bytes.fromhex(header["nonce"])
            if header.get("magic") != "ATPHOR1":
                raise ValueError("Invalid header.")
        except Exception as exc:
            raise AtphorError("Corrupted encrypted file header.") from exc

        ct_len = total_size - len(header_bytes) - 32
        if ct_len < 0:
            raise AtphorError("Encrypted file is truncated or missing HMAC tag.")

        in_f.seek(total_size - 32)
        expected_tag = in_f.read(32)
        in_f.seek(len(header_bytes))

        mac = hmac.new(mac_key, header_bytes, hashlib.sha256)
        counter = 0
        bytes_left = ct_len

        tmp_fd, tmp_name = tempfile.mkstemp(prefix=".atphor_dec_", dir=dest.parent)
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(tmp_fd, "wb") as out_f:
                while bytes_left > 0:
                    chunk = in_f.read(min(CHUNK_SIZE, bytes_left))
                    if not chunk:
                        raise AtphorError("Unexpected end of file.")
                    mac.update(chunk)
                    pt_chunk, counter = _apply_keystream(chunk, enc_key, nonce, counter)
                    out_f.write(pt_chunk)
                    bytes_left -= len(chunk)

                if not hmac.compare_digest(mac.digest(), expected_tag):
                    raise TamperError(
                        "File integrity check failed! File was tampered with or wrong key."
                    )
                out_f.flush()
                os.fsync(out_f.fileno())
            os.replace(tmp_path, dest)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

    return dest, header
