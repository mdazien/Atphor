"""
crypto_engine.py
----------------
Authenticated message encryption engine for Atphor (Python Standard Library).
- Key Generation  : 128-bit CSPRNG key encoded as a compact 22-char string.
- Confidentiality : SHA-256 Counter Mode stream encryption with 8-byte random nonce.
- Integrity       : 12-byte HMAC-SHA256 tag verified in constant time.
- Portability     : Stateless ATP1 tokens decrypt across any device with the key.
"""

import base64
import hashlib
import hmac
import secrets


def make_key() -> str:
    """Generate a compact 22-character 128-bit cryptographic key."""
    return base64.urlsafe_b64encode(secrets.token_bytes(16)).decode("ascii").rstrip("=")


def _read_key(key_text: str) -> bytes:
    """Decode and validate a 22-character secret key."""
    text = key_text.strip()
    if len(text) < 16:
        raise ValueError("Please enter a valid 22-character Secret Key.")
    padded = text + "=" * (-len(text) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise ValueError("Invalid secret key format.") from exc
    if len(raw) != 16:
        raise ValueError("Invalid secret key length. Verify the full key was entered.")
    return raw


def _scramble(data: bytes, key_bytes: bytes, nonce: bytes) -> bytes:
    """Apply SHA-256 Counter Mode XOR keystream."""
    lock_key = hashlib.sha256(key_bytes + b"L").digest()
    out = bytearray()
    block = 0
    for i in range(0, len(data), 32):
        piece = data[i : i + 32]
        digest = hashlib.sha256(lock_key + nonce + str(block).encode()).digest()
        for j in range(len(piece)):
            out.append(piece[j] ^ digest[j])
        block += 1
    return bytes(out)


def encrypt_message(message: str, key_text: str) -> str:
    """Encrypt UTF-8 text into a compact, cross-device 'ATP1.' token."""
    if not message:
        raise ValueError("Message cannot be empty.")
    key_bytes = _read_key(key_text)
    nonce = secrets.token_bytes(8)
    ciphertext = _scramble(message.encode("utf-8"), key_bytes, nonce)

    seal_key = hashlib.sha256(key_bytes + b"S").digest()
    tag = hmac.new(seal_key, nonce + ciphertext, hashlib.sha256).digest()[:12]

    packed = base64.urlsafe_b64encode(nonce + ciphertext + tag).decode("ascii").rstrip("=")
    return f"ATP1.{packed}"


def decrypt_message(token: str, key_text: str) -> str:
    """Verify HMAC-SHA256 integrity tag and decrypt an 'ATP1.' token."""
    clean = token.strip()
    if not clean.startswith("ATP1."):
        raise ValueError("Invalid token format (expected 'ATP1.' prefix).")
    key_bytes = _read_key(key_text)

    body = clean[5:]
    padded = body + "=" * (-len(body) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:
        raise ValueError("Corrupted encrypted message.") from exc

    if len(raw) < 20:
        raise ValueError("Encrypted message is incomplete or truncated.")

    nonce, ciphertext, expected_tag = raw[:8], raw[8:-12], raw[-12:]
    seal_key = hashlib.sha256(key_bytes + b"S").digest()
    actual_tag = hmac.new(seal_key, nonce + ciphertext, hashlib.sha256).digest()[:12]

    if not hmac.compare_digest(actual_tag, expected_tag):
        raise ValueError("Authentication failed: wrong key or tampered message.")

    return _scramble(ciphertext, key_bytes, nonce).decode("utf-8")
