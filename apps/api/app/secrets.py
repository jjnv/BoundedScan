from __future__ import annotations

import base64
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import settings


def _master_key() -> bytes:
    configured = settings.master_key
    if not configured:
        if settings.auth_enabled and not settings.demo_mode:
            raise RuntimeError("BOUNDEDSCAN_MASTER_KEY is required to store credential profiles")
        configured = "boundedscan-local-development-key"
    return hashlib.sha256(configured.encode("utf-8")).digest()


def encrypt_secret(value: str) -> str:
    nonce = os.urandom(12)
    encrypted = AESGCM(_master_key()).encrypt(nonce, value.encode("utf-8"), None)
    return base64.urlsafe_b64encode(nonce + encrypted).decode("ascii")


def decrypt_secret(value: str) -> str:
    payload = base64.urlsafe_b64decode(value.encode("ascii"))
    return AESGCM(_master_key()).decrypt(payload[:12], payload[12:], None).decode("utf-8")
