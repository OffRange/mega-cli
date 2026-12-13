import json
from typing import Any

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .encoding import base64url_decode, base64url_encode

_ZERO_IV = bytes(16)
_MAGIC = b"MEGA"


def decrypt_attributes(a: str, aes_key: bytes) -> dict[str, Any] | None:
    """Decrypt a node's ``a`` field (AES-128-CBC, zero IV, ``MEGA{...}`` JSON).

    ``aes_key`` is the folded 16-byte node key. Returns ``None`` if the blob
    can't be decrypted or parsed; never raises for bad input.
    """
    try:
        ciphertext = base64url_decode(a)
        decryptor = Cipher(algorithms.AES128(aes_key), modes.CBC(_ZERO_IV)).decryptor()
        plain = (decryptor.update(ciphertext) + decryptor.finalize()).rstrip(b"\x00")

        if not plain.startswith(_MAGIC + b"{"):
            return None

        attrs = json.loads(plain[len(_MAGIC) :].decode("utf-8"))
    except ValueError:  # bad base64/length/key, UnicodeDecodeError, JSONDecodeError
        return None

    return attrs if isinstance(attrs, dict) else None


def encrypt_attributes(attrs: dict[str, Any], aes_key: bytes) -> str:
    """Encrypt node attributes into an ``a`` field (``MEGA{...}`` JSON, AES-128-CBC, zero IV).

    ``aes_key`` is the folded 16-byte node key. All fields in ``attrs`` are kept.
    """
    plain = _MAGIC + json.dumps(attrs, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    plain += b"\x00" * (-len(plain) % 16)

    encryptor = Cipher(algorithms.AES128(aes_key), modes.CBC(_ZERO_IV)).encryptor()
    return base64url_encode(encryptor.update(plain) + encryptor.finalize())
