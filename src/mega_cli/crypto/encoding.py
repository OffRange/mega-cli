"""MEGA base64url encoding helpers.

Encode binary API values as unpadded URL-safe base64 and decode them.
"""

import base64
import binascii


def base64url_encode(data: bytes) -> str:
    """Encode bytes as MEGA base64url (URL alphabet, no trailing '=')."""
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def base64url_decode(value: str) -> bytes:
    """Decode padded or unpadded base64url, rejecting malformed input."""
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("base64url must contain only ASCII characters") from exc

    unpadded = raw.rstrip(b"=")
    padding = b"=" * (-len(unpadded) % 4)
    if raw not in (unpadded, unpadded + padding):
        raise ValueError("invalid base64url padding")

    try:
        decoded = base64.b64decode(unpadded + padding, altchars=b"-_", validate=True)
    except binascii.Error as exc:
        raise ValueError("invalid base64url input") from exc

    # Rejects non-canonical input: stray '+'/'/' and nonzero trailing bits.
    if base64url_encode(decoded).encode("ascii") != unpadded:
        raise ValueError("non-canonical base64url input")
    return decoded
