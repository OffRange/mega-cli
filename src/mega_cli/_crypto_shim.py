"""
TODO: replace with functions PR #18 provides
"""

import base64
import hashlib
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PBKDF2_ITERATIONS = 100_000
SID_LENGTH = 43


def base64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def base64url_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def unwrap_key(wrapped_key: bytes, wrapping_key: bytes) -> bytes:
    """Undo MEGA AES-128-ECB key wrapping (no padding)."""
    decryptor = Cipher(algorithms.AES128(wrapping_key), modes.ECB()).decryptor()
    return decryptor.update(wrapped_key) + decryptor.finalize()


@dataclass(frozen=True)
class V2LoginKeys:
    password_key: bytes = field(repr=False)
    """16 bytes for decrypting the encrypted master key"""
    user_hash: str = field(repr=False)
    """Unpadded base64url to send as ``uh`` in ``us``"""


def derive_v2_login_keys(password: str, salt: bytes) -> V2LoginKeys:
    derived = hashlib.pbkdf2_hmac(
        "sha512", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=32
    )
    return V2LoginKeys(password_key=derived[:16], user_hash=base64url_encode(derived[16:]))


@dataclass(frozen=True)
class MegaPrivateKey:
    p: int = field(repr=False)
    q: int = field(repr=False)
    d: int = field(repr=False)


def parse_mpis(data: bytes, count: int) -> tuple[int, ...]:
    """Read MEGA MPIs: a 2-byte big-endian bit length, then the value bytes.

    Based on https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/crypto/cryptopp.cpp#L1283
    """
    values: list[int] = []
    pos = 0
    for _ in range(count):
        if pos + 2 > len(data):
            raise ValueError("truncated MPI header")
        length = (int.from_bytes(data[pos : pos + 2], "big") + 7) // 8
        pos += 2
        if pos + length > len(data):
            raise ValueError("truncated MPI value")
        values.append(int.from_bytes(data[pos : pos + length], "big"))
        pos += length

    if len(data) - pos >= 16:
        raise ValueError("too much trailing data (wrong key or malformed input)")
    return tuple(values)


def decrypt_private_key(encrypted_privk: str, master_key: bytes) -> MegaPrivateKey:
    plaintext = unwrap_key(base64url_decode(encrypted_privk), master_key)
    p, q, d, _u = parse_mpis(plaintext, 4)
    return MegaPrivateKey(p=p, q=q, d=d)


def _byte_length(n: int) -> int:
    return (n.bit_length() + 7) // 8


def decrypt_session_id(encrypted_csid: str, private_key: MegaPrivateKey) -> str:
    """Decrypt the raw-RSA ``csid`` to the 43-byte sid, returned as base64url.

    Width: https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/crypto/cryptopp.cpp#L1147-L1159
    """
    (ciphertext,) = parse_mpis(base64url_decode(encrypted_csid), 1)
    plaintext = pow(ciphertext, private_key.d, private_key.p * private_key.q)
    width = max(
        _byte_length(private_key.p) + _byte_length(private_key.q) - 2,
        _byte_length(plaintext),
    )
    return base64url_encode(plaintext.to_bytes(width, "big")[:SID_LENGTH])
