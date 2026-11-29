"""MEGA login RSA primitives: AES-wrapped MPI private keys and raw RSA SID.

Raw RSA is required for compatibility with MEGA's existing login protocol.
"""

from dataclasses import dataclass, field

from mega_cli.crypto.encoding import base64url_decode, base64url_encode
from mega_cli.crypto.keys import unwrap_key

SID_LENGTH = 43


class MegaRSAError(ValueError):
    """Invalid MEGA RSA login material."""


class MPIFormatError(MegaRSAError):
    """An MPI is truncated or malformed."""


class PrivateKeyError(MegaRSAError):
    """An encrypted MEGA RSA private key is invalid."""


class SessionDecryptionError(MegaRSAError):
    """A MEGA encrypted session ID is invalid."""


@dataclass(frozen=True)
class MegaPrivateKey:
    """Private components needed for the MEGA login; never expose in repr."""

    p: int = field(repr=False)
    q: int = field(repr=False)
    d: int = field(repr=False)


def parse_mpis(data: bytes, count: int) -> tuple[int, ...]:
    """Decode *count* MEGA MPIs: a 2-byte big-endian bit count, then the value.
    MEGA writes the byte length * 8 as the bit count, so it only determines the byte length.
    Based on https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/crypto/cryptopp.cpp#L1283
    """
    if count < 1:
        raise ValueError("MPI count must be a positive integer")
    values: list[int] = []
    offset = 0
    for index in range(1, count + 1):
        if offset + 2 > len(data):
            raise MPIFormatError(f"truncated MPI {index} header")
        byte_count = (int.from_bytes(data[offset : offset + 2], "big") + 7) // 8
        offset += 2
        if offset + byte_count > len(data):
            raise MPIFormatError(f"truncated MPI {index} value")
        values.append(int.from_bytes(data[offset : offset + byte_count], "big"))
        offset += byte_count
    if len(data) - offset >= 16:
        raise MPIFormatError("too much data after the last MPI")
    return tuple(values)


def decrypt_private_key(encrypted_privk: str, master_key: bytes) -> MegaPrivateKey:
    """Decrypt API `privk` (base64url AES-ECB ciphertext) and parse p, q, d, u."""
    try:
        plaintext = unwrap_key(base64url_decode(encrypted_privk), master_key)
        p, q, d, u = parse_mpis(plaintext, 4)
    except (ValueError, TypeError) as exc:
        raise PrivateKeyError("invalid encrypted MEGA private key") from exc
    # Matches AsymmCipher::isvalid in the MEGA SDK: detects a corrupted key blob
    # and blocks an API-exploitable RSA oracle.
    # https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/crypto/cryptopp.cpp#L1326-L1354
    if (
        d.bit_length() <= 2000
        or p.bit_length() <= 1000
        or q.bit_length() <= 1000
        or u.bit_length() <= 1000
        or u != pow(p, -1, q)
    ):
        raise PrivateKeyError("invalid RSA private key components")
    return MegaPrivateKey(p=p, q=q, d=d)


# also used in test_rsa.py to avoid private attribute access
def _byte_length(n: int) -> int:
    return (n.bit_length() + 7) // 8


def decrypt_session_id(encrypted_csid: str, private_key: MegaPrivateKey) -> str:
    """Decrypt MEGA's single-MPI raw-RSA `csid` to 43-byte base64url `sid`.

    Protocol width is reconstructed before slicing, preserving leading zeroes.
    """
    try:
        (cipher,) = parse_mpis(base64url_decode(encrypted_csid), 1)
        n = private_key.p * private_key.q
        if cipher >= n:
            raise SessionDecryptionError("RSA ciphertext is outside the modulus")
        plaintext_int = pow(cipher, private_key.d, n)
        # The -2 is MEGA's legacy RSA decoding width convention.
        width = max(
            _byte_length(private_key.p) + _byte_length(private_key.q) - 2,
            _byte_length(plaintext_int),
        )
        if width < SID_LENGTH:
            raise SessionDecryptionError("RSA plaintext is too short for a session ID")
        sid_bytes = plaintext_int.to_bytes(width, "big")[:SID_LENGTH]
        return base64url_encode(sid_bytes)
    except SessionDecryptionError:
        raise
    except (ValueError, OverflowError, TypeError) as exc:
        raise SessionDecryptionError("invalid encrypted MEGA session ID") from exc
