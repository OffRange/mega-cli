"""
Proof-of-work (hashcash) solver for MEGA's HTTP 402 / ``X-Hashcash`` challenges.

MEGA may answer any request, including the login commands ``us0`` and ``us``, with HTTP 402 and
an ``X-Hashcash`` header. The client has to find a 4-byte nonce whose hash meets a threshold
derived from the challenge's easiness and resend the request with the solution header.

Challenge header (sent by MEGA)::

    <version>:<easiness>:<timestamp>:<token>      e.g. "1:192:1733580000:<64 base64url chars>"

Solution header (sent by the client)::

    1:<token>:<nonce as base64url>

Based on the MEGA SDK:
https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/hashcash.cpp
"""

import base64
import binascii
import hashlib
import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass

from mega_cli.api.errors import HashcashChallengeError, HashcashTimeoutError, MegaHashcashError

log = logging.getLogger(__name__)

SUPPORTED_VERSION = "1"
TOKEN_SIZE = 48
"""Length of the decoded token in bytes"""
NONCE_SIZE = 4
REPLICATIONS = 262144
"""How often the token is repeated in the hashed buffer (~12 MB), so every attempt is expensive"""
MAX_EASINESS = 255

_FIELD_COUNT = 4
_BASE64URL = re.compile(r"[A-Za-z0-9_-]*")


@dataclass(frozen=True)
class HashcashChallenge:
    version: str
    easiness: int
    timestamp: str
    """Not used for solving, kept for logging and debugging"""
    token: str
    """The token as sent by MEGA (base64url). The solution header must echo it unchanged"""
    token_bytes: bytes

    @property
    def threshold(self) -> int:
        return threshold_from_easiness(self.easiness)


def threshold_from_easiness(easiness: int) -> int:
    """
    A hash is accepted if its first 4 bytes (big-endian) are ``<=`` this value. Higher easiness
    means a higher threshold and therefore fewer expected attempts.

    Based on https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/hashcash.cpp#L53
    """
    if not 0 <= easiness <= MAX_EASINESS:
        raise ValueError(f"easiness must be between 0 and {MAX_EASINESS}, got {easiness}")
    return (((easiness & 63) << 1) + 1) << ((easiness >> 6) * 7 + 3)


def parse_challenge(header: str) -> HashcashChallenge:
    """Parse an ``X-Hashcash`` header. Raises :class:`HashcashChallengeError` naming the problem."""
    fields = header.strip().split(":")
    if len(fields) != _FIELD_COUNT:
        raise HashcashChallengeError(
            f"expected {_FIELD_COUNT} colon-separated fields "
            f"(version:easiness:timestamp:token), got {len(fields)}"
        )

    version, easiness_str, timestamp, token = fields
    if version != SUPPORTED_VERSION:
        raise HashcashChallengeError(
            f"unsupported version {version!r}, expected {SUPPORTED_VERSION!r}"
        )

    if not easiness_str.isascii() or not easiness_str.isdigit():
        raise HashcashChallengeError(f"easiness {easiness_str!r} is not a non-negative integer")
    easiness = int(easiness_str)
    if easiness > MAX_EASINESS:
        raise HashcashChallengeError(
            f"easiness {easiness} is out of range, expected 0 to {MAX_EASINESS}"
        )

    token_bytes = _decode_token(token)
    if len(token_bytes) != TOKEN_SIZE:
        raise HashcashChallengeError(
            f"token is {len(token_bytes)} bytes long, expected {TOKEN_SIZE}"
        )

    return HashcashChallenge(
        version=version,
        easiness=easiness,
        timestamp=timestamp,
        token=token,
        token_bytes=token_bytes,
    )


def _decode_token(token: str) -> bytes:
    # urlsafe_b64decode silently drops invalid characters (and b64decode with altchars still
    # accepts '+' and '/'), so check the alphabet explicitly
    if not _BASE64URL.fullmatch(token):
        raise HashcashChallengeError("token is not valid base64url")
    try:
        return base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
    except binascii.Error:
        raise HashcashChallengeError("token is not valid base64url") from None


def _buffer(token: bytes) -> bytearray:
    """
    Build the ~12 MB hashcash input buffer::

        [ 4-byte nonce slot ][ token ][ token ] ... [ token ]

    The nonce slot is zero-filled; the solver writes each candidate nonce there.
    """
    buf = bytearray(NONCE_SIZE + len(token) * REPLICATIONS)
    buf[NONCE_SIZE:] = token * REPLICATIONS
    return buf


def solve(
    challenge: HashcashChallenge,
    *,
    timeout: float | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> bytes:
    """
    Find a nonce for ``challenge`` and return it (4 bytes).

    Raises :class:`HashcashTimeoutError` once ``timeout`` seconds (measured with ``clock``) have
    passed without a solution. ``None`` disables the timeout.

    Simplified, single-threaded version of the MEGA SDK's solver:
    https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/hashcash.cpp#L236
    """
    if timeout is not None and timeout <= 0:
        raise ValueError(f"timeout must be positive, got {timeout}")

    threshold = challenge.threshold
    buffer = _buffer(challenge.token_bytes)
    deadline = None if timeout is None else clock() + timeout

    # Try every possible 4-byte nonce: write it into the nonce slot, hash the full buffer, and
    # accept it if the first 4 bytes of the hash (big-endian) are <= threshold.
    for attempt in range(2 ** (8 * NONCE_SIZE)):
        if deadline is not None and clock() >= deadline:
            assert timeout is not None
            raise HashcashTimeoutError(timeout, attempts=attempt)

        nonce = attempt.to_bytes(NONCE_SIZE, "little")
        buffer[:NONCE_SIZE] = nonce
        digest = hashlib.sha256(buffer).digest()
        if int.from_bytes(digest[:NONCE_SIZE], "big") <= threshold:
            log.debug(
                "Hashcash solved after %d attempts (easiness %d)",
                attempt + 1,
                challenge.easiness,
            )
            return nonce

    # Unreachable in practice: even the hardest challenge is solved long before
    raise MegaHashcashError(f"No nonce satisfies the challenge (easiness {challenge.easiness})")


def build_solution_header(challenge: HashcashChallenge, nonce: bytes) -> str:
    """The ``X-Hashcash`` request header for a solved challenge."""
    if len(nonce) != NONCE_SIZE:
        raise ValueError(f"nonce must be {NONCE_SIZE} bytes, got {len(nonce)}")
    encoded = base64.urlsafe_b64encode(nonce).rstrip(b"=").decode("ascii")
    return f"{SUPPORTED_VERSION}:{challenge.token}:{encoded}"


def solve_challenge_header(header: str, *, timeout: float | None = None) -> str:
    """Parse an ``X-Hashcash`` challenge header, solve it and return the solution header."""
    challenge = parse_challenge(header)
    log.debug("Solving hashcash challenge (easiness %d)", challenge.easiness)
    nonce = solve(challenge, timeout=timeout)
    return build_solution_header(challenge, nonce)
