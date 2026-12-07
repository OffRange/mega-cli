"""Test doubles shared across the test suite."""

import base64
import hashlib
import json
import random
import time
from dataclasses import dataclass, field
from typing import Any

import httpx2
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


class FakeKeyring:
    """In-memory keyring backend.

    ``fail`` makes every call raise, like a locked or missing keyring. ``fail_set`` and
    ``fail_delete`` fail only that call; the ``*_delay`` attributes slow a call down.
    """

    def __init__(self, *, fail: bool = False) -> None:
        self.password: str | None = None
        self.fail = fail
        self.fail_set = False
        self.fail_delete = False
        self.get_delay = 0.0
        self.set_delay = 0.0
        self.delete_delay = 0.0

    def get_password(self, service: str, username: str) -> str | None:
        self._wait(self.get_delay)
        self._check()
        return self.password

    def set_password(self, service: str, username: str, password: str) -> None:
        self._wait(self.set_delay)
        self._check()
        if self.fail_set:
            raise RuntimeError("keyring unavailable")
        self.password = password

    def delete_password(self, service: str, username: str) -> None:
        self._wait(self.delete_delay)
        self._check()
        if self.fail_delete:
            raise RuntimeError("keyring delete failed")
        self.password = None

    def _check(self) -> None:
        if self.fail:
            raise RuntimeError("keyring unavailable")

    @staticmethod
    def _wait(delay: float) -> None:
        if delay:
            time.sleep(delay)


@dataclass
class FakeServer:
    """``httpx2.MockTransport`` handler that answers each request with the next reply.

    A reply that is an ``httpx2.Response`` is returned as is; anything else is sent as JSON
    with status 200.
    """

    replies: list[Any]
    requests: list[httpx2.Request] = field(default_factory=list)

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        reply = self.replies.pop(0)
        if isinstance(reply, httpx2.Response):
            return reply

        return httpx2.Response(200, json=reply)

    @property
    def sent(self) -> list[dict[str, Any]]:
        """Every command sent, in order, as the JSON objects the server received."""
        return [cmd for req in self.requests for cmd in json.loads(req.content)]

    @property
    def commands(self) -> list[str]:
        """The names (``a`` fields) of every command sent, in order."""
        return [cmd["a"] for cmd in self.sent]

    @property
    def ids(self) -> list[str | None]:
        return [req.url.params.get("id") for req in self.requests]


# --- v2 login ---------------------------------------------------------------------------------
# Built straight from hashlib/cryptography, independent of the code under test, the way MEGA's
# server would: known password and salt, a fresh test RSA key, and a sid carrying the user handle.
PASSWORD = "correct horse battery staple"
EMAIL = "user@example.com"
USER_HANDLE = "AbCdEfGhIjK"  # 11 characters, stored in bytes 16..27 of the sid


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _aes_ecb_encrypt(data: bytes, key: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES128(key), modes.ECB()).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def _mpi(value: int) -> bytes:
    """MEGA MPI: 2-byte big-endian bit length, then the value bytes."""
    bits = value.bit_length()
    return bits.to_bytes(2, "big") + value.to_bytes((bits + 7) // 8, "big")


def _byte_length(value: int) -> int:
    return (value.bit_length() + 7) // 8


@dataclass(frozen=True)
class LoginFixture:
    password: str
    email: str
    password_key: bytes
    user_hash: str
    master_key: bytes
    sid: str
    us0_reply: dict[str, Any]
    us_reply: dict[str, Any]

    @property
    def secrets(self) -> list[str]:
        """Every form in which a secret could end up in a log line."""
        values = [self.password, self.user_hash, self.sid, self.us_reply["k"]]
        for key in (self.password_key, self.master_key):
            values += [key.hex(), _b64(key), base64.b64encode(key).decode(), repr(key)]
        return values


def build_v2_login() -> LoginFixture:
    """A v2 account's ``us0`` and ``us`` replies, built as MEGA's server would."""
    rng = random.Random(7)
    salt = rng.randbytes(32)
    master_key = rng.randbytes(16)

    derived = hashlib.pbkdf2_hmac("sha512", PASSWORD.encode(), salt, 100_000, dklen=32)
    password_key, auth_key = derived[:16], derived[16:]

    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private.private_numbers()
    p, q, d = numbers.p, numbers.q, numbers.d
    u = pow(p, -1, q)

    privk_plain = _mpi(p) + _mpi(q) + _mpi(d) + _mpi(u)
    privk_plain += bytes(-len(privk_plain) % 16)

    sid = rng.randbytes(16) + USER_HANDLE.encode("ascii") + rng.randbytes(16)
    width = _byte_length(p) + _byte_length(q) - 2
    message = int.from_bytes(sid + rng.randbytes(width - len(sid)), "big")
    csid = pow(message, numbers.public_numbers.e, numbers.public_numbers.n)

    return LoginFixture(
        password=PASSWORD,
        email=EMAIL,
        password_key=password_key,
        user_hash=_b64(auth_key),
        master_key=master_key,
        sid=_b64(sid),
        us0_reply={"v": 2, "s": _b64(salt)},
        us_reply={
            "k": _b64(_aes_ecb_encrypt(master_key, password_key)),
            "privk": _b64(_aes_ecb_encrypt(privk_plain, master_key)),
            "csid": _b64(_mpi(csid)),
            "u": USER_HANDLE,
        },
    )


# --- hashcash ---------------------------------------------------------------------------------
# Written from MEGA's description of the scheme, independent of mega_cli.api.hashcash, so a test
# can check a solution without trusting the solver that produced it.
HASHCASH_TOKEN = bytes(range(48))


def make_hashcash_challenge(
    easiness: int = 255, token: bytes = HASHCASH_TOKEN, timestamp: str = "1733580000"
) -> str:
    """An ``X-Hashcash`` challenge header as MEGA sends it."""
    return f"1:{easiness}:{timestamp}:{_b64(token)}"


def hashcash_solution_is_valid(challenge: str, solution: str) -> bool:
    """Check an ``X-Hashcash`` solution header against the challenge header it answers."""
    _, easiness_str, _, token = challenge.split(":")
    version, echoed_token, nonce_b64 = solution.split(":")
    nonce = base64.urlsafe_b64decode(nonce_b64 + "=" * (-len(nonce_b64) % 4))
    if version != "1" or echoed_token != token or len(nonce) != 4:
        return False

    easiness = int(easiness_str)
    mantissa = 2 * (easiness % 64) + 1
    exponent = 3 + 7 * (easiness // 64)
    threshold = mantissa * 2**exponent

    token_bytes = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
    digest = hashlib.sha256(nonce + token_bytes * 262144).digest()
    return int.from_bytes(digest[:4], "big") <= threshold
