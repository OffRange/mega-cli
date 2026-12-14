import base64
from collections.abc import Iterator

import pytest

from mega_cli.api import hashcash
from mega_cli.api.errors import (
    HashcashChallengeError,
    HashcashTimeoutError,
    MegaClientError,
    MegaHashcashError,
)
from mega_cli.crypto.encoding import base64url_encode
from tests.fakes import HASHCASH_TOKEN, hashcash_solution_is_valid, make_hashcash_challenge

TOKEN = base64url_encode(HASHCASH_TOKEN)


# --- threshold --------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("easiness", "threshold"),
    [
        # mantissa (2 * low 6 bits + 1) shifted by 3 + 7 * (high 2 bits), worked out by hand
        (0, 1 * 2**3),
        (1, 3 * 2**3),
        (63, 127 * 2**3),
        (64, 1 * 2**10),
        (128, 1 * 2**17),
        (192, 1 * 2**24),
        (255, 127 * 2**24),
    ],
)
def test_threshold_from_easiness(easiness: int, threshold: int) -> None:
    assert hashcash.threshold_from_easiness(easiness) == threshold


@pytest.mark.parametrize("easiness", [-1, 256])
def test_threshold_rejects_out_of_range_easiness(easiness: int) -> None:
    with pytest.raises(ValueError, match="easiness"):
        hashcash.threshold_from_easiness(easiness)


# --- parsing ----------------------------------------------------------------------------------
def test_parse_challenge() -> None:
    challenge = hashcash.parse_challenge(make_hashcash_challenge(easiness=192))

    assert challenge.version == "1"
    assert challenge.easiness == 192
    assert challenge.timestamp == "1733580000"
    assert challenge.token == TOKEN
    assert challenge.token_bytes == HASHCASH_TOKEN


def test_parse_challenge_ignores_surrounding_whitespace() -> None:
    challenge = hashcash.parse_challenge(f"  {make_hashcash_challenge()}\r\n")
    assert challenge.token == TOKEN


@pytest.mark.parametrize(
    ("header", "problem"),
    [
        ("", "expected 4 colon-separated fields (version:easiness:timestamp:token), got 1"),
        (f"1:255:{TOKEN}", "expected 4 colon-separated fields"),
        (f"1:255:0:{TOKEN}:extra", "got 5"),
        (f"2:255:0:{TOKEN}", "unsupported version '2', expected '1'"),
        (f"1:abc:0:{TOKEN}", "easiness 'abc' is not a non-negative integer"),
        (f"1:-1:0:{TOKEN}", "easiness '-1' is not a non-negative integer"),
        (f"1::0:{TOKEN}", "easiness '' is not a non-negative integer"),
        (f"1:256:0:{TOKEN}", "easiness 256 is out of range, expected 0 to 255"),
        ("1:255:0:not*base64!", "token is not valid base64url"),
        ("1:255:0:abcde", "token is not valid base64url"),  # impossible length
        ("1:255:0:äöü", "token is not valid base64url"),
        ("1:255:0:AB", "token is not valid base64url"),  # non-canonical: trailing bits set
        (f"1:255:0:{base64url_encode(bytes(47))}", "token is 47 bytes long, expected 48"),
        (f"1:255:0:{base64url_encode(bytes(49))}", "token is 49 bytes long, expected 48"),
    ],
)
def test_malformed_challenge_names_the_problem(header: str, problem: str) -> None:
    with pytest.raises(HashcashChallengeError) as exc:
        hashcash.parse_challenge(header)

    assert problem in str(exc.value)
    assert problem in exc.value.reason
    assert isinstance(exc.value, MegaHashcashError)
    assert isinstance(exc.value, MegaClientError)


def test_standard_base64_alphabet_is_rejected() -> None:
    # MEGA uses base64url; '+' and '/' would be dropped silently by a lenient decoder
    token = base64.b64encode(bytes([0xFB] * 48)).decode()
    assert "+" in token or "/" in token

    with pytest.raises(HashcashChallengeError, match="base64url"):
        hashcash.parse_challenge(f"1:255:0:{token}")


# --- solving ----------------------------------------------------------------------------------
def test_fixed_challenge_is_solved_and_independently_verified() -> None:
    header = make_hashcash_challenge(easiness=255)

    solution = hashcash.solve_challenge_header(header)

    assert hashcash_solution_is_valid(header, solution)
    # Regression value: nonce 0 misses the threshold, nonce 1 is the first one that meets it
    assert solution == f"1:{TOKEN}:AQAAAA"


@pytest.mark.parametrize("easiness", [192, 200, 255])
def test_solutions_meet_the_threshold(easiness: int) -> None:
    header = make_hashcash_challenge(easiness=easiness, token=bytes(range(100, 148)))
    assert hashcash_solution_is_valid(header, hashcash.solve_challenge_header(header))


def test_verifier_rejects_a_wrong_nonce() -> None:
    # Guards the verifier itself: nonce 0 does not meet the threshold for this challenge
    header = make_hashcash_challenge(easiness=255)
    assert not hashcash_solution_is_valid(header, f"1:{TOKEN}:AAAAAA")


def test_build_solution_header_echoes_the_token() -> None:
    challenge = hashcash.parse_challenge(make_hashcash_challenge())
    assert hashcash.build_solution_header(challenge, b"\x01\x02\x03\x04") == f"1:{TOKEN}:AQIDBA"


def test_build_solution_header_rejects_wrong_nonce_length() -> None:
    challenge = hashcash.parse_challenge(make_hashcash_challenge())
    with pytest.raises(ValueError, match="nonce"):
        hashcash.build_solution_header(challenge, b"\x01")


# --- timeout ----------------------------------------------------------------------------------
def _ticking_clock(step: float) -> Iterator[float]:
    now = 0.0
    while True:
        yield now
        now += step


def test_timeout_raises_with_the_configured_value() -> None:
    # Easiness 0: about one in 500 million hashes is accepted, so the solver can't get lucky
    challenge = hashcash.parse_challenge(make_hashcash_challenge(easiness=0))
    ticks = _ticking_clock(step=1.0)

    with pytest.raises(HashcashTimeoutError) as exc:
        hashcash.solve(challenge, timeout=2.5, clock=lambda: next(ticks))

    assert exc.value.timeout == 2.5
    assert exc.value.attempts == 2  # attempts at t=1 and t=2, deadline reached at t=3
    assert "2.5 seconds" in str(exc.value)
    assert isinstance(exc.value, MegaHashcashError)


def test_no_timeout_without_a_limit() -> None:
    challenge = hashcash.parse_challenge(make_hashcash_challenge(easiness=255))

    def clock() -> float:
        raise AssertionError("clock must not be read without a timeout")

    assert len(hashcash.solve(challenge, timeout=None, clock=clock)) == 4


@pytest.mark.parametrize("timeout", [0, -1])
def test_non_positive_timeout_rejected(timeout: float) -> None:
    challenge = hashcash.parse_challenge(make_hashcash_challenge())
    with pytest.raises(ValueError, match="timeout"):
        hashcash.solve(challenge, timeout=timeout)
