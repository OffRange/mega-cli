import json
import logging
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

import httpx2
import pytest

from mega_cli.api import BaseCommand, Field, MegaClient, hashcash
from mega_cli.api.errors import (
    HashcashChallengeError,
    HashcashRoundsExceededError,
    HashcashTimeoutError,
    MegaApiError,
    MegaClientError,
    MegaErrorCode,
    MegaHashcashError,
    MegaProtocolError,
    MegaTransportError,
)
from mega_cli.session import Session as MegaSession
from tests.fakes import FakeServer, hashcash_solution_is_valid, make_hashcash_challenge

BASE_URL = "https://test.example.mega"
SECRET_SID = "SeCrEtSiD-do-not-log-0123456789abcdef"
SECRET_UH = "SeCrEtUserHash-do-not-leak"


class Ping(BaseCommand, name="ping"):
    pass


class Login(BaseCommand, name="us"):
    email: str = Field(api_alias="user")
    b64_auth_key: str = Field(api_alias="uh")


@pytest.fixture
def sleeps() -> list[float]:
    return []


@pytest.fixture
def make_client(sleeps: list[float]) -> Iterator[Callable[..., tuple[MegaClient, FakeServer]]]:
    clients: list[MegaClient] = []

    def factory(
        *replies: Any, sid: str | None = None, **kwargs: Any
    ) -> tuple[MegaClient, FakeServer]:
        server = FakeServer(list(replies))
        http = httpx2.Client(base_url=BASE_URL, transport=httpx2.MockTransport(server))
        # Never really sleep: record the requested delays instead
        client = MegaClient(http_client=http, sleep=sleeps.append, **kwargs)
        if sid is not None:
            client.session = MegaSession(
                email="a@b.c", sid=sid, master_key=bytes(16), user_handle="handle"
            )
        clients.append(client)
        return client, server

    yield factory
    for c in clients:
        c._http_client.close()


# --- request id & sid -------------------------------------------------------------------------
def test_request_id_increments_per_call(make_client: Callable[..., Any]) -> None:
    client, server = make_client([0], [0], [0])
    for _ in range(3):
        client.request(Ping())

    first = int(server.ids[0])
    assert server.ids == [str(first), str(first + 1), str(first + 2)]


def test_body_is_command_array(make_client: Callable[..., Any]) -> None:
    client, server = make_client([0])
    client.request(Login(email="a@b.c", b64_auth_key="uh"))

    assert json.loads(server.requests[0].content) == [{"a": "us", "user": "a@b.c", "uh": "uh"}]


def test_sid_is_sent_only_with_a_session(make_client: Callable[..., Any]) -> None:
    client, server = make_client([0], [0])
    client.request(Ping())
    client.session = MegaSession(
        email="a@b.c", sid=SECRET_SID, master_key=bytes(16), user_handle="handle"
    )
    client.request(Ping())

    assert "sid" not in server.requests[0].url.params
    assert server.requests[1].url.params["sid"] == SECRET_SID


# --- error codes ------------------------------------------------------------------------------
def test_error_code_as_whole_response_raises(make_client: Callable[..., Any]) -> None:
    client, _ = make_client(MegaErrorCode.EARGS)  # -3
    with pytest.raises(MegaApiError) as exc:
        client.request(Ping())

    assert exc.value.error is MegaErrorCode.EARGS
    assert exc.value.commands == (Ping,)


def test_error_code_in_result_array_raises(make_client: Callable[..., Any]) -> None:
    client, _ = make_client([MegaErrorCode.ENOENT])  # -9
    with pytest.raises(MegaApiError) as exc:
        client.request(Ping())

    assert exc.value.error is MegaErrorCode.ENOENT


def test_batch_returns_per_command_errors(make_client: Callable[..., Any]) -> None:
    client, _ = make_client([{"ok": 1}, -11])
    first, second = client.request_batch([Ping(), Ping()])

    assert first == {"ok": 1}
    assert isinstance(second, MegaApiError)
    assert second.error is MegaErrorCode.EACCESS


def test_unknown_error_code_is_kept(make_client: Callable[..., Any]) -> None:
    client, _ = make_client(-999)
    with pytest.raises(MegaApiError) as exc:
        client.request(Ping())

    assert exc.value.code == -999
    assert exc.value.error is None


# --- EAGAIN retries ---------------------------------------------------------------------------
def test_eagain_twice_then_success(make_client: Callable[..., Any], sleeps: list[float]) -> None:
    client, server = make_client(-3, -3, [{"ok": 1}])

    assert client.request(Ping()) == {"ok": 1}
    assert len(server.requests) == 3  # 3 calls in total
    assert len(sleeps) == 2  # 2 retries


def test_retries_reuse_request_id(make_client: Callable[..., Any]) -> None:
    client, server = make_client(-3, -3, [0])
    client.request(Ping())

    assert len(set(server.ids)) == 1


def test_permanent_eagain_raises_after_max_retries(
    make_client: Callable[..., Any], sleeps: list[float]
) -> None:
    client, server = make_client(*[-3] * 4, max_retries=3)
    with pytest.raises(MegaApiError) as exc:
        client.request(Ping())

    assert exc.value.error is MegaErrorCode.EAGAIN
    assert len(server.requests) == 4  # first attempt + 3 retries
    assert len(sleeps) == 3


def test_backoff_is_exponential_and_capped(
    make_client: Callable[..., Any], sleeps: list[float]
) -> None:
    client, _ = make_client(*[-3] * 6, max_retries=5, initial_backoff=0.5, max_backoff=3)
    with pytest.raises(MegaApiError):
        client.request(Ping())

    assert sleeps == [0.5, 1, 2, 3, 3]


@pytest.mark.parametrize(
    "code",
    [
        code
        for code in MegaErrorCode
        if code != MegaErrorCode.EAGAIN and code != MegaErrorCode.ERATELIMIT
    ],
)
def test_non_eagain_raises_immediately(
    make_client: Callable[..., Any], sleeps: list[float], code: int
) -> None:
    client, server = make_client(code)
    with pytest.raises(MegaApiError) as exc:
        client.request(Ping())

    assert exc.value.code == code
    assert len(server.requests) == 1
    assert sleeps == []


# --- HTTP status retries ----------------------------------------------------------------------
@pytest.mark.parametrize("status", [400, 403, 404, 429, 500, 503])
def test_non_200_status_is_retried(
    make_client: Callable[..., Any], sleeps: list[float], status: int
) -> None:
    client, server = make_client(httpx2.Response(status), [{"ok": 1}])

    assert client.request(Ping()) == {"ok": 1}
    assert len(server.requests) == 2
    assert len(sleeps) == 1
    assert len(set(server.ids)) == 1  # retry reuses the request id


@pytest.mark.parametrize(
    ("status", "message"),
    [(404, "Unexpected status: HTTP 404"), (502, "Server error: HTTP 502")],
)
def test_permanent_non_200_raises_after_max_retries(
    make_client: Callable[..., Any], sleeps: list[float], status: int, message: str
) -> None:
    client, server = make_client(*[httpx2.Response(status)] * 3, max_retries=2)
    with pytest.raises(MegaTransportError, match=message):
        client.request(Ping())

    assert len(server.requests) == 3  # first attempt + 2 retries
    assert len(sleeps) == 2


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"max_retries": -1}, "max_retries"),
        ({"initial_backoff": -1}, "initial_backoff"),
        ({"initial_backoff": 5, "max_backoff": 1}, "max_backoff"),
        ({"max_hashcash_rounds": 0}, "max_hashcash_rounds"),
        ({"hashcash_timeout": 0}, "hashcash_timeout"),
        ({"hashcash_timeout": -1}, "hashcash_timeout"),
    ],
)
def test_invalid_config_rejected(kwargs: dict[str, Any], match: str) -> None:
    with pytest.raises(ValueError, match=match):
        MegaClient(**kwargs)


# --- secrets ----------------------------------------------------------------------------------
def test_error_str_and_repr_hide_secrets(make_client: Callable[..., Any]) -> None:
    client, _ = make_client([-9], sid=SECRET_SID)
    with pytest.raises(MegaApiError) as exc:
        client.request(Login(email="a@b.c", b64_auth_key=SECRET_UH))

    for text in (str(exc.value), repr(exc.value)):
        assert SECRET_UH not in text
        assert SECRET_SID not in text


def test_sid_never_logged(
    make_client: Callable[..., Any], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    client, _ = make_client(-3, [0], sid=SECRET_SID)
    client.request(Ping())

    # httpx2's request log line must still be there, just without the sid
    assert any(r.name == "httpx2" for r in caplog.records)
    assert "sid=<redacted>" in caplog.text
    assert SECRET_SID not in caplog.text


@pytest.mark.parametrize(
    ("reply", "shape"),
    [
        ([{"csid": SECRET_SID}, {"k": SECRET_UH}], "got list of 2"),
        ({"csid": SECRET_SID, "k": SECRET_UH}, "got object with keys ['csid', 'k']"),
        (SECRET_SID, "got str"),
    ],
)
def test_unexpected_batch_reply_error_hides_values(
    make_client: Callable[..., Any], reply: Any, shape: str
) -> None:
    client, _ = make_client(reply)
    with pytest.raises(MegaProtocolError) as exc:
        client.request(Ping())

    message = str(exc.value)
    assert shape in message
    assert SECRET_SID not in message
    assert SECRET_UH not in message


def test_non_json_error_hides_body(make_client: Callable[..., Any]) -> None:
    body = f"<html>csid={SECRET_SID}</html>"
    client, _ = make_client(httpx2.Response(200, text=body, headers={"content-type": "text/html"}))
    with pytest.raises(MegaProtocolError) as exc:
        client.request(Ping())

    message = str(exc.value)
    assert f"Content-Type: text/html, {len(body)} bytes" in message
    assert SECRET_SID not in message


# --- request-level errors note the commands in flight -----------------------------------------
@pytest.mark.parametrize(
    "reply",
    [
        httpx2.Response(503),  # transport
        httpx2.Response(200, text="<html>"),  # protocol: not JSON
    ],
    ids=["transport", "not-json"],
)
def test_request_errors_note_commands_in_flight(
    make_client: Callable[..., Any], reply: Any
) -> None:
    client, _ = make_client(reply, max_retries=0)
    with pytest.raises((MegaTransportError, MegaProtocolError)) as exc:
        client.request_batch([Ping(), Ping()])

    assert exc.value.__notes__ == ["While sending: Ping ('ping'), Ping ('ping')"]


def test_batch_shape_error_names_its_commands(make_client: Callable[..., Any]) -> None:
    client, _ = make_client({"not": "a list"})
    with pytest.raises(MegaProtocolError, match=r"\['ping', 'ping'\]"):
        client.request_batch([Ping(), Ping()])


@dataclass
class SessionResponse:
    session_id: str = Field(api_alias="csid")


class Session(BaseCommand[SessionResponse], name="session"):
    pass


def test_parse_error_knows_its_command(make_client: Callable[..., Any]) -> None:
    client, _ = make_client([0, {"unexpected": 1}])
    with pytest.raises(MegaProtocolError, match=r"for 'session'") as exc:
        client.request_batch([Ping(), Session()])

    # Only the command whose response could not be parsed, not the whole batch
    assert "'ping'" not in str(exc.value)


# --- hashcash (HTTP 402) ----------------------------------------------------------------------
def payment_required(challenge: str | None = None) -> httpx2.Response:
    headers = {"x-hashcash": challenge} if challenge is not None else {}
    return httpx2.Response(402, headers=headers)


def test_402_is_resent_with_solution_and_same_request_id(make_client: Callable[..., Any]) -> None:
    challenge = make_hashcash_challenge(easiness=255)
    client, server = make_client(payment_required(challenge), [{"ok": 1}])

    assert client.request(Login(email="a@b.c", b64_auth_key="uh")) == {"ok": 1}

    first, second = server.requests
    assert "x-hashcash" not in first.headers
    assert hashcash_solution_is_valid(challenge, second.headers["x-hashcash"])
    assert second.url.params["id"] == first.url.params["id"]
    assert second.content == first.content


def test_each_402_round_answers_its_own_challenge(make_client: Callable[..., Any]) -> None:
    first = make_hashcash_challenge(easiness=255, token=bytes(range(48)))
    second = make_hashcash_challenge(easiness=255, token=bytes(range(1, 49)))
    client, server = make_client(payment_required(first), payment_required(second), [0])

    client.request(Ping())

    assert len(server.requests) == 3
    assert hashcash_solution_is_valid(first, server.requests[1].headers["x-hashcash"])
    assert hashcash_solution_is_valid(second, server.requests[2].headers["x-hashcash"])
    assert len(set(server.ids)) == 1


def test_402_does_not_count_as_retry(make_client: Callable[..., Any], sleeps: list[float]) -> None:
    client, _ = make_client(payment_required(make_hashcash_challenge()), [0], max_retries=0)

    client.request(Ping())
    assert sleeps == []


@pytest.mark.parametrize("rounds", [1, 3])
def test_permanent_402_stops_after_configured_rounds(
    make_client: Callable[..., Any],
    monkeypatch: pytest.MonkeyPatch,
    sleeps: list[float],
    rounds: int,
) -> None:
    solved: list[str] = []

    def fake_solver(header: str, *, timeout: float | None) -> str:
        solved.append(header)
        return "1:token:nonce"

    monkeypatch.setattr(hashcash, "solve_challenge_header", fake_solver)
    challenge = make_hashcash_challenge()
    client, server = make_client(
        *[payment_required(challenge)] * (rounds + 1), max_hashcash_rounds=rounds
    )

    with pytest.raises(HashcashRoundsExceededError) as exc:
        client.request(Ping())

    assert exc.value.rounds == rounds
    assert isinstance(exc.value, MegaHashcashError)
    assert isinstance(exc.value, MegaClientError)
    assert len(solved) == rounds  # the last 402 is not solved in vain
    assert len(server.requests) == rounds + 1  # first attempt + one per solved round
    assert sleeps == []  # 402 rounds are not retried with backoff
    assert exc.value.__notes__ == ["While sending: Ping ('ping')"]


def test_default_hashcash_rounds_are_limited(
    make_client: Callable[..., Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hashcash, "solve_challenge_header", lambda _h, *, timeout: "solved")
    challenge = make_hashcash_challenge()
    # More 402s than the client will ever take: it must stop on its own
    client, server = make_client(*[payment_required(challenge)] * 100)

    with pytest.raises(HashcashRoundsExceededError):
        client.request(Ping())

    assert len(server.requests) < 100


@pytest.mark.parametrize(
    ("response", "problem"),
    [
        (payment_required(), "HTTP 402 without an X-Hashcash header"),
        (payment_required(""), "HTTP 402 without an X-Hashcash header"),
        (payment_required("1:255:abc"), "expected 4 colon-separated fields"),
        (payment_required("1:255:0:***"), "token is not valid base64url"),
    ],
    ids=["missing", "empty", "field-count", "base64"],
)
def test_malformed_challenge_raises_without_resending(
    make_client: Callable[..., Any], response: httpx2.Response, problem: str
) -> None:
    client, server = make_client(response)

    with pytest.raises(HashcashChallengeError, match=problem):
        client.request(Ping())

    assert len(server.requests) == 1


def test_hashcash_timeout_is_passed_to_the_solver(
    make_client: Callable[..., Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    def too_slow(header: str, *, timeout: float | None) -> str:
        assert timeout is not None
        raise HashcashTimeoutError(timeout, attempts=7)

    monkeypatch.setattr(hashcash, "solve_challenge_header", too_slow)
    client, server = make_client(payment_required(make_hashcash_challenge()), hashcash_timeout=4)

    with pytest.raises(HashcashTimeoutError) as exc:
        client.request(Ping())

    assert exc.value.timeout == 4
    assert len(server.requests) == 1
