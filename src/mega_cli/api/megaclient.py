import json
import logging
import secrets
import time
from collections.abc import Callable, Sequence
from types import TracebackType
from typing import Any, Self, TypeGuard, cast

import httpx2

from mega_cli import __version__
from mega_cli.api import BaseCommand, hashcash
from mega_cli.api.errors import (
    HashcashChallengeError,
    HashcashRoundsExceededError,
    MegaApiError,
    MegaClientError,
    MegaHashcashError,
    MegaProtocolError,
    MegaTransportError,
    command_labels,
)
from mega_cli.logging import install_sid_redaction
from mega_cli.session import Session

log = logging.getLogger(__name__)
install_sid_redaction()

DEFAULT_BASE_URL = "https://g.api.mega.co.nz"
USER_AGENT = f"megacli/{__version__}"

DEFAULT_MAX_HASHCASH_ROUNDS = 3
DEFAULT_HASHCASH_TIMEOUT = 60.0

type BatchResult = list[Any]


def _is_error_code(v: object) -> TypeGuard[int]:
    return isinstance(v, int) and v < 0


def _shape(v: object) -> str:
    """Describe a response without its values, which may hold keys or session IDs."""
    if isinstance(v, list):
        return f"list of {len(v)}"
    if isinstance(v, dict):
        return f"object with keys {sorted(v)}"
    return type(v).__name__


class MegaClient:
    def __init__(
        self,
        *,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = 30,
        max_retries: int = 7,
        initial_backoff: float = 1,
        max_backoff: float = 30,
        http_client: httpx2.Client | None = None,
        sleep: Callable[[float], None] = time.sleep,
        max_hashcash_rounds: int = DEFAULT_MAX_HASHCASH_ROUNDS,
        hashcash_timeout: float | None = DEFAULT_HASHCASH_TIMEOUT,
    ) -> None:
        """
        :param max_hashcash_rounds: How often a request answered with HTTP 402 is resent with a
            solved hashcash challenge. Another 402 after that raises
            :class:`HashcashRoundsExceededError`.
        :param hashcash_timeout: Seconds allowed for solving a single hashcash challenge before
            :class:`HashcashTimeoutError` is raised. ``None`` disables the timeout.
        """
        if max_retries < 0:
            raise ValueError(f"max_retries must not be negative, got {max_retries}")
        if initial_backoff < 0:
            raise ValueError(f"initial_backoff must not be negative, got {initial_backoff}")
        if max_backoff < initial_backoff:
            raise ValueError(
                f"max_backoff ({max_backoff}) must not be smaller than "
                f"initial_backoff ({initial_backoff})"
            )
        if max_hashcash_rounds < 1:
            raise ValueError(f"max_hashcash_rounds must be at least 1, got {max_hashcash_rounds}")
        if hashcash_timeout is not None and hashcash_timeout <= 0:
            raise ValueError(f"hashcash_timeout must be positive, got {hashcash_timeout}")

        self.base_url = base_url.rstrip("/")
        self._http_client = http_client or httpx2.Client(
            base_url=self.base_url, timeout=timeout, headers={"User-Agent": USER_AGENT}
        )
        self._owns_transport = http_client is None
        self._max_retries = max_retries
        self._initial_backoff = initial_backoff
        self._max_backoff = max_backoff
        self._sleep = sleep
        self._max_hashcash_rounds = max_hashcash_rounds
        self._hashcash_timeout = hashcash_timeout

        # The request id only has to be unique per session. So we take a random one so two CLI calls dont reuse one
        self._seq = secrets.randbelow(2**32)

        self._session: Session | None = None
        """Session, set after login"""

    @property
    def sid(self) -> str | None:
        return self._session.sid if self._session is not None else None

    @property
    def session(self) -> Session | None:
        return self._session

    @session.setter
    def session(self, value: Session | None) -> None:
        self._session = value

    def close(self) -> None:
        if self._owns_transport:
            self._http_client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def request[R](self, command: BaseCommand[R]) -> R:
        (result,) = self.request_batch([command])
        if isinstance(result, MegaApiError):
            raise result

        # parsed by command.parse_response in request_batch
        return cast(R, result)

    def request_batch(self, commands: Sequence[BaseCommand]) -> BatchResult:
        if not commands:
            return []

        try:
            data = self._post(commands)
        except (MegaTransportError, MegaProtocolError, MegaHashcashError) as e:
            # These fail the whole request, not one command: record what was in flight for
            # the --verbose traceback. MegaApiError already carries its commands.
            e.add_note(f"While sending: {command_labels([type(cmd) for cmd in commands])}")
            raise

        if isinstance(data, list) and len(data) == len(commands):
            return [
                MegaApiError(item, [type(cmd)])
                if _is_error_code(item)
                else cmd.parse_response(item)
                for item, cmd in zip(data, commands, strict=True)
            ]

        names = [cmd.name for cmd in commands]
        raise MegaProtocolError(
            f"Expected a list of {len(commands)} results for {names}, got {_shape(data)}"
        )

    def _params(self) -> dict[str, str]:
        params = {"id": str(self._seq)}
        sid = self.sid
        if sid:
            params["sid"] = sid

        return params

    def _post(self, commands: Sequence[BaseCommand]) -> Any:
        body = json.dumps([cmd.to_dict() for cmd in commands])
        classes = [type(cmd) for cmd in commands]

        self._seq += 1
        params = self._params()

        delay = self._initial_backoff
        last_error: MegaClientError | None = None

        for attempt in range(self._max_retries + 1):
            if attempt > 0:
                log.debug(
                    "Retry %d/%d in %.2fs: %s",
                    attempt,
                    self._max_retries,
                    delay,
                    last_error,
                )
                self._sleep(delay)
                delay = min(delay * 2, self._max_backoff)

            try:
                response = self._send(body, params)
            except httpx2.TransportError as e:
                last_error = MegaTransportError(f"Network error: {e}")
                last_error.__cause__ = e
                continue

            if response.status_code != 200:
                kind = "Server error" if response.status_code >= 500 else "Unexpected status"
                last_error = MegaTransportError(f"{kind}: HTTP {response.status_code}")
                continue

            data = self._decode(response)

            if _is_error_code(data):  # Entire response got an error
                error = MegaApiError(data, classes)
                if error.is_retryable:
                    last_error = error
                    continue

                raise error

            return data

        # At this point we exhausted all retries and could not get a successful state -> fail
        assert last_error is not None  # the loop always runs at least once
        raise last_error

    def _send(self, body: str, params: dict[str, str]) -> httpx2.Response:
        """POST once, solving hashcash challenges (HTTP 402) up to ``max_hashcash_rounds`` times.

        Every resend uses the same ``params``, so the request id stays the same.
        """
        headers = {"Content-Type": "application/json"}
        rounds = 0

        while True:
            response = self._http_client.post("/cs", content=body, params=params, headers=headers)
            if response.status_code != 402:
                return response

            if rounds >= self._max_hashcash_rounds:
                raise HashcashRoundsExceededError(self._max_hashcash_rounds)

            challenge = response.headers.get("x-hashcash")
            if not challenge:
                raise HashcashChallengeError("HTTP 402 without an X-Hashcash header")

            rounds += 1
            log.debug("HTTP 402: hashcash round %d/%d", rounds, self._max_hashcash_rounds)
            headers["X-Hashcash"] = hashcash.solve_challenge_header(
                challenge, timeout=self._hashcash_timeout
            )

    @staticmethod
    def _decode(response: httpx2.Response) -> Any:
        try:
            return response.json()
        except ValueError:
            content_type = response.headers.get("content-type", "unknown")
            raise MegaProtocolError(
                f"Response is not JSON (Content-Type: {content_type}, "
                f"{len(response.content)} bytes)"
            ) from None
