"""Test doubles shared across the test suite."""

import json
import time
from dataclasses import dataclass, field
from typing import Any

import httpx2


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
