import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import httpx2
import pytest

from mega_cli.api import MegaClient
from mega_cli.api.errors import MegaProtocolError, UnsupportedAccountVersionError
from mega_cli.auth import _login

BASE_URL = "https://test.example.mega"


@dataclass
class FakeServer:
    replies: list[Any]
    requests: list[httpx2.Request] = field(default_factory=list)

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        return httpx2.Response(200, json=self.replies.pop(0))

    @property
    def commands(self) -> list[str]:
        return [cmd["a"] for req in self.requests for cmd in json.loads(req.content)]


@pytest.fixture
def server() -> FakeServer:
    return FakeServer([])


@pytest.fixture
def client(server: FakeServer) -> Iterator[MegaClient]:
    http = httpx2.Client(base_url=BASE_URL, transport=httpx2.MockTransport(server))
    yield MegaClient(http_client=http, sleep=lambda _: None)
    http.close()


# --- pre-login version checks -----------------------------------------------------------------
def test_v1_account_is_rejected(client: MegaClient, server: FakeServer) -> None:
    server.replies.append([{"v": 1}])
    with pytest.raises(UnsupportedAccountVersionError):
        _login(client, "a@b.c", "password")

    assert server.commands == ["us0"]


@pytest.mark.parametrize(
    "reply",
    [
        pytest.param({"v": 2}, id="v2-without-salt"),
        pytest.param({"v": 3, "s": "c2FsdA"}, id="unknown-version"),
    ],
)
def test_unexpected_prelogin_response_raises_protocol_error(
    client: MegaClient, server: FakeServer, reply: dict[str, Any]
) -> None:
    server.replies.append([reply])
    with pytest.raises(MegaProtocolError, match=r"Unexpected us0 response"):
        _login(client, "a@b.c", "password")

    assert server.commands == ["us0"]


def test_email_is_normalized_before_prelogin(client: MegaClient, server: FakeServer) -> None:
    server.replies.append([{"v": 1}])
    with pytest.raises(UnsupportedAccountVersionError):
        _login(client, "  A@B.C ", "password")

    assert json.loads(server.requests[0].content) == [{"a": "us0", "user": "a@b.c"}]
