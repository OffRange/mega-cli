from collections.abc import Iterator

import httpx2
import pytest

from mega_cli.api import MegaClient
from tests.fakes import FakeKeyring, FakeServer

BASE_URL = "https://test.example.mega"


@pytest.fixture
def server() -> FakeServer:
    return FakeServer([])


@pytest.fixture
def client(server: FakeServer) -> Iterator[MegaClient]:
    """A client that talks to ``server`` and never sleeps between retries."""
    http = httpx2.Client(base_url=BASE_URL, transport=httpx2.MockTransport(server))
    yield MegaClient(http_client=http, sleep=lambda _: None)
    http.close()


@pytest.fixture
def keyring_backend() -> FakeKeyring:
    return FakeKeyring()
