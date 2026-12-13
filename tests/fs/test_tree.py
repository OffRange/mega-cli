import json
from typing import Any

import pytest

from mega_cli.api import MegaClient
from mega_cli.api.errors import MegaApiError, MegaProtocolError
from mega_cli.fs.tree import load_nodes
from mega_cli.session import Session, SessionError
from tests.fakes import FakeServer

SESSION = Session(email="a@b.c", sid="sid", master_key=bytes(16), user_handle="AAAAAAAAAAA")


def _raw(handle: str, node_type: int, parent: str = "") -> dict[str, Any]:
    return {"h": handle, "p": parent, "t": node_type, "a": "", "k": "", "ts": 1}


CLOUD, VAULT, BIN = _raw("CLOUD001", 2), _raw("VAULT001", 3), _raw("BIN00001", 4)


def test_nodes_come_from_partial_fetches_and_not_from_the_stale_snapshot(
    client: MegaClient, server: FakeServer
) -> None:
    client.session = SESSION
    deleted = _raw("DELETED1", 0, "CLOUD001")  # still in the snapshot, gone on the server
    server.replies = [
        [{"f": [CLOUD, VAULT, BIN, deleted]}],
        [
            {"f": [CLOUD, _raw("NEW00001", 0, "CLOUD001")]},
            {"f": [VAULT]},
            {"f": [BIN, _raw("TRASHED1", 0, "BIN00001")]},
        ],
    ]

    handles = [node.handle for node in load_nodes(client)]

    assert handles == ["CLOUD001", "NEW00001", "VAULT001", "BIN00001", "TRASHED1"]


def test_partial_fetches_are_sent_as_one_batch(client: MegaClient, server: FakeServer) -> None:
    client.session = SESSION
    server.replies = [
        [{"f": [CLOUD, VAULT, BIN]}],
        [{"f": [CLOUD]}, {"f": [VAULT]}, {"f": [BIN]}],
    ]

    load_nodes(client)

    first, second = (json.loads(request.content) for request in server.requests)
    assert first == [{"a": "f", "c": 1, "r": 1}]
    assert second == [
        {"a": "f", "c": 1, "r": 1, "n": handle, "part": 1}
        for handle in ("CLOUD001", "VAULT001", "BIN00001")
    ]


def test_failed_partial_fetch_is_raised(client: MegaClient, server: FakeServer) -> None:
    client.session = SESSION
    server.replies = [[{"f": [CLOUD, BIN]}], [{"f": [CLOUD]}, -9]]

    with pytest.raises(MegaApiError) as exc:
        load_nodes(client)

    assert exc.value.code == -9


def test_response_without_roots_is_a_protocol_error(client: MegaClient, server: FakeServer) -> None:
    client.session = SESSION
    server.replies = [[{"f": []}]]

    with pytest.raises(MegaProtocolError, match="root"):
        load_nodes(client)


def test_session_without_user_handle_asks_for_a_new_login(
    client: MegaClient, server: FakeServer
) -> None:
    client.session = Session(email="a@b.c", sid="sid", master_key=bytes(16))

    with pytest.raises(SessionError, match="log in again"):
        load_nodes(client)

    assert server.requests == []
