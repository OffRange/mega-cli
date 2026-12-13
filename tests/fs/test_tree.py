import json
from datetime import UTC, datetime
from typing import Any

import pytest

from mega_cli.api import MegaClient
from mega_cli.api.errors import (
    DuplicateNameError,
    MegaApiError,
    MegaProtocolError,
    NodeNotFoundError,
)
from mega_cli.fs.node import Node, NodeType
from mega_cli.fs.tree import NodeTree, load_nodes
from mega_cli.session import Session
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


def _node(handle: str, parent: str | None, node_type: NodeType, name: str | None) -> Node:
    return Node(
        handle=handle,
        parent_handle=parent,
        type=node_type,
        name=name,
        size=0,
        key=None,
        created_at=datetime.fromtimestamp(1, UTC),
    )


@pytest.fixture
def tree() -> NodeTree:
    return NodeTree(
        [
            _node("CLOUD", None, NodeType.CLOUD_DRIVE_ROOT, "Cloud Drive"),
            _node("VAULT", None, NodeType.VAULT, "Vault"),
            _node("BIN", None, NodeType.RUBBISH_BIN, "Rubbish Bin"),
            _node("A", "CLOUD", NodeType.FOLDER, "a"),
            _node("B", "A", NodeType.FOLDER, "b"),
            _node("C", "B", NodeType.FILE, "c.txt"),
            _node("DUP1", "A", NodeType.FILE, "dup.txt"),
            _node("DUP2", "A", NodeType.FILE, "dup.txt"),
            _node("LOCKED", "A", NodeType.FILE, None),
            _node("VAULTED", "VAULT", NodeType.FILE, "vaulted.txt"),
            _node("TRASHED", "BIN", NodeType.FILE, "trashed.txt"),
        ]
    )


@pytest.mark.parametrize(
    ("path", "handle"),
    [
        ("", "CLOUD"),
        ("/", "CLOUD"),
        ("/a", "A"),
        ("a/b", "B"),
        ("/a/b/", "B"),
        ("/a/b/c.txt", "C"),
        ("/a/./b/../b/c.txt", "C"),
        ("/..", "CLOUD"),
        ("//bin", "BIN"),
        ("//bin/", "BIN"),
        ("//bin/trashed.txt", "TRASHED"),
        ("//bin/..", "BIN"),
        ("handle:C", "C"),
        ("handle:DUP2", "DUP2"),
        ("handle:LOCKED", "LOCKED"),
    ],
)
def test_path_resolves_to_node(tree: NodeTree, path: str, handle: str) -> None:
    assert tree.resolve(path).handle == handle


@pytest.mark.parametrize(
    ("path", "segment"),
    [
        ("/missing", "missing"),
        ("/a/missing/c.txt", "missing"),
        ("/a/b/c.txt/d", "d"),
        ("handle:missing", "missing"),
    ],
)
def test_missing_path_names_the_first_missing_segment(
    tree: NodeTree, path: str, segment: str
) -> None:
    with pytest.raises(NodeNotFoundError) as exc:
        tree.resolve(path)

    assert exc.value.segment == segment


@pytest.mark.parametrize(
    "path",
    ["/trashed.txt", "/Rubbish Bin", "/bin", "//binary", "/vaulted.txt", "/Vault", "//vault"],
)
def test_bin_and_vault_are_not_reachable_through_other_paths(tree: NodeTree, path: str) -> None:
    with pytest.raises(NodeNotFoundError):
        tree.resolve(path)


def test_duplicate_names_raise_with_all_handles(tree: NodeTree) -> None:
    with pytest.raises(DuplicateNameError) as exc:
        tree.resolve("/a/dup.txt")

    assert exc.value.handles == ("DUP1", "DUP2")


def test_children_are_direct_and_include_duplicates_and_undecryptable_nodes(
    tree: NodeTree,
) -> None:
    children = tree.children(tree.resolve("/a"))

    assert [node.handle for node in children] == ["B", "DUP1", "DUP2", "LOCKED"]
    assert [node.handle for node in children if not node.decrypted] == ["LOCKED"]


def test_file_has_no_children(tree: NodeTree) -> None:
    assert tree.children(tree.resolve("/a/b/c.txt")) == []


def test_changing_the_returned_children_does_not_change_the_tree(tree: NodeTree) -> None:
    folder = tree.resolve("/a/b")
    tree.children(folder).clear()

    assert [node.handle for node in tree.children(folder)] == ["C"]
