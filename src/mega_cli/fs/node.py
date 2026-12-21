from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import IntEnum
from typing import Any

from mega_cli.api.commands import FetchNodeTreeResponse
from mega_cli.crypto import NodeKey, decrypt_attributes, decrypt_node_key


class NodeType(IntEnum):
    FILE = 0
    FOLDER = 1
    CLOUD_DRIVE_ROOT = 2
    VAULT = 3
    RUBBISH_BIN = 4


ROOT_NAMES = {
    NodeType.CLOUD_DRIVE_ROOT: "Cloud Drive",
    NodeType.VAULT: "Vault",
    NodeType.RUBBISH_BIN: "Rubbish Bin",
}


@dataclass(frozen=True)
class Node:
    handle: str
    parent_handle: str | None
    """``None`` for root nodes"""
    type: NodeType
    name: str | None
    """``None`` if the node could not be decrypted"""
    size: int
    key: NodeKey | None = field(repr=False)
    """Full node key; ``None`` for root nodes and if it could not be decrypted"""
    created_at: datetime

    @property
    def decrypted(self) -> bool:
        return self.name is not None


def parse_nodes(
    response: FetchNodeTreeResponse, *, user_handle: str, master_key: bytes
) -> list[Node]:
    return [_parse_node(raw, user_handle, master_key) for raw in response.f or []]


def _parse_node(raw: dict[str, Any], user_handle: str, master_key: bytes) -> Node:
    node_type = NodeType(raw["t"])
    name = ROOT_NAMES.get(node_type)
    key: NodeKey | None = None

    if node_type not in ROOT_NAMES:
        key = decrypt_node_key(
            raw.get("k", ""),
            is_file=node_type is NodeType.FILE,
            user_handle=user_handle,
            master_key=master_key,
            share_keys={},  # TODO(M4): see decrypt_node_key
        )
        attributes = decrypt_attributes(raw.get("a", ""), key.aes_key) if key else None
        name = attributes.get("n") if attributes else None

    return Node(
        handle=raw["h"],
        parent_handle=raw.get("p") or None,
        type=node_type,
        name=name,
        size=raw.get("s", 0),
        key=key,
        created_at=datetime.fromtimestamp(raw["ts"], UTC),
    )
