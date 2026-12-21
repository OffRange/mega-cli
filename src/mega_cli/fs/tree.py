from collections import defaultdict
from pathlib import PurePosixPath

from mega_cli.api import MegaClient
from mega_cli.api.commands import FetchNodeTree
from mega_cli.api.errors import (
    DuplicateNameError,
    MegaApiError,
    MegaProtocolError,
    NodeNotFoundError,
)
from mega_cli.fs.node import ROOT_NAMES, Node, NodeType, parse_nodes


class NodeTree:
    def __init__(self, nodes: list[Node]):
        self._node_by_handle = {n.handle: n for n in nodes}
        self._roots = {n.type: n for n in nodes if n.parent_handle is None}
        self._children: defaultdict[str | None, list[Node]] = defaultdict(list)

        for n in nodes:
            self._children[n.parent_handle].append(n)

    def children(self, node: Node) -> list[Node]:
        return list(self._children.get(node.handle, []))

    def resolve(self, path: str) -> Node:
        if path.startswith("handle:"):
            handle = path[len("handle:") :]
            if handle not in self._node_by_handle:
                raise NodeNotFoundError(path, handle)

            return self._node_by_handle[handle]

        parts = PurePosixPath(path).parts
        if parts[:2] == ("//", "bin"):
            node = self._roots[NodeType.RUBBISH_BIN]
            parts = parts[2:]
        else:
            node = self._roots[NodeType.CLOUD_DRIVE_ROOT]
            if parts and parts[0] == "/":
                parts = parts[1:]

        for part in parts:
            if part == "..":
                node = self._node_by_handle[node.parent_handle] if node.parent_handle else node
                continue

            matches = [n for n in self.children(node) if n.name == part]
            if not matches:
                raise NodeNotFoundError(path, part) from None

            if len(matches) > 1:
                raise DuplicateNameError(path, [m.handle for m in matches]) from None

            node = matches[0]

        return node


def load_nodes(client: MegaClient) -> list[Node]:
    """Load all current nodes of the logged-in account.

    A plain ``f`` can return an old snapshot that lacks recent changes. It is only used to find
    the root nodes; their contents come from one partial fetch per root, sent as one batch.
    """
    session = client.session
    assert session is not None, "load_nodes needs a client with a session"

    snapshot = client.request(FetchNodeTree())
    roots = [raw["h"] for raw in snapshot.f or [] if raw["t"] in ROOT_NAMES]
    if not roots:
        raise MegaProtocolError("The node tree has no root nodes")

    nodes: list[Node] = []
    commands = [FetchNodeTree(root_handle=handle, partial=True) for handle in roots]
    for result in client.request_batch(commands):
        if isinstance(result, MegaApiError):
            raise result

        nodes += parse_nodes(result, user_handle=session.user_handle, master_key=session.master_key)

    return nodes
