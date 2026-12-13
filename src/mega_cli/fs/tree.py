from collections import defaultdict
from dataclasses import dataclass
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


@dataclass(frozen=True)
class NodeDemo:
    type: NodeType
    parent: str | None
    handle: str
    name: str


class NodeTree:
    def __init__(self, nodes: list[NodeDemo]):
        self._node_by_handle = {n.handle: n for n in nodes}
        self._roots = {n.type: n for n in nodes if n.parent is None}
        self._children = defaultdict(list)

        for n in nodes:
            self._children[(n.parent, n.name)].append(n)

    def resolve(self, path: str) -> NodeDemo:
        if path.startswith("handle:"):
            handle = path[len("handle:") :]
            return self._node_by_handle[handle]

        parts = PurePosixPath(path).parts
        if parts and parts[0] == "/":
            parts = parts[1:]

        if path.startswith("//bin"):
            node = self._roots[NodeType.RUBBISH_BIN]
            parts = parts[2:]  # Skipp // and bin entry
        else:
            node = self._roots[NodeType.CLOUD_DRIVE_ROOT]

        for part in parts:
            if part == "..":
                node = self._node_by_handle[node.parent] if node.parent else node
                continue

            matches: list[NodeDemo] = self._children.get((node.handle, part), [])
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

    snapshot = client.request(FetchNodeTree())
    roots = [raw["h"] for raw in snapshot.f or [] if raw["t"] in ROOT_NAMES]
    if not roots:
        raise MegaProtocolError("The node tree has no root nodes")

    # Once we reach this code, the first fetch succeeded which means the client holds a valid session
    assert session is not None and session.user_handle is not None
    nodes: list[Node] = []
    commands = [FetchNodeTree(root_handle=handle, partial=True) for handle in roots]
    for result in client.request_batch(commands):
        if isinstance(result, MegaApiError):
            raise result

        nodes += parse_nodes(result, user_handle=session.user_handle, master_key=session.master_key)

    return nodes


if __name__ == "__main__":
    nodes = [
        NodeDemo(NodeType.CLOUD_DRIVE_ROOT, None, "handle1", "root 1"),
        NodeDemo(NodeType.RUBBISH_BIN, None, "handle2", "root 2"),
        NodeDemo(NodeType.FOLDER, "handle1", "handle3", "folder"),
        NodeDemo(NodeType.FILE, "handle3", "handle4", "file.pdf"),
        NodeDemo(NodeType.FILE, "handle1", "handle5", "root1_file.pdf"),
        NodeDemo(NodeType.FILE, "handle2", "handle6", "root2_file.pdf"),
        NodeDemo(NodeType.FILE, "handle3", "handle7", "file.pdf"),
    ]
    tree = NodeTree(nodes)
    print(tree.resolve("//bin/root2_file.pdf"))
    try:
        print(tree.resolve("/folder/../folder/./file.pdf"))
    except Exception as e:
        print(e)
    print(tree.resolve("handle:handle4"))
