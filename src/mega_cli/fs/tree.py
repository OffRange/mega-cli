from dataclasses import dataclass
from pathlib import PurePosixPath

from mega_cli.api import MegaClient
from mega_cli.api.commands import FetchNodeTree
from mega_cli.api.errors import MegaApiError, MegaProtocolError, NodeNotFoundError
from mega_cli.fs.node import ROOT_NAMES, Node, parse_nodes


@dataclass(frozen=True)
class NodeDemo:
    parent: str | None
    handle: str
    name: str


class NodeTree:
    def __init__(self, nodes: list[NodeDemo]):
        self._node_by_handle = {n.handle: n for n in nodes}
        self._children = {(n.parent, n.name): n.handle for n in nodes}

    def resolve(self, path: str) -> NodeDemo:
        parts = PurePosixPath(path).parts
        if parts and parts[0] == "/":
            parts = parts[1:]

        current_handle = None

        for part in parts:
            if part == "..":
                current_handle = (
                    self._node_by_handle[current_handle].parent if current_handle else None
                )
                continue

            if part == ".":
                continue

            try:
                current_handle = self._children[(current_handle, part)]
            except KeyError:
                raise NodeNotFoundError(path, part) from None

        if not current_handle:
            raise NodeNotFoundError(path, path) from None

        return self._node_by_handle[current_handle]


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
        NodeDemo(None, "handle1", "root 1"),
        NodeDemo(None, "handle2", "root 2"),
        NodeDemo("handle1", "handle3", "folder"),
        NodeDemo("handle3", "handle4", "file.pdf"),
        NodeDemo("handle1", "handle5", "root1_file.pdf"),
        NodeDemo("handle2", "handle6", "root2_file.pdf"),
    ]
    tree = NodeTree(nodes)
    print(tree.resolve("/root 1/folder/../folder/./file.pdf"))
