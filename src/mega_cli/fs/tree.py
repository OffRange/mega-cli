from mega_cli.api import MegaClient
from mega_cli.api.commands import FetchNodeTree
from mega_cli.api.errors import MegaApiError, MegaProtocolError
from mega_cli.fs.node import ROOT_NAMES, Node, parse_nodes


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
