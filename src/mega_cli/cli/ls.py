from typing import Annotated

import typer
from rich.filesize import decimal
from rich.table import Table
from rich.text import Text

from mega_cli.api import MegaClient
from mega_cli.cli import output
from mega_cli.cli.auth import load_session
from mega_cli.fs.node import Node, NodeType
from mega_cli.fs.tree import NodeTree, load_nodes
from mega_cli.session import SessionStore


def _name(node: Node) -> str:
    return node.name if node.name is not None else f"[undecryptable: {node.handle}]"


def _print_table(nodes: list[Node], long: bool) -> None:
    table = Table()
    table.add_column("Name")
    table.add_column("Size", justify="right")
    table.add_column("Created")
    table.add_column("Type")
    if long:
        table.add_column("Handle")

    for node in nodes:
        is_file = node.type == NodeType.FILE
        cells = [
            Text(_name(node), style="" if node.decrypted else "yellow"),
            Text(decimal(node.size) if is_file else "-"),
            Text(output.fmt_datetime(node.created_at.astimezone())),
            Text("File" if is_file else "Folder"),
        ]
        if long:
            cells.append(Text(node.handle))
        table.add_row(*cells)
    output.console.print(table)


def ls(
    path: Annotated[str, typer.Argument(help="Remote file or folder.")] = "/",
    long: Annotated[bool, typer.Option("-l", "--long", help="Show node handles.")] = False,
    recursive: Annotated[
        bool, typer.Option("-R", "--recursive", help="List all subfolders.")
    ] = False,
) -> None:
    """List files and folders in MEGA."""
    with MegaClient(max_retries=0) as client:
        load_session(client, SessionStore())
        tree = NodeTree(load_nodes(client))

    target = tree.resolve(path)
    if target.type == NodeType.FILE:
        _print_table([target], long)
        return

    pending = [(target, path)]
    while pending:
        folder, label = pending.pop()
        children = sorted(
            tree.children(folder), key=lambda n: (n.type == NodeType.FILE, _name(n).casefold())
        )
        if recursive:
            output.console.print(Text(label, style="bold"))
            for child in reversed(children):
                if child.type == NodeType.FOLDER:
                    pending.append((child, f"{label.rstrip('/')}/{_name(child)}"))
        _print_table(children, long)
