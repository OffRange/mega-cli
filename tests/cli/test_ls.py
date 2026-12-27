from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from mega_cli.api import MegaClient
from mega_cli.api.errors import ExitCode
from mega_cli.cli import app, ls, output
from mega_cli.crypto import base64url_encode, encrypt_attributes, wrap_key
from mega_cli.session import Session, SessionStore
from tests.fakes import FakeKeyring, FakeServer

SESSION = Session(email="a@b.c", sid="sid", master_key=bytes(16), user_handle="AAAAAAAAAAA")
TS = 1730000000


def _node(handle: str, parent: str, name: str, *, folder: bool = False) -> dict[str, Any]:
    key = bytes(16 if folder else 32)
    return {
        "h": handle,
        "p": parent,
        "t": int(folder),
        "ts": TS,
        "s": 1500,
        "k": f"{SESSION.user_handle}:{base64url_encode(wrap_key(key, SESSION.master_key))}",
        "a": encrypt_attributes({"n": name}, bytes(16)),
    }


@pytest.fixture(autouse=True)
def setup_tree(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    client: MegaClient,
    server: FakeServer,
    keyring_backend: FakeKeyring,
) -> None:
    store = SessionStore(tmp_path, keyring_backend=keyring_backend)
    store.save(SESSION)
    monkeypatch.setattr(ls, "SessionStore", lambda: store)
    monkeypatch.setattr(ls, "MegaClient", lambda **kwargs: client)
    root = {"h": "ROOT", "t": 2, "ts": TS}
    nodes = [
        root,
        _node("BFILE", "ROOT", "b.txt"),
        _node("DOCS", "ROOT", "Docs", folder=True),
        _node("AFILE", "ROOT", "a.txt"),
        _node("SUB", "DOCS", "Sub", folder=True),
        _node("INNER", "SUB", "[red]deep.txt"),
        {"h": "LOCKED", "p": "ROOT", "t": 0, "ts": TS},
    ]
    server.replies = [[{"f": [root]}], [{"f": nodes}]]


@pytest.mark.parametrize("args", [[], ["/"]])
def test_root(args: list[str]) -> None:
    result = CliRunner().invoke(app, ["ls", *args])
    assert result.exit_code == 0
    out = result.output
    assert out.index("Docs") < out.index("a.txt") < out.index("b.txt")
    assert "undecryptable" in out
    assert "Sub" not in out and "AFILE" not in out
    assert "1.5 kB" in out and output.fmt_datetime(TS) in out
    assert "Folder" in out and "File" in out


def test_recursive_long_listing() -> None:
    result = CliRunner().invoke(app, ["ls", "-R", "-l"])
    assert result.exit_code == 0
    assert "/Docs/Sub" in result.output
    assert "[red]deep.txt" in result.output
    assert "INNER" in result.output and "AFILE" in result.output


def test_single_file() -> None:
    result = CliRunner().invoke(app, ["ls", "/a.txt"])
    assert result.exit_code == 0
    assert "a.txt" in result.output and "b.txt" not in result.output


def test_missing_path() -> None:
    result = CliRunner().invoke(app, ["ls", "/fehlt"])
    assert result.exit_code == ExitCode.NOT_FOUND
    assert "fehlt" in result.stderr
