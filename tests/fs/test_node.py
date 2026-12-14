from datetime import UTC, datetime
from typing import Any

import pytest

from mega_cli.api.commands import FetchNodeTreeResponse
from mega_cli.crypto import base64url_encode, encrypt_attributes, wrap_key
from mega_cli.fs.node import Node, NodeType, parse_nodes

MASTER_KEY = bytes(range(16))
USER_HANDLE = "AAAAAAAAAAA"
FILE_KEY = bytes(range(32))
FILE_AES_KEY = bytes(a ^ b for a, b in zip(FILE_KEY[:16], FILE_KEY[16:], strict=True))
FOLDER_KEY = bytes(range(100, 116))
CREATED_AT = 1_730_000_000


def _wrapped(key: bytes) -> str:
    return base64url_encode(wrap_key(key, MASTER_KEY))


def _file(**overrides: Any) -> dict[str, Any]:
    return {
        "h": "FILE0001",
        "p": "ROOT0001",
        "t": 0,
        "a": encrypt_attributes({"n": "report.pdf"}, FILE_AES_KEY),
        "k": f"{USER_HANDLE}:{_wrapped(FILE_KEY)}",
        "s": 1234,
        "ts": CREATED_AT,
        **overrides,
    }


def _parse(*raw: dict[str, Any]) -> list[Node]:
    return parse_nodes(
        FetchNodeTreeResponse(f=list(raw)), user_handle=USER_HANDLE, master_key=MASTER_KEY
    )


def test_file_is_decrypted_and_keeps_its_full_key() -> None:
    (node,) = _parse(_file())

    assert node.handle == "FILE0001"
    assert node.parent_handle == "ROOT0001"
    assert node.type is NodeType.FILE
    assert node.name == "report.pdf"
    assert node.size == 1234
    assert node.decrypted
    assert node.key is not None
    assert node.key.full == FILE_KEY


def test_created_at_is_the_utc_creation_time() -> None:
    (node,) = _parse(_file())

    assert node.created_at == datetime.fromtimestamp(CREATED_AT, UTC)
    assert node.created_at.tzinfo is UTC


def test_folder_is_decrypted_and_has_no_size() -> None:
    raw = _file(
        t=1,
        a=encrypt_attributes({"n": "Döcs 📁"}, FOLDER_KEY),
        k=f"{USER_HANDLE}:{_wrapped(FOLDER_KEY)}",
    )
    del raw["s"]
    (node,) = _parse(raw)

    assert node.type is NodeType.FOLDER
    assert node.name == "Döcs 📁"
    assert node.size == 0


@pytest.mark.parametrize(
    ("node_type", "name"), [(2, "Cloud Drive"), (3, "Vault"), (4, "Rubbish Bin")]
)
@pytest.mark.parametrize("extra", [{}, {"k": ""}])  # the API leaves `k` out or sends it empty
def test_root_has_fixed_name_and_no_parent(
    node_type: int, name: str, extra: dict[str, Any]
) -> None:
    (node,) = _parse({"h": "ROOT0001", "p": "", "t": node_type, "a": "", "ts": 1, **extra})

    assert node.name == name
    assert node.parent_handle is None
    assert node.key is None
    assert node.decrypted


@pytest.mark.parametrize(
    "overrides",
    [
        {"k": f"BBBBBBBBBBB:{_wrapped(FILE_KEY)}"},
        {"k": ""},
        {"a": encrypt_attributes({"n": "x"}, bytes(16))},
        {"a": encrypt_attributes({"lbl": 1}, FILE_AES_KEY)},
    ],
    ids=["foreign-key", "no-key", "wrong-attribute-key", "no-name"],
)
def test_undecryptable_node_is_kept_and_marked(overrides: dict[str, Any]) -> None:
    (node,) = _parse(_file(**overrides))

    assert node.handle == "FILE0001"
    assert node.name is None
    assert not node.decrypted


def test_parsing_does_not_expose_key_material(capsys: pytest.CaptureFixture[str]) -> None:
    (node,) = _parse(_file())

    text = repr(node) + capsys.readouterr().out
    for secret in (_wrapped(FILE_KEY), repr(FILE_KEY), repr(FILE_AES_KEY), FILE_KEY.hex()):
        assert secret not in text
    assert "key" not in repr(node)


def test_response_without_nodes_is_empty() -> None:
    response = FetchNodeTreeResponse(f=None)
    assert parse_nodes(response, user_handle=USER_HANDLE, master_key=MASTER_KEY) == []
