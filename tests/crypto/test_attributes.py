from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from mega_cli.crypto.attributes import decrypt_attributes, encrypt_attributes
from mega_cli.crypto.encoding import base64url_decode, base64url_encode

KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
OTHER_KEY = bytes.fromhex("f0e0d0c0b0a090807060504030201000")


def _reference_blob(plain: bytes, key: bytes = KEY) -> str:
    """Build an ``a`` blob by hand: zero-pad, AES-128-CBC with zero IV, base64url."""
    plain += b"\x00" * (-len(plain) % 16)
    encryptor = Cipher(algorithms.AES128(key), modes.CBC(bytes(16))).encryptor()
    return base64url_encode(encryptor.update(plain) + encryptor.finalize())


@pytest.mark.parametrize(
    "attrs",
    [
        {"n": "a"},
        {"n": "report.pdf"},
        {"n": "a much longer file name that spans several AES blocks.tar.gz"},
        {"n": "Übersicht - Prüfung 2026 ✓.pdf"},  # German to test ü, ä, etc.
        {"n": "🎉 party 🦊.jpg"},
        {"n": ""},
    ],
)
def test_round_trip(attrs: dict[str, Any]) -> None:
    assert decrypt_attributes(encrypt_attributes(attrs, KEY), KEY) == attrs


@pytest.mark.parametrize("name_length", range(5, 40))
def test_round_trip_around_block_boundaries(name_length: int) -> None:
    attrs = {"n": "x" * name_length}
    blob = encrypt_attributes(attrs, KEY)
    assert len(base64url_decode(blob)) % 16 == 0
    assert decrypt_attributes(blob, KEY) == attrs


def test_round_trip_keeps_all_fields() -> None:
    attrs = {"n": "report.pdf", "c": "AbCdEfGhIjKlMnOpQrStUvWx", "lbl": 3, "fav": 1, "zz": [1, 2]}
    decrypted = decrypt_attributes(encrypt_attributes(attrs, KEY), KEY)
    assert decrypted == attrs

    assert decrypted is not None
    decrypted["n"] = "renamed.pdf"
    assert decrypt_attributes(encrypt_attributes(decrypted, KEY), KEY) == {
        **attrs,
        "n": "renamed.pdf",
    }


def test_encrypt_matches_reference_blob() -> None:
    # Multi-block and non-ASCII, so ECB instead of CBC or a wrong encoding would show up.
    attrs = {"n": "Übersicht über alle Dateien.pdf", "lbl": 2}
    plain = 'MEGA{"n":"Übersicht über alle Dateien.pdf","lbl":2}'.encode()
    assert encrypt_attributes(attrs, KEY) == _reference_blob(plain)


def test_decrypt_reference_blob() -> None:
    blob = _reference_blob(b'MEGA{"n":"a name longer than one block.txt","c":"xyz"}')
    assert decrypt_attributes(blob, KEY) == {"n": "a name longer than one block.txt", "c": "xyz"}


@pytest.mark.parametrize(
    "blob",
    [
        pytest.param(_reference_blob(b'{"n":"report.pdf"}'), id="missing MEGA prefix"),
        pytest.param(_reference_blob(b'MEGA["n","report.pdf"]'), id="not a JSON object"),
        pytest.param(_reference_blob(b'MEGA{"n":"report.pdf"'), id="invalid JSON"),
        pytest.param(_reference_blob(b'MEGA{"n":"\xff\xfe"}'), id="invalid UTF-8"),
        pytest.param(_reference_blob(b'MEGA{"n":"x"}', OTHER_KEY), id="wrong key"),
        pytest.param("not base64!", id="invalid base64"),
        pytest.param(base64url_encode(b"x" * 15), id="not a multiple of the block size"),
        pytest.param("", id="empty"),
    ],
)
def test_decrypt_returns_none_for_undecryptable_blobs(blob: str) -> None:
    assert decrypt_attributes(blob, KEY) is None


def test_decrypt_returns_none_for_invalid_key_length() -> None:
    blob = encrypt_attributes({"n": "x"}, KEY)
    assert decrypt_attributes(blob, b"short") is None
