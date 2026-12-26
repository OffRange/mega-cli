import logging

import pytest

from mega_cli.crypto.encoding import base64url_encode
from mega_cli.crypto.keys import wrap_key
from mega_cli.crypto.nodekeys import (
    NodeKey,
    decrypt_node_key,
    pack_file_key,
    parse_node_key_entries,
)

MASTER_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
OTHER_KEY = bytes.fromhex("f0e0d0c0b0a090807060504030201000")
SHARE_KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")

USER_HANDLE = "AAAAAAAAAAA"  # 11 chars = 8-byte user handle
OTHER_USER_HANDLE = "BBBBBBBBBBB"
SHARE_HANDLE = "CCCCCCCC"  # 8 chars = 6-byte share root handle
UNKNOWN_SHARE_HANDLE = "DDDDDDDD"

FILE_KEY = bytes(range(32))
FOLDER_KEY = bytes(range(100, 116))


def _entry(handle: str, plain_key: bytes, wrapping_key: bytes) -> str:
    return f"{handle}:{base64url_encode(wrap_key(plain_key, wrapping_key))}"


def _decrypt(
    k: str,
    is_file: bool = True,
    share_keys: dict[str, bytes] | None = None,
) -> NodeKey | None:
    return decrypt_node_key(
        k,
        is_file=is_file,
        user_handle=USER_HANDLE,
        master_key=MASTER_KEY,
        share_keys=share_keys or {},
    )


# --- parsing the k field ---
def test_parse_single_entry() -> None:
    assert parse_node_key_entries("h:key") == [("h", "key")]


def test_parse_multiple_entries() -> None:
    assert parse_node_key_entries("h1:key1/h2:key2/h3:key3") == [
        ("h1", "key1"),
        ("h2", "key2"),
        ("h3", "key3"),
    ]


@pytest.mark.parametrize("k", ["", "bare-key-without-handle", "a:b:c", "/"])
def test_parse_skips_malformed_entries(k: str) -> None:
    assert parse_node_key_entries(k) == []


def test_parse_keeps_valid_entries_next_to_malformed_ones() -> None:
    assert parse_node_key_entries("broken/h:key") == [("h", "key")]


# --- entry of the current user is chosen ---
def test_own_entry_is_chosen_among_other_users() -> None:
    k = "/".join(
        [
            _entry(OTHER_USER_HANDLE, bytes(32), OTHER_KEY),
            _entry(USER_HANDLE, FILE_KEY, MASTER_KEY),
        ]
    )
    node_key = _decrypt(k)
    assert node_key is not None
    assert node_key.full == FILE_KEY


def test_own_entry_is_preferred_over_share_entry() -> None:
    # Both entries are usable; the share entry comes first but wraps a different key,
    # so the result shows which one was taken.
    k = "/".join(
        [
            _entry(SHARE_HANDLE, bytes(32), SHARE_KEY),
            _entry(USER_HANDLE, FILE_KEY, MASTER_KEY),
        ]
    )
    node_key = _decrypt(k, share_keys={SHARE_HANDLE: SHARE_KEY})
    assert node_key is not None
    assert node_key.full == FILE_KEY


# --- file (32 bytes) and folder (16 bytes) keys ---
def test_file_key() -> None:
    node_key = _decrypt(_entry(USER_HANDLE, FILE_KEY, MASTER_KEY), is_file=True)
    assert node_key is not None
    assert node_key.full == FILE_KEY
    assert node_key.aes_key == bytes(
        a ^ b for a, b in zip(FILE_KEY[:16], FILE_KEY[16:], strict=True)
    )
    assert node_key.nonce == FILE_KEY[16:24]
    assert node_key.meta_mac == FILE_KEY[24:32]


def test_folder_key() -> None:
    node_key = _decrypt(_entry(USER_HANDLE, FOLDER_KEY, MASTER_KEY), is_file=False)
    assert node_key is not None
    assert node_key.full == FOLDER_KEY
    assert node_key.aes_key == FOLDER_KEY
    assert node_key.nonce is None
    assert node_key.meta_mac is None


def test_folder_sized_key_on_file_node_is_rejected() -> None:
    assert _decrypt(_entry(USER_HANDLE, FOLDER_KEY, MASTER_KEY), is_file=True) is None


def test_file_sized_key_on_folder_node_is_rejected() -> None:
    assert _decrypt(_entry(USER_HANDLE, FILE_KEY, MASTER_KEY), is_file=False) is None


# --- hand-computed test vectors (independent of wrap_key) ---
def test_folder_key_vector_fips197() -> None:
    wrapped = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    k = f"{USER_HANDLE}:{base64url_encode(wrapped)}"
    node_key = _decrypt(k, is_file=False)
    assert node_key is not None
    assert node_key.full == bytes.fromhex("00112233445566778899aabbccddeeff")
    assert node_key.aes_key == node_key.full


def test_file_key_vector_sp800_38a() -> None:
    wrapped = bytes.fromhex("3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf")
    k = f"{SHARE_HANDLE}:{base64url_encode(wrapped)}"
    node_key = _decrypt(k, is_file=True, share_keys={SHARE_HANDLE: SHARE_KEY})
    assert node_key is not None
    assert node_key.full == bytes.fromhex(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
    )
    # 6bc1bee22e409f96e93d7e117393172a XOR ae2d8a571e03ac9c9eb76fac45af8e51
    assert node_key.aes_key == bytes.fromhex("c5ec34b53043330a778a11bd363c997b")
    assert node_key.nonce == bytes.fromhex("ae2d8a571e03ac9c")
    assert node_key.meta_mac == bytes.fromhex("9eb76fac45af8e51")


# --- undecryptable nodes return None without raising ---
def test_only_other_user_entry_is_undecryptable() -> None:
    assert _decrypt(_entry(OTHER_USER_HANDLE, FILE_KEY, OTHER_KEY)) is None


def test_unknown_share_root_is_undecryptable() -> None:
    k = _entry(UNKNOWN_SHARE_HANDLE, FILE_KEY, SHARE_KEY)
    assert _decrypt(k, share_keys={SHARE_HANDLE: SHARE_KEY}) is None


def test_rsa_encrypted_key_is_undecryptable() -> None:
    # RSA-wrapped keys are as long as the modulus (256 bytes for RSA-2048).
    k = f"{USER_HANDLE}:{base64url_encode(bytes(256))}"
    assert _decrypt(k) is None


def test_rsa_entry_is_skipped_for_a_usable_share_entry() -> None:
    k = "/".join(
        [
            f"{USER_HANDLE}:{base64url_encode(bytes(256))}",
            _entry(SHARE_HANDLE, FILE_KEY, SHARE_KEY),
        ]
    )
    node_key = _decrypt(k, share_keys={SHARE_HANDLE: SHARE_KEY})
    assert node_key is not None
    assert node_key.full == FILE_KEY


@pytest.mark.parametrize("k", ["", "no-colon-here", f"{USER_HANDLE}:"])
def test_empty_or_malformed_k_is_undecryptable(k: str) -> None:
    assert _decrypt(k) is None


def test_invalid_base64_is_undecryptable() -> None:
    assert _decrypt(f"{USER_HANDLE}:not*valid*base64!") is None


def test_invalid_base64_does_not_block_a_later_entry() -> None:
    k = "/".join(
        [
            f"{USER_HANDLE}:not*valid*base64!",
            _entry(SHARE_HANDLE, FILE_KEY, SHARE_KEY),
        ]
    )
    node_key = _decrypt(k, share_keys={SHARE_HANDLE: SHARE_KEY})
    assert node_key is not None
    assert node_key.full == FILE_KEY


# --- share-only entry is decrypted with the share key from `ok` ---
def test_share_only_entry_uses_share_key() -> None:
    k = _entry(SHARE_HANDLE, FILE_KEY, SHARE_KEY)
    node_key = _decrypt(k, share_keys={SHARE_HANDLE: SHARE_KEY})
    assert node_key is not None
    assert node_key.full == FILE_KEY


def test_share_folder_entry_uses_share_key() -> None:
    k = _entry(SHARE_HANDLE, FOLDER_KEY, SHARE_KEY)
    node_key = _decrypt(k, is_file=False, share_keys={SHARE_HANDLE: SHARE_KEY})
    assert node_key is not None
    assert node_key.full == FOLDER_KEY


# --- packing file keys ---
def test_pack_file_key_known_answer() -> None:
    # Generated with megajs 1.3.10
    full = pack_file_key(
        aes_key=bytes(range(16)),
        nonce=bytes(range(16, 24)),
        meta_mac=bytes.fromhex("1c38ba320f273926"),
    )
    assert full.hex() == "10101010101010101431b039032a372910111213141516171c38ba320f273926"


def test_packed_file_key_round_trip() -> None:
    aes_key, nonce, meta_mac = OTHER_KEY, bytes(range(8)), bytes(range(50, 58))
    full = pack_file_key(aes_key, nonce, meta_mac)
    node_key = _decrypt(_entry(USER_HANDLE, full, MASTER_KEY))
    assert node_key is not None
    assert (node_key.aes_key, node_key.nonce, node_key.meta_mac) == (aes_key, nonce, meta_mac)


@pytest.mark.parametrize("sizes", [(15, 8, 8), (32, 8, 8), (16, 7, 9), (16, 8, 16)])
def test_pack_file_key_rejects_invalid_sizes(sizes: tuple[int, int, int]) -> None:
    aes_key, nonce, meta_mac = (bytes(size) for size in sizes)
    with pytest.raises(ValueError):
        pack_file_key(aes_key, nonce, meta_mac)


# --- keys never appear in repr() or logs ---
def test_node_key_repr_hides_key_material() -> None:
    node_key = _decrypt(_entry(USER_HANDLE, FILE_KEY, MASTER_KEY))
    assert node_key is not None
    text = repr(node_key) + str(node_key)
    for secret in (node_key.full, node_key.aes_key):
        assert repr(secret) not in text
        assert secret.hex() not in text


def test_decrypt_logs_no_key_material(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    k = _entry(USER_HANDLE, FILE_KEY, MASTER_KEY)
    node_key = _decrypt(k)
    assert node_key is not None
    for secret in (FILE_KEY, node_key.aes_key, MASTER_KEY):
        assert secret.hex() not in caplog.text
        assert repr(secret) not in caplog.text
