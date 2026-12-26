import pytest

from mega_cli.crypto.filecrypto import chunk_mac, crypt_ctr, meta_mac
from mega_cli.transfer.chunks import chunk_ranges

KIB = 1024
AES_KEY = bytes(range(16))
NONCE = bytes(range(16, 24))


def _content(size: int) -> bytes:
    return (bytes(range(251)) * (size // 251 + 1))[:size]


def _file_mac(data: bytes) -> bytes:
    macs = [
        chunk_mac(data[offset : offset + length], AES_KEY, NONCE)
        for offset, length in chunk_ranges(len(data))
    ]
    return meta_mac(macs, AES_KEY)


# Expected values were generated with node:crypto, except 5 MiB, which comes from issue #31.
# megajs 1.3.10 confirmed the sizes 1, 16, 17, 128 KiB + 1 and 5 MiB + 5. It can't confirm the empty
# file or sizes ending on a chunk boundary: there it adds a MAC for an empty trailing chunk, while
# the official clients only condense chunks that contain data:
# https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/utils.cpp#L838-L863
@pytest.mark.parametrize(
    ("size", "expected"),
    [
        (0, "0000000000000000"),
        (1, "ca0ad35a0e5ee8b0"),
        (16, "81f0acf8c24fb7b4"),
        (17, "1c38ba320f273926"),
        (128 * KIB, "2554d9bf92da5549"),
        (128 * KIB + 1, "0c3225207e128050"),
        (384 * KIB, "1eec5f2475932a47"),
        (5 * KIB * KIB, "0bd36b7cce8708e0"),  # past the point where chunks stop growing
        (5 * KIB * KIB + 5, "34956efe5b6481d4"),
    ],
)
def test_meta_mac_known_answers(size: int, expected: str) -> None:
    assert _file_mac(_content(size)).hex() == expected


@pytest.mark.parametrize("position", [0, 128 * KIB - 1, 128 * KIB, 200 * KIB - 1])
def test_changing_one_byte_changes_meta_mac(position: int) -> None:
    data = _content(200 * KIB)
    changed = bytearray(data)
    changed[position] ^= 1
    assert _file_mac(bytes(changed)) != _file_mac(data)


@pytest.mark.parametrize(("key_size", "nonce_size"), [(32, 8), (15, 8), (16, 7), (16, 16)])
def test_chunk_mac_rejects_invalid_key_or_nonce_size(key_size: int, nonce_size: int) -> None:
    with pytest.raises(ValueError):
        chunk_mac(b"data", bytes(key_size), bytes(nonce_size))


# Expected values were generated with megajs 1.3.10.
@pytest.mark.parametrize(
    ("offset", "expected"),
    [
        (0, "8de7dac3d95eca9fd74f30c1ecf8247a8f"),
        (128 * KIB, "533aaba43462db3c06b539e9285b4f05b8"),
    ],
)
def test_crypt_ctr_known_answers(offset: int, expected: str) -> None:
    plaintext = _content(128 * KIB + 17)[offset : offset + 17]
    ciphertext = crypt_ctr(plaintext, AES_KEY, NONCE, offset)
    assert ciphertext.hex() == expected
    assert crypt_ctr(ciphertext, AES_KEY, NONCE, offset) == plaintext


@pytest.mark.parametrize("size", [0, 1, 128 * KIB, 5 * KIB * KIB + 5])
def test_encrypting_by_chunk_equals_encrypting_at_once(size: int) -> None:
    data = _content(size)
    by_chunk = b"".join(
        crypt_ctr(data[offset : offset + length], AES_KEY, NONCE, offset)
        for offset, length in chunk_ranges(size)
    )
    assert by_chunk == crypt_ctr(data, AES_KEY, NONCE, 0)


@pytest.mark.parametrize("offset", [1, 15, 17, -16])
def test_crypt_ctr_rejects_invalid_offset(offset: int) -> None:
    with pytest.raises(ValueError):
        crypt_ctr(b"data", AES_KEY, NONCE, offset)


@pytest.mark.parametrize(("key_size", "nonce_size"), [(32, 8), (15, 8), (16, 7), (16, 16)])
def test_crypt_ctr_rejects_invalid_key_or_nonce_size(key_size: int, nonce_size: int) -> None:
    with pytest.raises(ValueError):
        crypt_ctr(b"data", bytes(key_size), bytes(nonce_size), 0)
