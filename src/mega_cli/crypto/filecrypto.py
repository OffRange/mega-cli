import secrets
from collections.abc import Iterable

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .keys import AES_BLOCK_SIZE


def random_content_key() -> bytes:
    return secrets.token_bytes(16)


def random_nonce() -> bytes:
    return secrets.token_bytes(8)


def crypt_ctr(data: bytes, aes_key: bytes, nonce: bytes, offset: int) -> bytes:
    """Encrypt or decrypt file content (AES-128-CTR) starting at byte ``offset`` of the file.

    ``offset`` must be a multiple of 16. Both directions are the same operation.

    https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/crypto/cryptopp.cpp#L1012-L1025
    """
    if offset < 0 or offset % AES_BLOCK_SIZE:
        raise ValueError("offset must be a non-negative multiple of 16")

    counter_block = nonce + (offset // AES_BLOCK_SIZE).to_bytes(8)
    encryptor = Cipher(algorithms.AES128(aes_key), modes.CTR(counter_block)).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def chunk_mac(chunk: bytes, aes_key: bytes, nonce: bytes) -> bytes:
    """16-byte MAC of one whole plaintext chunk, to be condensed with ``meta_mac``.

    Use ``transfer.chunks.chunk_ranges`` for the chunk boundaries.
    """
    return _cbc_mac(chunk, aes_key, iv=nonce * 2)


def meta_mac(chunk_macs: Iterable[bytes], aes_key: bytes) -> bytes:
    """Condense all chunk MACs (see ``chunk_mac``), in file order, into the 8-byte meta-MAC.

    https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/utils.cpp#L838-L863
    """
    mac = _cbc_mac(b"".join(chunk_macs), aes_key, iv=bytes(AES_BLOCK_SIZE))
    # Fold the four 32-bit words: [m0 ^ m1, m2 ^ m3]
    left = mac[0:4] + mac[8:12]
    right = mac[4:8] + mac[12:16]
    return (int.from_bytes(left) ^ int.from_bytes(right)).to_bytes(8)


def _cbc_mac(data: bytes, aes_key: bytes, iv: bytes) -> bytes:
    """Last AES-128-CBC block over zero-padded ``data``, or ``iv`` if there is no data."""
    padding = bytes(-len(data) % AES_BLOCK_SIZE)
    encryptor = Cipher(algorithms.AES128(aes_key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(data + padding) + encryptor.finalize()
    return ciphertext[-AES_BLOCK_SIZE:] or iv
