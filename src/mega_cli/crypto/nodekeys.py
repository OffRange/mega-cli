from dataclasses import dataclass, field

from .encoding import base64url_decode
from .keys import unwrap_key


def parse_node_key_entries(k: str) -> list[tuple[str, str]]:
    """'h1:key1/h2:key2' -> [('h1', 'key1'), ('h2', 'key2')]. Skips malformed entries."""
    result = []

    entries = k.strip().split("/")
    for entry in entries:
        parts = entry.strip().split(":")
        if len(parts) != 2:
            continue

        result.append((parts[0], parts[1]))

    return result


@dataclass(frozen=True)
class NodeKey:
    full: bytes = field(repr=False)
    aes_key: bytes = field(repr=False)

    @property
    def nonce(self) -> bytes | None:
        # https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/megaclient.cpp#L4603-L4604
        return self.full[16:24] if len(self.full) == 32 else None

    @property
    def meta_mac(self) -> bytes | None:
        # https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/megaclient.cpp#L4605-L4606
        return self.full[24:32] if len(self.full) == 32 else None


def pack_file_key(aes_key: bytes, nonce: bytes, meta_mac: bytes) -> bytes:
    """Build the unwrapped 32-byte file node key; ``NodeKey`` is the reverse.

    https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/transferslot.cpp#L819-L823
    """
    if (len(aes_key), len(nonce), len(meta_mac)) != (16, 8, 8):
        raise ValueError("AES key, nonce and meta-MAC must be 16, 8 and 8 bytes")

    tail = nonce + meta_mac
    return (int.from_bytes(aes_key) ^ int.from_bytes(tail)).to_bytes(16) + tail


def decrypt_node_key(
    k: str,
    *,
    is_file: bool,
    user_handle: str,
    master_key: bytes,
    share_keys: dict[str, bytes],
) -> NodeKey | None:
    expected_wrapped_size = 32 if is_file else 16

    entries = parse_node_key_entries(k)
    if not entries:
        return None

    candidates = [
        (wrapped_key, master_key) for handle, wrapped_key in entries if handle == user_handle
    ]
    # TODO(M4): Nothing fills share_keys yet, so callers pass {} for now. On migrated accounts
    #  (all new ones) share keys come from the ^!keys user attribute, not from `ok` in
    #  the `f` response. Until then, files that collaborators upload into the user's own shared
    #  folders stay undecryptable. This may be implemented in M4
    candidates += [
        (wrapped_key, share_keys[handle]) for handle, wrapped_key in entries if handle in share_keys
    ]

    for wrapped_key, wrapping_key in candidates:
        try:
            wrapped_key = base64url_decode(wrapped_key)
        except ValueError:
            continue

        if len(wrapped_key) != expected_wrapped_size:
            continue

        full = unwrap_key(wrapped_key, wrapping_key)

        # https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/crypto/cryptopp.cpp#L83-L90
        if not is_file:
            return NodeKey(full, full)

        # https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/crypto/cryptopp.cpp#L108-L119
        # https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/crypto/cryptopp.cpp#L668-L693
        aes_key = (int.from_bytes(full[:16]) ^ int.from_bytes(full[16:32])).to_bytes(16)
        return NodeKey(full, aes_key)

    return None
