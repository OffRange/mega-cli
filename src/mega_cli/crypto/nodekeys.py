from dataclasses import dataclass, field
from enum import IntEnum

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


class NodeType(IntEnum):
    FILE = 0
    FOLDER = 1
    CLOUD_DRIVE_ROOT = 2
    VAULT = 3
    RUBBISH_BIN = 4


def _expected_wrapped_size(node_type: NodeType) -> int | None:
    if node_type == NodeType.FILE:
        return 32

    if node_type == NodeType.FOLDER:
        return 16

    return None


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


def decrypt_node_key(
    k: str,
    *,
    node_type: NodeType,
    user_handle: str,
    master_key: bytes,
    share_keys: dict[str, bytes],
) -> NodeKey | None:
    expected_wrapped_size = _expected_wrapped_size(node_type)
    if expected_wrapped_size is None:
        return None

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
        if node_type == NodeType.FILE:
            # https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/crypto/cryptopp.cpp#L108-L119
            # https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/crypto/cryptopp.cpp#L668-L693
            aes_key = (int.from_bytes(full[:16]) ^ int.from_bytes(full[16:32])).to_bytes(16)
        else:
            aes_key = full

        return NodeKey(full, aes_key)

    return None
