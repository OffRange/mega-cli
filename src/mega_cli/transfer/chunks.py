from collections.abc import Iterator

_CHUNK_STEP = 128 * 1024
_MAX_CHUNK_SIZE = 1024 * 1024


def chunk_ranges(file_size: int) -> Iterator[tuple[int, int]]:
    """Yield ``(offset, length)`` of each MEGA chunk: 128 KiB, 256 KiB, ... 1 MiB, then 1 MiB each.

    https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/utils.cpp#L1232-L1274
    """
    offset = 0
    chunk_size = _CHUNK_STEP
    while offset < file_size:
        yield offset, min(chunk_size, file_size - offset)
        offset += chunk_size
        chunk_size = min(chunk_size + _CHUNK_STEP, _MAX_CHUNK_SIZE)
