import pytest

from mega_cli.transfer.chunks import chunk_ranges

KIB = 1024


def test_chunks_grow_to_one_mib_and_stay_there() -> None:
    lengths = [length for _, length in chunk_ranges(6 * KIB * KIB + 512 * KIB)]
    assert lengths == [n * 128 * KIB for n in (1, 2, 3, 4, 5, 6, 7, 8, 8, 8)]


def test_chunks_are_contiguous_and_last_one_is_cut_to_the_file_size() -> None:
    assert list(chunk_ranges(384 * KIB + 5)) == [
        (0, 128 * KIB),
        (128 * KIB, 256 * KIB),
        (384 * KIB, 5),
    ]


def test_no_empty_chunks() -> None:
    assert list(chunk_ranges(0)) == []
    assert list(chunk_ranges(128 * KIB)) == [(0, 128 * KIB)]


@pytest.mark.parametrize(
    "size",
    [
        0,
        1,
        128 * KIB - 1,
        128 * KIB,
        128 * KIB + 1,
        1024 * KIB,
        3584 * KIB,  # the first 1 MiB chunk starts here
        4608 * KIB,  # ... and ends here
        4608 * KIB + 1,
        10 * KIB * KIB,
    ],
)
def test_chunks_cover_the_file_without_gaps_or_overlaps(size: int) -> None:
    position = 0
    for offset, length in chunk_ranges(size):
        assert offset == position
        assert 0 < length <= KIB * KIB
        position += length
    assert position == size
