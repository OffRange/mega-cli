import pytest

from mega_cli.crypto.encoding import (
    base64url_decode,
    base64url_encode,
)


class TestBase64URL:
    def test_vectors_and_padding(self) -> None:
        assert base64url_encode(b"foo") == "Zm9v"
        assert base64url_encode(b"f") == "Zg"
        assert base64url_encode(bytes([0xFB, 0xFF])) == "-_8"
        for value in ("Zg", "Zg=="):
            assert base64url_decode(value) == b"f"
        for value in ("-_8", "-_8="):
            assert base64url_decode(value) == bytes([0xFB, 0xFF])
        assert base64url_decode("") == b""

    def test_round_trip(self) -> None:
        for length in range(80):
            data = bytes(range(length))
            assert base64url_decode(base64url_encode(data)) == data

    @pytest.mark.parametrize("value", ["A", "Zg===", "Z=g", "Zg=", "Zg!!", "Z h", "é", "Zh"])
    def test_invalid_strings(self, value: str) -> None:
        with pytest.raises(ValueError):
            base64url_decode(value)


if __name__ == "__main__":
    pytest.main()
