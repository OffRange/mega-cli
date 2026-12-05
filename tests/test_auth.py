import base64
import hashlib
import json
import logging
import random
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx2
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from typer.testing import CliRunner

from mega_cli import auth
from mega_cli.api import BaseCommand, Login, MegaClient
from mega_cli.api.errors import (
    MegaApiError,
    MegaErrorCode,
    MegaProtocolError,
    SessionCheckError,
    UnsupportedAccountVersionError,
)
from mega_cli.auth import _login, login_and_save
from mega_cli.cli import app
from mega_cli.cli import auth as cli_auth
from mega_cli.session import Session, SessionStorage, SessionStore

BASE_URL = "https://test.example.mega"


class Ping(BaseCommand, name="ping"):
    pass


SESSION = Session(email="a@b.c", sid="sid", master_key=bytes(16), user_handle="handle")


class FakeKeyring:
    def __init__(self, *, fail: bool = False) -> None:
        self.password: str | None = None
        self.fail = fail

    def get_password(self, service: str, username: str) -> str | None:
        if self.fail:
            raise RuntimeError("keyring unavailable")

        return self.password

    def set_password(self, service: str, username: str, password: str) -> None:
        if self.fail:
            raise RuntimeError("keyring unavailable")

        self.password = password

    def delete_password(self, service: str, username: str) -> None:
        if self.fail:
            raise RuntimeError("keyring unavailable")

        self.password = None


@dataclass
class FakeServer:
    replies: list[Any]
    requests: list[httpx2.Request] = field(default_factory=list)

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        return httpx2.Response(200, json=self.replies.pop(0))

    @property
    def commands(self) -> list[str]:
        return [cmd["a"] for req in self.requests for cmd in json.loads(req.content)]


@pytest.fixture
def server() -> FakeServer:
    return FakeServer([])


@pytest.fixture
def client(server: FakeServer) -> Iterator[MegaClient]:
    http = httpx2.Client(base_url=BASE_URL, transport=httpx2.MockTransport(server))
    yield MegaClient(http_client=http, sleep=lambda _: None)
    http.close()


# --- v2 login fixtures ------------------------------------------------------------------------
# Built straight from hashlib/cryptography, independent of the code under test, the way MEGA's
# server would: known password and salt, a fresh test RSA key, and a sid carrying the user handle.
PASSWORD = "correct horse battery staple"
EMAIL = "user@example.com"
USER_HANDLE = "AbCdEfGhIjK"  # 11 characters, stored in bytes 16..27 of the sid


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _aes_ecb_encrypt(data: bytes, key: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES128(key), modes.ECB()).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def _mpi(value: int) -> bytes:
    """MEGA MPI: 2-byte big-endian bit length, then the value bytes."""
    bits = value.bit_length()
    return bits.to_bytes(2, "big") + value.to_bytes((bits + 7) // 8, "big")


def _byte_length(value: int) -> int:
    return (value.bit_length() + 7) // 8


@dataclass(frozen=True)
class LoginFixture:
    password: str
    email: str
    password_key: bytes
    user_hash: str
    master_key: bytes
    sid: str
    us0_reply: dict[str, Any]
    us_reply: dict[str, Any]

    @property
    def secrets(self) -> list[str]:
        """Every form in which a secret could end up in a log line."""
        values = [self.password, self.user_hash, self.sid, self.us_reply["k"]]
        for key in (self.password_key, self.master_key):
            values += [key.hex(), _b64(key), base64.b64encode(key).decode(), repr(key)]
        return values


@pytest.fixture(scope="module")
def v2_login() -> LoginFixture:
    rng = random.Random(7)
    salt = rng.randbytes(32)
    master_key = rng.randbytes(16)

    derived = hashlib.pbkdf2_hmac("sha512", PASSWORD.encode(), salt, 100_000, dklen=32)
    password_key, auth_key = derived[:16], derived[16:]

    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private.private_numbers()
    p, q, d = numbers.p, numbers.q, numbers.d
    u = pow(p, -1, q)

    privk_plain = _mpi(p) + _mpi(q) + _mpi(d) + _mpi(u)
    privk_plain += bytes(-len(privk_plain) % 16)

    sid = rng.randbytes(16) + USER_HANDLE.encode("ascii") + rng.randbytes(16)
    width = _byte_length(p) + _byte_length(q) - 2
    message = int.from_bytes(sid + rng.randbytes(width - len(sid)), "big")
    csid = pow(message, numbers.public_numbers.e, numbers.public_numbers.n)

    return LoginFixture(
        password=PASSWORD,
        email=EMAIL,
        password_key=password_key,
        user_hash=_b64(auth_key),
        master_key=master_key,
        sid=_b64(sid),
        us0_reply={"v": 2, "s": _b64(salt)},
        us_reply={
            "k": _b64(_aes_ecb_encrypt(master_key, password_key)),
            "privk": _b64(_aes_ecb_encrypt(privk_plain, master_key)),
            "csid": _b64(_mpi(csid)),
            "u": USER_HANDLE,
        },
    )


@pytest.fixture
def fake_login(monkeypatch: pytest.MonkeyPatch) -> None:
    """Skip the network and crypto: ``_login`` succeeds with ``SESSION``."""
    monkeypatch.setattr(auth, "_login", lambda *_: SESSION)


@pytest.fixture
def keyring_backend() -> FakeKeyring:
    return FakeKeyring()


@pytest.fixture
def cli_store(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    client: MegaClient,
    keyring_backend: FakeKeyring,
) -> SessionStore:
    store = SessionStore(tmp_path, keyring_backend=keyring_backend)
    monkeypatch.setattr(cli_auth, "SessionStore", lambda: store)
    monkeypatch.setattr(cli_auth, "MegaClient", lambda **kwargs: client)
    return store


def test_cli_login_replaces_then_logs_out(
    cli_store: SessionStore, server: FakeServer, v2_login: LoginFixture, client: MegaClient
) -> None:
    cli_store.save(SESSION)
    server.replies.extend([[v2_login.us0_reply], [v2_login.us_reply], [0], [-1]])
    runner = CliRunner()
    result = runner.invoke(app, ["login"], input=f"{EMAIL}\n{PASSWORD}\n")
    assert result.exit_code == 0, result.output
    assert cli_auth.load_session(client, cli_store).sid == v2_login.sid
    assert client.sid == v2_login.sid
    assert server.requests[2].url.params["sid"] == SESSION.sid
    assert all(secret not in result.output for secret in [PASSWORD, *v2_login.secrets])

    result = runner.invoke(app, ["logout"])
    assert result.exit_code == 0
    assert server.requests[3].url.params["sid"] == v2_login.sid
    assert server.commands == ["us0", "us", "sml", "sml"]
    result = runner.invoke(app, ["logout"])
    assert result.exit_code == 0
    assert "not logged in" in result.output


def test_cli_login_recovers_from_corrupt_metadata(
    cli_store: SessionStore, server: FakeServer, v2_login: LoginFixture
) -> None:
    cli_store.save(SESSION)
    cli_store.metadata_path.write_text("{")
    server.replies.extend([[v2_login.us0_reply], [v2_login.us_reply]])
    result = CliRunner().invoke(app, ["login", EMAIL], input=f"{PASSWORD}\n")
    assert result.exit_code == 0, result.output
    assert "Could not read the previous session" in result.output
    assert cli_store.load().sid == v2_login.sid
    assert server.commands == ["us0", "us"]


def test_cli_logout_cleans_up_corrupt_metadata(
    cli_store: SessionStore, keyring_backend: FakeKeyring, server: FakeServer
) -> None:
    cli_store.save(SESSION)
    cli_store.metadata_path.write_text("{")
    result = CliRunner().invoke(app, ["logout"])
    assert result.exit_code == 0, result.output
    assert "Could not read the saved session" in result.output
    assert server.commands == []
    assert not cli_store.metadata_path.exists()
    assert keyring_backend.password is None


def test_cli_login_and_logout_without_keyring(
    cli_store: SessionStore,
    keyring_backend: FakeKeyring,
    server: FakeServer,
    v2_login: LoginFixture,
) -> None:
    keyring_backend.fail = True
    server.replies.extend([[v2_login.us0_reply], [v2_login.us_reply], [0]])
    runner = CliRunner()

    result = runner.invoke(app, ["login", EMAIL], input=f"{PASSWORD}\n")
    assert result.exit_code == 0, result.output
    assert "OS keyring unavailable" in result.output
    assert "Could not remove the old OS keyring entry" not in result.output
    assert cli_store.fallback_path.is_file()

    result = runner.invoke(app, ["logout"])
    assert result.exit_code == 0, result.output
    assert "Logged out." in result.output
    assert not cli_store.fallback_path.exists()
    assert server.commands == ["us0", "us", "sml"]


def test_cli_logout_with_locked_keyring_removes_local_files(
    cli_store: SessionStore, keyring_backend: FakeKeyring, server: FakeServer
) -> None:
    cli_store.save(SESSION)
    keyring_backend.fail = True
    result = CliRunner().invoke(app, ["logout"])
    assert result.exit_code != 0
    assert "keyring entry could not be removed" in " ".join(result.output.split())
    assert server.commands == []
    assert not cli_store.metadata_path.exists()
    assert keyring_backend.password is not None


def test_cli_login_warns_when_previous_server_session_cannot_end(
    cli_store: SessionStore, server: FakeServer, v2_login: LoginFixture
) -> None:
    cli_store.save(SESSION)
    server.replies.extend([[v2_login.us0_reply], [v2_login.us_reply], [-1]])
    result = CliRunner().invoke(app, ["login", EMAIL], input=f"{PASSWORD}\n")
    assert result.exit_code == 0, result.output
    assert "Could not end the previous session on the server." in " ".join(result.output.split())
    assert cli_store.load().sid == v2_login.sid


@pytest.mark.parametrize("version", [1, 2])
def test_cli_failed_login_preserves_session(
    cli_store: SessionStore, server: FakeServer, v2_login: LoginFixture, version: int
) -> None:
    cli_store.save(SESSION)
    server.replies.extend([[{"v": 1}]] if version == 1 else [[v2_login.us0_reply], [-9]])
    result = CliRunner().invoke(app, ["login", EMAIL], input="wrong-password\n")
    assert result.exit_code == 3
    assert len(result.output.split("Error: ")) == 2
    assert "Traceback" not in result.output
    assert "wrong-password" not in result.output
    assert cli_store.load().sid == SESSION.sid
    assert "sml" not in server.commands


# --- pre-login version checks -----------------------------------------------------------------
def test_v1_account_is_rejected(client: MegaClient, server: FakeServer) -> None:
    server.replies.append([{"v": 1}])
    with pytest.raises(UnsupportedAccountVersionError):
        _login(client, "a@b.c", "password")

    assert server.commands == ["us0"]


@pytest.mark.parametrize(
    "reply",
    [
        pytest.param({"v": 2}, id="v2-without-salt"),
        pytest.param({"v": 3, "s": "c2FsdA"}, id="unknown-version"),
    ],
)
def test_unexpected_prelogin_response_raises_protocol_error(
    client: MegaClient, server: FakeServer, reply: dict[str, Any]
) -> None:
    server.replies.append([reply])
    with pytest.raises(MegaProtocolError, match=r"Unexpected us0 response"):
        _login(client, "a@b.c", "password")

    assert server.commands == ["us0"]


def test_email_is_normalized_before_prelogin(client: MegaClient, server: FakeServer) -> None:
    server.replies.append([{"v": 1}])
    with pytest.raises(UnsupportedAccountVersionError):
        _login(client, "  A@B.C ", "password")

    assert json.loads(server.requests[0].content) == [{"a": "us0", "user": "a@b.c"}]


# --- login_and_save ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("keyring_fails", "expected"),
    [
        pytest.param(False, SessionStorage.KEYRING, id="keyring"),
        pytest.param(True, SessionStorage.FILE, id="file-fallback"),
    ],
)
@pytest.mark.usefixtures("fake_login")
def test_login_and_save_persists_session(
    client: MegaClient, tmp_path: Path, keyring_fails: bool, expected: SessionStorage
) -> None:
    store = SessionStore(tmp_path, keyring_backend=FakeKeyring(fail=keyring_fails))

    session = login_and_save(client, "a@b.c", "password", store=store)

    assert session.storage is expected
    assert store.load() == session


@pytest.mark.usefixtures("fake_login")
def test_login_and_save_gives_client_the_saved_session(client: MegaClient, tmp_path: Path) -> None:
    store = SessionStore(tmp_path, keyring_backend=FakeKeyring())

    session = login_and_save(client, "a@b.c", "password", store=store)

    assert client.session == session
    assert client.session is not None
    assert client.session.storage is SessionStorage.KEYRING


@pytest.mark.usefixtures("fake_login")
def test_failed_save_leaves_client_logged_out(
    client: MegaClient, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = SessionStore(tmp_path, keyring_backend=FakeKeyring())

    def broken_save(_: Session) -> SessionStorage:
        raise OSError("disk full")

    monkeypatch.setattr(store, "save", broken_save)

    with pytest.raises(OSError, match="disk full"):
        login_and_save(client, "a@b.c", "password", store=store)

    assert client.session is None


# --- v2 login ---------------------------------------------------------------------------------
def test_v2_login_creates_session(
    client: MegaClient, server: FakeServer, v2_login: LoginFixture
) -> None:
    server.replies += [[v2_login.us0_reply], [v2_login.us_reply]]

    session = _login(client, v2_login.email, v2_login.password)

    assert session.sid == v2_login.sid
    assert session.master_key == v2_login.master_key
    assert session.user_handle == USER_HANDLE
    assert session.email == v2_login.email
    assert server.commands == ["us0", "us"]
    (us,) = json.loads(server.requests[1].content)
    assert (us["user"], us["uh"]) == (v2_login.email, v2_login.user_hash)


def test_client_is_authenticated_after_login(
    client: MegaClient, server: FakeServer, v2_login: LoginFixture, tmp_path: Path
) -> None:
    server.replies += [[v2_login.us0_reply], [v2_login.us_reply], [0]]
    store = SessionStore(tmp_path, keyring_backend=FakeKeyring())

    login_and_save(client, v2_login.email, v2_login.password, store=store)
    client.request(Ping())

    assert server.requests[2].url.params["sid"] == v2_login.sid


def test_wrong_password_raises_api_error(
    client: MegaClient, server: FakeServer, v2_login: LoginFixture
) -> None:
    server.replies += [[v2_login.us0_reply], [MegaErrorCode.ENOENT]]

    with pytest.raises(MegaApiError) as exc:
        _login(client, v2_login.email, "wrong password")

    assert exc.value.code == MegaErrorCode.ENOENT
    assert exc.value.commands == (Login,)


def test_user_handle_mismatch_raises_session_check_error(
    client: MegaClient, server: FakeServer, v2_login: LoginFixture
) -> None:
    server.replies += [[v2_login.us0_reply], [{**v2_login.us_reply, "u": "ZZZZZZZZZZZ"}]]

    with pytest.raises(SessionCheckError):
        _login(client, v2_login.email, v2_login.password)


def test_login_never_logs_password_or_keys(
    client: MegaClient,
    server: FakeServer,
    v2_login: LoginFixture,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    server.replies += [[v2_login.us0_reply], [v2_login.us_reply], [0]]
    store = SessionStore(tmp_path, keyring_backend=FakeKeyring())

    session = login_and_save(client, v2_login.email, v2_login.password, store=store)
    client.request(Ping())  # a request that carries the sid
    logging.getLogger("test").debug("session: %r", session)

    assert caplog.records, "nothing was logged, so the test would prove nothing"
    leaked = [secret for secret in v2_login.secrets if secret in caplog.text]
    assert leaked == []
