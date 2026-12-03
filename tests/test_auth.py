import json
import logging
from pathlib import Path
from typing import Any

import pytest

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
from mega_cli.session import Session, SessionStorage, SessionStore
from tests.fakes import USER_HANDLE, FakeKeyring, FakeServer, LoginFixture


class Ping(BaseCommand, name="ping"):
    pass


SESSION = Session(email="a@b.c", sid="sid", master_key=bytes(16), user_handle="handle")


@pytest.fixture
def fake_login(monkeypatch: pytest.MonkeyPatch) -> None:
    """Skip the network and crypto: ``_login`` succeeds with ``SESSION``."""
    monkeypatch.setattr(auth, "_login", lambda *_: SESSION)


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
