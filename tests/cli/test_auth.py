from pathlib import Path

import pytest
from typer.testing import CliRunner

from mega_cli.api import MegaClient
from mega_cli.cli import app
from mega_cli.cli import auth as cli_auth
from mega_cli.session import Session, SessionStore
from tests.fakes import EMAIL, PASSWORD, FakeKeyring, FakeServer, LoginFixture

SESSION = Session(email="a@b.c", sid="sid", master_key=bytes(16), user_handle="handle")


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
