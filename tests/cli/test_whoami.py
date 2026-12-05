from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner, Result

from mega_cli import CLI_NAME
from mega_cli.api import MegaClient
from mega_cli.api.errors import ExitCode
from mega_cli.cli import app, output
from mega_cli.cli import auth as cli_auth
from mega_cli.cli import whoami as cli_whoami
from mega_cli.session import Session, SessionStore
from tests.fakes import FakeKeyring, FakeServer

SESSION = Session(email="a@b.c", sid="sid-123", master_key=bytes(16), user_handle="handle")

CREATED_AT = 1_600_000_000
EXPIRES_AT = 1_800_000_000
GRACE_AT = 1_790_000_000

USER = {
    "u": "AbCdEfGhIjK",
    "name": "Ada Lovelace",
    "email": "ada@example.com",
    "c": 1,
    "since": CREATED_AT,
    "aav": 2,
    "smsv": "+49 170 0000000",
}
FREE_QUOTA: dict[str, Any] = {"plans": []}


@pytest.fixture
def store(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    client: MegaClient,
    keyring_backend: FakeKeyring,
) -> SessionStore:
    store = SessionStore(tmp_path, keyring_backend=keyring_backend)
    monkeypatch.setattr(cli_whoami, "SessionStore", lambda: store)
    monkeypatch.setattr(cli_whoami, "MegaClient", lambda **kwargs: client)
    return store


def run(server: FakeServer, user: dict[str, Any], quota: dict[str, Any]) -> Result:
    server.replies.append([user, quota])
    return CliRunner().invoke(app, ["whoami"])


def fields_of(result: Result) -> dict[str, str]:
    """Parse ``print_fields`` output back into a dict, using the known labels."""
    labels = [
        "Name",
        "Email confirmed",
        "Email",
        "Verified phone",
        "User handle",
        "Member since",
        "Plan expires",
        "Plan",
        "Subscription",
        "Grace period from",
        "Login security",
        "Session stored in",
    ]
    parsed: dict[str, str] = {}
    for line in result.stdout.splitlines():
        for label in labels:
            if line.startswith(label + "  "):
                parsed[label] = line[len(label) :].strip()
                break
    return parsed


# --- not logged in ----------------------------------------------------------
@pytest.mark.usefixtures("store")
def test_not_logged_in(server: FakeServer) -> None:
    result = CliRunner().invoke(app, ["whoami"])
    assert result.exit_code == ExitCode.AUTH
    assert "You are not logged in." in result.output
    assert f"{CLI_NAME} login" in result.output
    assert server.requests == []


def test_not_logged_in_after_logout(
    store: SessionStore, server: FakeServer, monkeypatch: pytest.MonkeyPatch, client: MegaClient
) -> None:
    monkeypatch.setattr(cli_auth, "SessionStore", lambda: store)
    monkeypatch.setattr(cli_auth, "MegaClient", lambda **kwargs: client)
    store.save(SESSION)
    server.replies.append([0])
    runner = CliRunner()
    assert runner.invoke(app, ["logout"]).exit_code == 0

    result = runner.invoke(app, ["whoami"])
    assert result.exit_code == ExitCode.AUTH
    assert "You are not logged in." in result.output
    assert f"{CLI_NAME} login" in result.output
    assert server.commands == ["sml"]


def test_unreadable_session_asks_to_log_in_again(store: SessionStore, server: FakeServer) -> None:
    store.save(SESSION)
    store.metadata_path.write_text("{")
    result = CliRunner().invoke(app, ["whoami"])
    assert result.exit_code == ExitCode.GENERAL
    assert "The saved session could not be used" in result.output
    assert f"{CLI_NAME} login" in result.output
    assert server.requests == []


# --- request ----------------------------------------------------------------
def test_sends_ug_and_uq_in_one_request_with_session(
    store: SessionStore, server: FakeServer
) -> None:
    store.save(SESSION)
    result = run(server, USER, FREE_QUOTA)
    assert result.exit_code == 0, result.output
    assert len(server.requests) == 1
    assert server.requests[0].url.params["sid"] == SESSION.sid
    assert server.sent == [{"a": "ug", "v": 1}, {"a": "uq", "pro": 1, "v": 2}]


# --- output -----------------------------------------------------------------
def test_prints_user_fields(store: SessionStore, server: FakeServer) -> None:
    store.save(SESSION)
    result = run(server, USER, FREE_QUOTA)
    assert result.exit_code == 0, result.output
    assert fields_of(result) == {
        "Name": "Ada Lovelace",
        "Email": "ada@example.com",
        "Email confirmed": "Yes",
        "Verified phone": "+49 170 0000000",
        "User handle": "AbCdEfGhIjK",
        "Member since": output.fmt_datetime(CREATED_AT),
        "Plan": "Free",
        "Login security": "v2 (PBKDF2)",
        "Session stored in": "System keyring",
    }
    assert "Warning" not in result.output


def test_missing_optional_fields_render_as_dash(store: SessionStore, server: FakeServer) -> None:
    store.save(SESSION)
    result = run(server, {"u": "AbCdEfGhIjK"}, FREE_QUOTA)
    assert result.exit_code == 0, result.output
    fields = fields_of(result)
    for label in [
        "Name",
        "Email",
        "Email confirmed",
        "Verified phone",
        "Member since",
        "Login security",
    ]:
        assert fields[label] == "-", label
    assert fields["User handle"] == "AbCdEfGhIjK"


def test_unconfirmed_email(store: SessionStore, server: FakeServer) -> None:
    store.save(SESSION)
    result = run(server, {**USER, "c": 0}, FREE_QUOTA)
    assert fields_of(result)["Email confirmed"] == "No"


@pytest.mark.parametrize(("aav", "expected"), [(1, "v1 (legacy)"), (2, "v2 (PBKDF2)"), (7, "v7")])
def test_login_security(store: SessionStore, server: FakeServer, aav: int, expected: str) -> None:
    store.save(SESSION)
    result = run(server, {**USER, "aav": aav}, FREE_QUOTA)
    assert fields_of(result)["Login security"] == expected


def test_session_stored_in_file_when_keyring_fails(
    store: SessionStore,
    server: FakeServer,
    keyring_backend: FakeKeyring,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Long tmp paths would otherwise wrap at 80 columns.
    monkeypatch.setattr(output.console, "width", 500)
    keyring_backend.fail = True
    store.save(SESSION)
    result = run(server, USER, FREE_QUOTA)
    assert result.exit_code == 0, result.output
    assert fields_of(result)["Session stored in"] == f"Session file ({store.fallback_path})"


def test_user_values_are_not_rich_markup(store: SessionStore, server: FakeServer) -> None:
    store.save(SESSION)
    result = run(server, {**USER, "name": "[bold red]evil[/]"}, FREE_QUOTA)
    assert fields_of(result)["Name"] == "[bold red]evil[/]"


# --- plans ------------------------------------------------------------------
@pytest.mark.parametrize(
    ("al", "name"),
    [(1, "Pro I"), (2, "Pro II"), (3, "Pro III"), (4, "Pro Lite"), (12, "Basic")],
)
def test_pro_plan_name(store: SessionStore, server: FakeServer, al: int, name: str) -> None:
    store.save(SESSION)
    result = run(server, USER, {"plans": [{"al": al}]})
    assert fields_of(result)["Plan"] == name


def test_unknown_plan_level_is_ignored(store: SessionStore, server: FakeServer) -> None:
    store.save(SESSION)
    result = run(server, USER, {"plans": [{"al": 50}]})
    assert fields_of(result)["Plan"] == "Free"


def test_feature_plan_is_not_a_storage_plan(store: SessionStore, server: FakeServer) -> None:
    store.save(SESSION)
    result = run(server, USER, {"plans": [{"al": 99999, "expires": EXPIRES_AT}]})
    fields = fields_of(result)
    assert fields["Plan"] == "Free"
    assert "Plan expires" not in fields


def test_last_pro_plan_wins(store: SessionStore, server: FakeServer) -> None:
    store.save(SESSION)
    result = run(server, USER, {"plans": [{"al": 1}, {"al": 99999}, {"al": 3}]})
    assert fields_of(result)["Plan"] == "Pro III"


def test_plan_expiry(store: SessionStore, server: FakeServer) -> None:
    store.save(SESSION)
    result = run(server, USER, {"plans": [{"al": 2, "expires": EXPIRES_AT}]})
    assert fields_of(result)["Plan expires"] == output.fmt_datetime(EXPIRES_AT)


def test_trial_plan_expiry(store: SessionStore, server: FakeServer) -> None:
    store.save(SESSION)
    result = run(server, USER, {"plans": [{"al": 2, "expires": EXPIRES_AT, "is_trial": 1}]})
    assert fields_of(result)["Plan expires"] == output.fmt_datetime(EXPIRES_AT) + " (trial)"


@pytest.mark.parametrize(("mode", "suffix"), [(0, " (user)"), (1, " (admin)"), (5, "")])
def test_business_plan_shows_mode(
    store: SessionStore, server: FakeServer, mode: int, suffix: str
) -> None:
    store.save(SESSION)
    user = {**USER, "b": {"m": mode, "s": 1}}
    result = run(server, user, {"plans": [{"al": 100}]})
    fields = fields_of(result)
    assert fields["Plan"] == "Business" + suffix
    assert fields["Subscription"] == "Active"


@pytest.mark.parametrize(
    ("status", "expected"),
    [(-1, "Expired"), (0, "Inactive"), (1, "Active"), (2, "Grace period"), (9, "Unknown")],
)
def test_subscription_status(
    store: SessionStore, server: FakeServer, status: int, expected: str
) -> None:
    store.save(SESSION)
    result = run(server, {**USER, "pf": {"s": status}}, {"plans": [{"al": 101}]})
    fields = fields_of(result)
    assert fields["Plan"] == "Pro Flexi"
    assert fields["Subscription"] == expected


def test_subscription_timeline(store: SessionStore, server: FakeServer) -> None:
    store.save(SESSION)
    sts = [{"s": 2, "ts": GRACE_AT}, {"s": -1, "ts": EXPIRES_AT}]
    result = run(server, {**USER, "pf": {"s": 2, "sts": sts}}, {"plans": [{"al": 101}]})
    fields = fields_of(result)
    assert fields["Grace period from"] == output.fmt_datetime(GRACE_AT)
    assert fields["Plan expires"] == output.fmt_datetime(EXPIRES_AT)


def test_plan_expiry_beats_subscription_expiry(store: SessionStore, server: FakeServer) -> None:
    store.save(SESSION)
    user = {**USER, "b": {"m": 1, "s": -1, "sts": [{"s": -1, "ts": GRACE_AT}]}}
    result = run(server, user, {"plans": [{"al": 100, "expires": EXPIRES_AT}]})
    assert fields_of(result)["Plan expires"] == output.fmt_datetime(EXPIRES_AT)


def test_business_takes_precedence_over_pro_flexi(store: SessionStore, server: FakeServer) -> None:
    store.save(SESSION)
    user = {**USER, "b": {"m": 0, "s": 1}, "pf": {"s": -1}}
    result = run(server, user, {"plans": [{"al": 100}]})
    assert fields_of(result)["Subscription"] == "Active"


# --- over quota -------------------------------------------------------------
def test_over_quota_warning(store: SessionStore, server: FakeServer) -> None:
    store.save(SESSION)
    result = run(server, {**USER, "uspw": {"dl": 0, "wts": []}}, FREE_QUOTA)
    assert result.exit_code == 0, result.output
    text = " ".join(result.output.split())
    assert "Warning: this account is over its storage quota." in text
    assert f"{CLI_NAME} quota" not in text


# --- errors -----------------------------------------------------------------
def test_user_error_is_reported(store: SessionStore, server: FakeServer) -> None:
    store.save(SESSION)
    server.replies.append([-15, FREE_QUOTA])
    result = CliRunner().invoke(app, ["whoami"])
    assert result.exit_code == ExitCode.AUTH
    assert "Your session has expired" in result.output
    assert "Name" not in result.stdout


@pytest.mark.parametrize("code", [-1, -9, -15])
def test_quota_error_still_shows_account(
    store: SessionStore, server: FakeServer, code: int
) -> None:
    store.save(SESSION)
    user = {**USER, "b": {"m": 1, "s": 1}}
    result = run(server, user, code)  # type: ignore[arg-type]
    assert result.exit_code == 0, result.output
    fields = fields_of(result)
    assert fields["Name"] == "Ada Lovelace"
    assert fields["Plan"] == "-"
    assert fields["Subscription"] == "Active"
    assert "Plan expires" not in fields
    assert "Warning: could not load the plan details." in " ".join(result.output.split())


def test_whole_request_error_is_reported(store: SessionStore, server: FakeServer) -> None:
    store.save(SESSION)
    server.replies.append(-15)
    result = CliRunner().invoke(app, ["whoami"])
    assert result.exit_code == ExitCode.AUTH
    assert "Your session has expired" in result.output


def test_malformed_user_response_is_a_protocol_error(
    store: SessionStore, server: FakeServer
) -> None:
    store.save(SESSION)
    result = run(server, {"name": "no handle"}, FREE_QUOTA)
    assert result.exit_code != 0
    assert "Name" not in result.stdout
