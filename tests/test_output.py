import io
import time
from collections.abc import Iterator
from datetime import datetime

import pytest
from rich.console import Console

from mega_cli.cli import output
from mega_cli.cli.output import fmt_bool, fmt_datetime, print_fields, print_warning


def make_console(*, color: bool = False) -> tuple[Console, io.StringIO]:
    buf = io.StringIO()
    console = Console(
        file=buf,
        width=120,
        force_terminal=color,
        color_system="standard" if color else None,
        highlight=False,
    )
    return console, buf


@pytest.fixture
def utc_tz(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


# --- fmt_datetime -----------------------------------------------------------
def test_fmt_datetime_from_datetime() -> None:
    assert fmt_datetime(datetime(2026, 12, 3, 14, 5, 59)) == "2026-12-03 14:05"


def test_fmt_datetime_zero_pads() -> None:
    assert fmt_datetime(datetime(2026, 1, 2, 3, 4)) == "2026-01-02 03:04"


def test_fmt_datetime_from_unix_seconds(utc_tz: None) -> None:
    assert fmt_datetime(0) == "1970-01-01 00:00"
    assert fmt_datetime(1_796_306_700) == "2026-12-03 14:05"


def test_fmt_datetime_unix_seconds_uses_local_time(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TZ", "Europe/Berlin")
    time.tzset()
    try:
        assert fmt_datetime(0) == "1970-01-01 01:00"
    finally:
        monkeypatch.undo()
        time.tzset()


# --- fmt_bool ---------------------------------------------------------------
@pytest.mark.parametrize(("value", "expected"), [(True, "Yes"), (False, "No")])
def test_fmt_bool(value: bool, expected: str) -> None:
    assert fmt_bool(value) == expected


# --- print_fields -----------------------------------------------------------
def test_print_fields_aligns_values() -> None:
    console, buf = make_console()
    print_fields({"Email": "a@example.com", "Account type": "Free"}, console=console)

    lines = buf.getvalue().splitlines()
    assert len(lines) == 2
    assert lines[0].startswith("Email")
    assert lines[1].startswith("Account type")
    # Values start in the same column, two spaces after the longest key.
    col = len("Account type") + 2
    assert lines[0][col:].rstrip() == "a@example.com"
    assert lines[1][col:].rstrip() == "Free"


def test_print_fields_preserves_order() -> None:
    console, buf = make_console()
    print_fields({"b": 1, "a": 2, "c": 3}, console=console)
    keys = [line.split()[0] for line in buf.getvalue().splitlines()]
    assert keys == ["b", "a", "c"]


def test_print_fields_none_renders_dash() -> None:
    console, buf = make_console()
    print_fields({"Name": None}, console=console)
    assert buf.getvalue().split() == ["Name", "-"]


def test_print_fields_none_is_dim() -> None:
    console, buf = make_console(color=True)
    print_fields({"Name": None}, console=console)
    assert "\x1b[2m-" in buf.getvalue()


def test_print_fields_stringifies_values() -> None:
    console, buf = make_console()
    print_fields({"Count": 42, "Flag": False}, console=console)
    lines = buf.getvalue().splitlines()
    assert lines[0].split() == ["Count", "42"]
    assert lines[1].split() == ["Flag", "False"]


def test_print_fields_empty_prints_nothing_visible() -> None:
    console, buf = make_console()
    print_fields({}, console=console)
    assert buf.getvalue().strip() == ""


def test_print_fields_keys_are_bold() -> None:
    console, buf = make_console(color=True)
    print_fields({"Key": "value"}, console=console)
    assert "\x1b[1mKey" in buf.getvalue()


def test_print_fields_uses_module_console_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    console, buf = make_console()
    monkeypatch.setattr(output, "console", console)
    print_fields({"Key": "value"})
    assert buf.getvalue().split() == ["Key", "value"]


# --- print_warning ----------------------------------------------------------
def test_print_warning_prefixes_message() -> None:
    console, buf = make_console()
    print_warning("disk almost full", console=console)
    assert buf.getvalue() == "Warning: disk almost full\n"


def test_print_warning_is_yellow() -> None:
    console, buf = make_console(color=True)
    print_warning("careful", console=console)
    assert "\x1b[33mWarning: careful" in buf.getvalue()


def test_print_warning_uses_module_console_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    console, buf = make_console()
    monkeypatch.setattr(output, "console", console)
    print_warning("hi")
    assert buf.getvalue() == "Warning: hi\n"
