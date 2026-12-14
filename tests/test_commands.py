from dataclasses import dataclass

import pytest

from mega_cli.api import BaseCommand, Field, PreLogin, PreLoginResponse
from mega_cli.api.errors import MegaProtocolError


@dataclass
class FooResponse:
    required: int = Field(api_alias="r")
    optional: str | None = Field(api_alias="o", default=None)


class Foo(BaseCommand[FooResponse], name="foo"):
    pass


class Bar(BaseCommand, name="bar"):
    optional: str | None = Field(api_alias="o", default=None)
    flag: bool = Field(api_alias="f", default=False)


# --- to_dict ----------------------------------------------------------------------------------
def test_unset_optional_fields_are_not_sent() -> None:
    assert Bar().to_dict() == {"a": "bar", "f": False}


def test_set_optional_fields_are_sent_under_their_alias() -> None:
    assert Bar(optional="x").to_dict() == {"a": "bar", "o": "x", "f": False}


# --- parse_response ---------------------------------------------------------------------------
def test_missing_required_field_raises_protocol_error() -> None:
    with pytest.raises(MegaProtocolError, match=r"'foo'.*missing required fields \['r'\]"):
        Foo.parse_response({"o": "x"})


def test_missing_optional_field_uses_default() -> None:
    assert Foo.parse_response({"r": 1}) == FooResponse(required=1, optional=None)


def test_non_object_response_raises_protocol_error() -> None:
    with pytest.raises(MegaProtocolError, match=r"Expected an object for 'foo'"):
        Foo.parse_response("unexpected")


# --- secrets in error messages ----------------------------------------------------------------
SECRET = "SeCrEtKeY-do-not-leak"


def test_missing_field_error_lists_keys_but_not_values() -> None:
    with pytest.raises(MegaProtocolError) as exc:
        Foo.parse_response({"o": SECRET, "k": SECRET})

    message = str(exc.value)
    assert "got keys ['k', 'o']" in message
    assert SECRET not in message


def test_non_object_error_names_type_but_not_value() -> None:
    with pytest.raises(MegaProtocolError) as exc:
        Foo.parse_response([SECRET])

    message = str(exc.value)
    assert message.endswith("got list")
    assert SECRET not in message


def test_long_secret_does_not_leak_partially() -> None:
    long_secret = "A" * 300
    with pytest.raises(MegaProtocolError) as exc:
        Foo.parse_response({"privk": long_secret})

    assert "A" * 20 not in str(exc.value)


# --- us0 (PreLogin) ---------------------------------------------------------------------------
def test_prelogin_v2_response_has_version_and_salt() -> None:
    assert PreLogin.parse_response({"v": 2, "s": "c2FsdA"}) == PreLoginResponse(
        version=2, salt="c2FsdA"
    )


def test_prelogin_v1_response_has_no_salt() -> None:
    assert PreLogin.parse_response({"v": 1}) == PreLoginResponse(version=1, salt=None)


def test_prelogin_response_without_version_raises_protocol_error() -> None:
    with pytest.raises(MegaProtocolError, match=r"'us0'.*missing required fields \['v'\]"):
        PreLogin.parse_response({"s": "c2FsdA"})
