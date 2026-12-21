import dataclasses
from dataclasses import dataclass
from enum import IntEnum
from types import get_original_bases
from typing import Any, ClassVar, Self, dataclass_transform, get_args


# noinspection pep8-naming
def Field(*, api_alias: str | None = None, **kwargs: Any) -> Any:
    metadata = kwargs.pop("metadata", {})
    if api_alias:
        metadata["api_alias"] = api_alias

    return dataclasses.field(metadata=metadata, **kwargs)


@dataclass_transform(
    kw_only_default=True, frozen_default=True, field_specifiers=(dataclasses.field, Field)
)  # For type checkers and IDEs, so they know how subclasses should behave
class BaseCommand[Response = Any]:
    """Every command MEGA understands has this shared structure"""

    name: ClassVar[str]
    """The command name, sent as the ``a`` field"""

    response_type: ClassVar[Any]
    """The ``X`` in ``BaseCommand[X]``, or ``None``"""

    def __init_subclass__(cls, *, name: str, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        cls.name = name
        (cls.response_type,) = get_args(get_original_bases(cls)[0]) or (None,)

        # Enforce dataclass behavior
        dataclass(frozen=True, kw_only=True)(cls)

    def to_dict(self) -> dict[str, Any]:
        """The JSON object to send. Fields that are ``None`` are left out."""
        data: dict[str, Any] = {"a": self.name}
        for field in dataclasses.fields(self):  # type: ignore[arg-type]
            value = getattr(self, field.name)
            if value is None:
                continue

            api_alias = field.metadata.get("api_alias", field.name)
            data[api_alias] = value

        return data

    @classmethod
    def parse_response(cls, raw: Any) -> Response:
        rt = cls.response_type
        if not isinstance(rt, type) or not dataclasses.is_dataclass(rt):
            return raw  # type: ignore[no-any-return]

        from mega_cli.api.errors import MegaProtocolError

        if not isinstance(raw, dict):
            raise MegaProtocolError(
                f"Expected an object for {cls.name!r} ({rt.__name__}), got {type(raw).__name__}"
            )

        fields = dataclasses.fields(rt)
        aliases = {f.name: f.metadata.get("api_alias", f.name) for f in fields}

        # Extra keys from the API are ignored; only required fields (no default) must be present
        missing = [
            aliases[f.name]
            for f in fields
            if f.init
            and f.default is dataclasses.MISSING
            and f.default_factory is dataclasses.MISSING
            and aliases[f.name] not in raw
        ]
        if missing:
            raise MegaProtocolError(
                f"Response for {cls.name!r} ({rt.__name__}) is missing required fields "
                f"{missing}, got keys {sorted(raw)}"
            )

        kwargs = {name: raw[alias] for name, alias in aliases.items() if alias in raw}
        return rt(**kwargs)  # type: ignore[return-value]


@dataclass
class PreLoginResponse:
    version: int = Field(api_alias="v")
    salt: str | None = Field(api_alias="s", default=None)


class PreLogin(BaseCommand[PreLoginResponse], name="us0"):
    email: str = Field(api_alias="user")


@dataclass
class LoginResponse:
    master_key: str = Field(api_alias="k")
    """Master key, encrypted with the password key"""
    private_key: str = Field(api_alias="privk")
    """RSA private key, encrypted with the master key"""
    encrypted_sid: str = Field(api_alias="csid")
    """Session ID, encrypted with the RSA public key"""
    user_handle: str = Field(api_alias="u")


class Login(BaseCommand[LoginResponse], name="us"):
    email: str = Field(api_alias="user")
    b64_auth_key: str = Field(api_alias="uh")
    mfa: str | None = None


class Logout(BaseCommand[int], name="sml"):
    pass


@dataclass()
class UserDataResponse:
    """Result of ``ug``, the current user's account record.

    SDK: https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/commands.cpp#L4542-L5778
    """

    user_handle: str = Field(api_alias="u")
    name: str | None = Field(default=None)
    email: str | None = Field(default=None)
    email_confirmed: int | None = Field(api_alias="c", default=None)
    created_at: int | None = Field(api_alias="since", default=None)
    auth_version: int | None = Field(api_alias="aav", default=None)
    verified_phone: str | None = Field(api_alias="smsv", default=None)
    business: dict[str, Any] | None = Field(api_alias="b", default=None)
    pro_flexi: dict[str, Any] | None = Field(api_alias="pf", default=None)
    over_quota: dict[str, Any] | None = Field(api_alias="uspw", default=None)


class UserData(BaseCommand[UserDataResponse], name="ug"):
    """Get the current user.

    SDK: ttps://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/commands.cpp#L4495-L4515
    """

    v: int = 1


class AccountPlan(IntEnum):
    """Account level (``al``). SDK: ``AccountType``,
    https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/include/mega/types.h#L922-L935
    """

    UNKNOWN = -1
    FREE = 0
    PRO_I = 1
    PRO_II = 2
    PRO_III = 3
    LITE = 4
    STARTER = 11
    BASIC = 12
    ESSENTIAL = 13
    BUSINESS = 100
    PRO_FLEXI = 101
    FEATURE = 99999
    """Feature-only plan (e.g. VPN), not a storage plan"""

    @classmethod
    def _missing_(cls, value: object) -> Self:
        return cls.UNKNOWN

    @property
    def is_pro(self) -> bool:
        """SDK: ``isProAccountType``, include/mega/types.h#L938-L941"""
        return self > AccountPlan.FREE and self is not AccountPlan.FEATURE


@dataclass()
class UserQuotaResponse:
    """Result of ``uq`` with ``pro=1``; only the plans are modelled.

    Parsed in the SDK by ``CommandGetUserQuota::procresult``:
    https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/commands.cpp#L5962-L6302

    - ``plans``: L6243, each entry read by ``readPlans`` at L6419
    """

    plans: list[dict[str, Any]] | None = Field(default=None)

    @property
    def pro_plan(self) -> dict[str, Any] | None:
        """The active Pro plan; like the SDK's ``processPlans``, the last one wins.

        SDK: https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/commands.cpp#L6512-L6568
        (Pro check at L6520, level set at L6524)
        """

        pro = [p for p in self.plans or [] if AccountPlan(p.get("al", -1)).is_pro]
        return pro[-1] if pro else None

    @property
    def account_plan(self) -> AccountPlan:
        """Plan level, ``FREE`` without a Pro plan. Needs ``pro=1`` in the request."""
        plan = self.pro_plan
        return AccountPlan(plan.get("al", -1)) if plan else AccountPlan.FREE


class UserQuota(BaseCommand[UserQuotaResponse], name="uq"):
    """Get the current user's quota and plans.

    SDK: ``CommandGetUserQuota`` constructor, which sends each flag as 1 only when wanted,
    plus ``v: 2`` (L5957):
    https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/commands.cpp#L5938-L5960
    """

    pro: int | None = Field(default=None)
    """1 = include plans and subscriptions (src/commands.cpp#L5952)"""
    v: int = 2


@dataclass
class FetchNodeTreeResponse:
    f: list[dict[str, Any]] | None = Field(default=None)


class FetchNodeTree(BaseCommand[FetchNodeTreeResponse], name="f"):
    """Fetch the node tree.

    Without ``partial``, the result can be an old snapshot that lacks recent changes; the SDK
    brings it up to date with the events after the returned ``sn``. With ``root_handle`` and
    ``partial=True``, it is the current state of that node and everything below it. The SDK only
    uses that for its password manager (``partialFetchRoot``).

    SDK: https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/commands.cpp#L7359-L7392
    """

    return_full_tree: bool = Field(api_alias="c", default=True)
    recursive: bool = Field(api_alias="r", default=True)
    root_handle: str | None = Field(api_alias="n", default=None)
    partial: bool | None = Field(api_alias="part", default=None)
    """Needs ``root_handle``; a ``root_handle`` alone still returns the snapshot"""
