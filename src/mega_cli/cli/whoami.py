import logging
from typing import cast

from mega_cli.api import MegaClient
from mega_cli.api.commands import (
    AccountPlan,
    UserData,
    UserDataResponse,
    UserQuota,
    UserQuotaResponse,
)
from mega_cli.api.errors import MegaApiError
from mega_cli.cli import output
from mega_cli.cli.auth import load_session
from mega_cli.session import SessionStorage, SessionStore

log = logging.getLogger(__name__)

_AUTH_VERSIONS = {1: "v1 (legacy)", 2: "v2 (PBKDF2)"}
_BIZ_STATUSES = {-1: "Expired", 0: "Inactive", 1: "Active", 2: "Grace period"}
_BIZ_MODES = {
    0: "user",
    1: "admin",
}


_PLAN_NAMES = {
    AccountPlan.FREE: "Free",
    AccountPlan.PRO_I: "Pro I",
    AccountPlan.PRO_II: "Pro II",
    AccountPlan.PRO_III: "Pro III",
    AccountPlan.LITE: "Pro Lite",
    AccountPlan.STARTER: "Starter",
    AccountPlan.BASIC: "Basic",
    AccountPlan.ESSENTIAL: "Essential",
    AccountPlan.BUSINESS: "Business",
    AccountPlan.PRO_FLEXI: "Pro Flexi",
}


def _session_storage(session_store: SessionStore, session_storage: SessionStorage) -> str:
    if session_storage is SessionStorage.KEYRING:
        return "System keyring"
    else:
        return f"Session file ({session_store.fallback_path})"


def _plan_fields(user: UserDataResponse, quota: UserQuotaResponse | None) -> dict[str, str | None]:
    fields: dict[str, str | None] = {"Plan": None}

    if quota is not None:
        # https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/commands.cpp#L6419-L6510
        plan_name = _PLAN_NAMES.get(quota.account_plan, "Unknown")
        if user.business is not None and (mode := _BIZ_MODES.get(user.business.get("m", -1))):
            plan_name += f" ({mode})"
        fields["Plan"] = plan_name

        pro_plan = quota.pro_plan or {}
        if expires := pro_plan.get("expires"):
            trial = " (trial)" if pro_plan.get("is_trial") else ""
            fields["Plan expires"] = output.fmt_datetime(expires) + trial

    # https://github.com/meganz/sdk/blob/2c95a487b4b297dba1d792c88189d432c3452694/src/commands.cpp#L4839-L4941
    info = user.business if user.business is not None else user.pro_flexi
    if info is not None:
        fields["Subscription"] = _BIZ_STATUSES.get(info.get("s", -2), "Unknown")
        for entry in info.get("sts", []):
            ts = entry.get("ts")
            if entry.get("s") == -1 and ts and "Plan expires" not in fields:
                fields["Plan expires"] = output.fmt_datetime(ts)
            elif entry.get("s") == 2 and ts:
                fields["Grace period from"] = output.fmt_datetime(ts)
    return fields


def whoami() -> None:
    """Provides information about the current user."""

    store = SessionStore()

    with MegaClient(max_retries=0) as client:
        session = load_session(client, store)

        raw_user, raw_quota = client.request_batch([UserData(), UserQuota(pro=1)])
        if isinstance(raw_user, MegaApiError):
            raise raw_user

        user = cast(UserDataResponse, raw_user)

        quota: UserQuotaResponse | None = None
        if isinstance(raw_quota, MegaApiError):
            log.debug("uq failed, showing whoami without plan details", exc_info=raw_quota)
        else:
            quota = cast(UserQuotaResponse, raw_quota)

        aav = user.auth_version
        fields: dict[str, str | None] = {
            "Name": user.name,
            "Email": user.email,
            "Email confirmed": output.fmt_bool(bool(user.email_confirmed)) if user.email else None,
            "Verified phone": user.verified_phone,
            "User handle": user.user_handle,
            "Member since": output.fmt_datetime(user.created_at) if user.created_at else None,
            **_plan_fields(user, quota),
            "Login security": _AUTH_VERSIONS.get(aav, f"v{aav}") if aav else None,
            "Session stored in": _session_storage(store, session.storage)
            if session.storage
            else None,
        }
        output.print_fields(fields)

        if quota is None:
            output.console.print()
            output.print_warning("could not load the plan details.")

        if user.over_quota is not None:
            output.console.print()
            output.print_warning("this account is over its storage quota.")
