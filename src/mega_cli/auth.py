# TODO: import from mega_cli.crypto once PR #18 is merged, then delete _crypto_shim.py
import dataclasses

from mega_cli._crypto_shim import (
    base64url_decode,
    decrypt_private_key,
    decrypt_session_id,
    derive_v2_login_keys,
    unwrap_key,
)
from mega_cli.api import Login, MegaClient, PreLogin
from mega_cli.api.errors import (
    MegaProtocolError,
    SessionCheckError,
    UnsupportedAccountVersionError,
)
from mega_cli.session import Session, SessionStore


def _normalize_email(email: str) -> str:
    return email.strip().lower()


def _login(client: MegaClient, email: str, password: str) -> Session:
    email = _normalize_email(email)

    prelogin = client.request(PreLogin(email=email))
    if prelogin.version == 1:
        raise UnsupportedAccountVersionError("v1 accounts are not supported")

    salt = prelogin.salt
    if prelogin.version != 2 or salt is None:
        raise MegaProtocolError(
            f"Unexpected us0 response: version {prelogin.version!r}, salt present: {salt is not None}"
        )

    keys = derive_v2_login_keys(password, base64url_decode(salt))
    resp = client.request(Login(email=email, b64_auth_key=keys.user_hash))

    master_key = unwrap_key(base64url_decode(resp.master_key), keys.password_key)
    private_key = decrypt_private_key(resp.private_key, master_key)
    sid = decrypt_session_id(resp.encrypted_sid, private_key)

    # Check user handle
    user_handle = base64url_decode(sid)[16:27].decode("ascii", "replace")
    if user_handle != resp.user_handle:
        raise SessionCheckError("User handle in the sid does not match the one MEGA returned")

    return Session(
        email=email,
        sid=sid,
        master_key=master_key,
        user_handle=user_handle,
    )


def login_and_save(
    client: MegaClient, email: str, password: str, *, store: SessionStore | None = None
) -> Session:
    session = _login(client, email, password)
    storage = (store or SessionStore()).save(session)

    # We update the "storage" field on session to match the actual storage
    client.session = session = dataclasses.replace(session, storage=storage)
    return session
