import logging
from typing import Annotated

import typer

from mega_cli.api import Logout, MegaClient
from mega_cli.api.errors import MegaClientError
from mega_cli.auth import login_and_save
from mega_cli.session import Session, SessionError, SessionNotFoundError, SessionStore

log = logging.getLogger(__name__)


def load_session(client: MegaClient, store: SessionStore) -> Session:
    """Configure a client for commands that require a saved session."""
    session = store.load()
    client.session = session
    return session


def _end_session(client: MegaClient, *, failure_message: str) -> None:
    try:
        client.request(Logout())
    except MegaClientError:
        log.warning(failure_message)


def login(email: Annotated[str | None, typer.Argument()] = None) -> None:
    """Sign in and save the session for future commands."""
    if email is None:
        email = str(typer.prompt("Email"))
    password = typer.prompt("Password", hide_input=True)
    store = SessionStore()
    try:
        previous = store.load()
    except SessionNotFoundError:
        previous = None
    except SessionError:
        log.warning("Could not read the previous session. Continuing with login.")
        previous = None

    with MegaClient() as client:
        session = login_and_save(client, email, password, store=store)
    if previous is not None and previous.sid != session.sid:
        with MegaClient(max_retries=0) as old_client:
            old_client.session = previous
            _end_session(
                old_client, failure_message="Could not end the previous session on the server."
            )
    typer.echo("Logged in.")


def logout() -> None:
    """End the server session and remove the saved credentials."""
    store = SessionStore()
    with MegaClient(max_retries=0) as client:
        try:
            session = load_session(client, store)
        except SessionNotFoundError:
            typer.echo("You are not logged in.")
            return
        except SessionError:
            session = None
            log.warning("Could not read the saved session. Skipping server logout.")
        try:
            if session is not None:
                _end_session(client, failure_message="Could not end the session on the server.")
        finally:
            store.delete()
    typer.echo("Logged out.")
