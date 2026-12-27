"""
MEGA CLI as part of the "Software Project" module at Mittweida University of Applied Sciences
"""

import logging

import typer
from rich.console import Console
from rich.logging import RichHandler

from mega_cli import CLI_NAME, __version__
from mega_cli.api.errors import VERBOSE_KEY, MegaErrorHandlerGroup
from mega_cli.cli.auth import login, logout
from mega_cli.cli.ls import ls
from mega_cli.cli.whoami import whoami

app = typer.Typer(
    cls=MegaErrorHandlerGroup,
    no_args_is_help=True,
    help=__doc__,
    pretty_exceptions_show_locals=False,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"{CLI_NAME} {__version__}")
        raise typer.Exit()


def _setup_logger(verbose: bool) -> None:
    handler = RichHandler(
        console=Console(stderr=True),
        rich_tracebacks=True,
        tracebacks_show_locals=False,
        show_path=verbose,
        markup=False,
        log_time_format="[%X]",
    )
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.WARNING,
        format="%(name)s: %(message)s",
        handlers=[handler],
        force=True,
    )
    # third-party HTTP libraries are chatty at DEBUG
    for noisy in ("httpx2", "httpcore2"):
        logging.getLogger(noisy).setLevel(logging.INFO if verbose else logging.WARNING)


@app.callback()
def root(
    ctx: typer.Context,
    version: bool = typer.Option(
        False,
        "--version",
        "-v",
        help="Show the version",
        callback=_version_callback,
        is_eager=True,
    ),
    verbose: bool = typer.Option(False, "--verbose", help="Show more detailed logs"),
) -> None:
    ctx.meta[VERBOSE_KEY] = verbose
    _setup_logger(verbose)


app.command()(login)
app.command()(logout)
app.command()(whoami)
app.command()(ls)


def main() -> None:
    app()
