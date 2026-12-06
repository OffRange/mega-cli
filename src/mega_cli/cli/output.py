from datetime import datetime
from typing import Any

from rich.console import Console
from rich.table import Table
from rich.text import Text

console = Console()


def fmt_datetime(ts: int | datetime) -> str:
    """Format a datetime, or Unix seconds in local time, as ``"2026-12-03 14:05"``."""
    dt = ts if isinstance(ts, datetime) else datetime.fromtimestamp(ts)
    return dt.strftime("%Y-%m-%d %H:%M")


def fmt_bool(value: bool) -> str:
    return "Yes" if value else "No"


def _cell(value: Any) -> Text:
    if value is None:
        return Text("-", style="dim")
    return Text(str(value))


def print_fields(fields: dict[str, Any], *, console: Console | None = None) -> None:
    """Print aligned ``key  value`` lines. Format values before passing them in."""
    out = console if console is not None else globals()["console"]
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold")
    grid.add_column()

    for key, value in fields.items():
        grid.add_row(Text(key), _cell(value))

    out.print(grid)


def print_warning(message: str, *, console: Console | None = None) -> None:
    """Prints a yellow warning line. The ``message`` is prefixed with 'Warning: '"""
    out = console if console is not None else globals()["console"]
    out.print(Text(f"Warning: {message}", style="yellow"))
