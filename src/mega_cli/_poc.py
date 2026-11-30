"""Proof of concept for MEGA's login flow.

Walks through MEGA's authentication end to end.
Credentials are read from the ``EMAIL`` and ``PASSWORD`` environment variables.

Run it with:

- uv:    ``uv run --env-file .env python -m mega_cli._poc``
- plain: ``python -m mega_cli._poc``
"""

import json
import logging
import os

from mega_cli import auth
from mega_cli.api import BaseCommand, MegaClient

logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)

log = logging.getLogger(__name__)


class UserData(BaseCommand, name="ug"):
    v: int = 1


def main() -> None:
    email = os.environ["EMAIL"]
    password = os.environ["PASSWORD"]

    with MegaClient() as api:
        auth.login_and_save(api, email, password)

        user_data = api.request(UserData())
        print(json.dumps(user_data, indent=2))


if __name__ == "__main__":
    main()
