"""Review through the resource owner's authenticated local adapter."""

import argparse
import re
from collections.abc import Callable

from domain_approvals import transport
from domain_approvals.client import Denied, Message, key, query

from domain_cli.interface import Command, Once, refuse


def arguments(parser: argparse.ArgumentParser) -> None:
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("list", "show", "approve", "deny"):
        action = actions.add_parser(name, allow_abbrev=False)
        action.set_defaults(id=None, fingerprint=None, until=None)
        action.add_argument(
            "--resource", action=Once, required=True, help="Local owner adapter name"
        )
        if name != "list":
            action.add_argument(
                "--id", action=Once, required=True, help="Pending owner-issued UUID"
            )
        if name in ("approve", "deny"):
            action.add_argument(
                "--fingerprint",
                action=Once,
                required=True,
                help="Exact inspected statement digest",
            )
            action.add_argument(
                "--until",
                action=Once,
                required=True,
                type=int,
                help="Exclusive UTC deadline in seconds",
            )


def command(reviewer: Callable[[], str] | None) -> Command:
    def run(args: argparse.Namespace) -> Message:
        if re.fullmatch("[a-z][a-z0-9-]{0,47}", args.resource) is None:
            refuse("invalid_request", 2)
        try:
            sent = query(args.action, args.id, args.fingerprint, args.until)
        except ValueError:
            refuse("invalid_request", 2)
        root = transport.LOCAL
        if reviewer is not None:
            try:
                sent["identity"] = str(key(reviewer()))
                root = transport.SYSTEM
            except (KeyError, TypeError, ValueError, OSError, RecursionError):
                refuse("identity_unavailable")
        try:
            return transport.exchange(root, args.resource, sent)
        except Denied:
            refuse("owner_refused")
        except (ValueError, OSError):
            refuse("owner_unavailable")

    return Command(
        "Inspect and respond to a resource owner's pending requests",
        arguments,
        run,
        requires_user=reviewer is not None,
    )
