"""Manage private subscriptions without a System or an always-on monitor."""

import argparse
import sqlite3
from dataclasses import asdict
from pathlib import Path
from time import time
from uuid import UUID

from domain_health.monitor import TRANSITIONS, Subscription

from domain_cli.health import channel, source_options
from domain_cli.interface import Response, refuse
from domain_cli.objects import Snapshot


def arguments(cmd: argparse.ArgumentParser) -> None:
    cmd.add_argument(
        "--state",
        required=True,
        type=Path,
        help="Absolute subscription file under a private directory",
    )
    verbs = cmd.add_subparsers(dest="action", required=True)
    create = verbs.add_parser(
        "subscribe", help="Start a new local subscription", allow_abbrev=False
    )
    poll = verbs.add_parser(
        "poll", help="Verify a snapshot and queue selected changes", allow_abbrev=False
    )
    select = verbs.add_parser("select", help="Replace the transition filter", allow_abbrev=False)
    verbs.add_parser("show", help="List the selected transitions", allow_abbrev=False)
    verbs.add_parser("next", help="Read the oldest unacknowledged transition", allow_abbrev=False)
    ack = verbs.add_parser("ack", help="Acknowledge the current head", allow_abbrev=False)
    ack.add_argument("event", type=UUID)
    for parser in (create, poll):
        source_options(parser)
    poll.add_argument("--record", required=True, type=Path, help="Current signed object")
    for parser in (create, select):
        parser.add_argument(
            "--on", choices=sorted(TRANSITIONS), nargs="*", help="Select changes, empty to pause"
        )


def run(args: argparse.Namespace) -> Response:
    subscription = Subscription(args.state)
    try:
        if args.action == "poll":
            result = subscription.poll(channel(args), Snapshot(args.record), now=int(time()))
            return asdict(result)
        if args.action == "next":
            item = subscription.next()
            return {"event": None if item is None else {**asdict(item), "id": str(item.id)}}
        if args.action == "ack":
            subscription.acknowledge(args.event)
            return {"acknowledged": str(args.event)}
        if args.action == "show":
            return {"selected": subscription.select()}
        kinds = TRANSITIONS if args.on is None else frozenset[str](args.on)
        if args.action == "subscribe":
            subscription.create(channel(args), kinds)
            return {"selected": sorted(kinds)}
        return {"selected": subscription.select(kinds)}
    except (OSError, ValueError, sqlite3.Error, RuntimeError):
        refuse("subscription_refused")
