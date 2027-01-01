"""Inspect a signed publication without triggering delivery or an approval."""

import argparse
from pathlib import Path
from time import time
from uuid import UUID

from domain_config.statements import positive
from domain_notifications.feed import Feed

from domain_cli.configuration import publisher, trust_options
from domain_cli.interface import Response, refuse
from domain_cli.objects import Snapshot


def arguments(cmd: argparse.ArgumentParser) -> None:
    trust_options(cmd, "record")
    cmd.add_argument("--issuer", type=UUID, required=True)
    cmd.add_argument("--subject", type=UUID, required=True)
    cmd.add_argument("--audience", type=UUID, required=True)
    cmd.add_argument(
        "--record", type=Path, required=True, help="Independently retrieved signed event"
    )
    cmd.add_argument("--sequence", type=int, required=True)
    cmd.add_argument("--after", type=int, default=0)


def run(args: argparse.Namespace) -> Response:
    if (
        not positive(args.sequence)
        or not 0 <= args.after < 2**63
        or not all(u.int for u in (args.subject, args.audience, args.issuer))
    ):
        refuse("invalid_request", 2)
    verifier = publisher(args, "notifications")
    try:
        event = Feed(args.domain, args.issuer, args.audience).receive(
            Snapshot(args.record),
            verifier,
            sequence=args.sequence,
            after=args.after,
            now=int(time()),
        )
    except OSError:
        refuse("storage_unavailable")
    except (KeyError, ValueError, TypeError, RecursionError):
        refuse("record_refused")
    if event.subject != args.subject:
        refuse("record_refused")
    return {
        "id": str(event.identifier),
        "sequence": args.sequence,
        "kind": event.kind.value,
        "severity": event.severity.value,
        "created": event.created,
        "expires": event.expires,
    }
