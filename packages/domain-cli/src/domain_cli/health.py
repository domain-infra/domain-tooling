"""Verify a retrieved publication. A transport error never changes an entity's health."""

import argparse
from pathlib import Path
from time import time
from uuid import UUID

from domain_config.statements import positive
from domain_health.signed import Channel

from domain_cli.configuration import publisher, trust_options
from domain_cli.interface import Response, refuse
from domain_cli.objects import Snapshot


def source_options(cmd: argparse.ArgumentParser) -> None:
    trust_options(cmd, "record")
    cmd.add_argument("--entity", required=True, type=UUID, help="Expected participant UUID")
    cmd.add_argument(
        "--lifetime", required=True, type=int, help="Expected signed envelope lifetime in seconds"
    )


def arguments(cmd: argparse.ArgumentParser) -> None:
    source_options(cmd)
    cmd.add_argument(
        "--record",
        required=True,
        type=Path,
        help="Current signed object obtained under your read grant",
    )
    cmd.add_argument(
        "--after",
        default=0,
        type=int,
        help="Last accepted sequence, zero for an initial inspection",
    )


def channel(args: argparse.Namespace) -> Channel:
    if not positive(args.lifetime) or not args.entity.int:
        refuse("invalid_request", 2)
    return Channel(args.domain, args.entity, publisher(args, "health"), args.lifetime)


def run(args: argparse.Namespace) -> Response:
    if not 0 <= args.after < 2**63:
        refuse("invalid_request", 2)
    source = channel(args)
    try:
        item = source.receive(Snapshot(args.record), after=args.after, now=int(time()))
    except OSError:
        refuse("storage_unavailable")
    except (TypeError, KeyError, ValueError, RecursionError):
        refuse("record_refused")
    policy = item.record.policy
    latest = item.record.latest
    return {
        "domain": source.domain,
        "entity": str(policy.entity),
        "revision": policy.revision,
        "sequence": item.sequence,
        "status": item.status.value,
        "deployed_at": policy.deployed_at,
        "assessed_at": latest.assessed_at if latest else None,
        "summary": latest.summary if latest else None,
    }
