"""Recover an independently pinned encrypted download without a live domain."""

import argparse
from pathlib import Path

from domain_archive import Record, Refused, Tools

from domain_cli.interface import Once, Response, refuse


def arguments(parser: argparse.ArgumentParser) -> None:
    actions = parser.add_subparsers(dest="action", required=True)
    for name, help_text in (
        ("verify", "Verify custody, identity and every member"),
        ("extract", "Publish the complete verified tree under a new directory"),
    ):
        action = actions.add_parser(name, help=help_text, allow_abbrev=False)
        action.add_argument(
            "--record",
            required=True,
            action=Once,
            type=Path,
            help="Private independent owner record",
        )
        action.add_argument(
            "--source", required=True, action=Once, type=Path, help="Local encrypted archive"
        )
        action.add_argument(
            "--identity",
            required=True,
            action=Once,
            type=Path,
            help="Private offline age identity file",
        )
        action.add_argument(
            "--age", type=Path, action=Once, help="Trusted age executable (default /usr/bin/age)"
        )
        action.add_argument(
            "--zstd",
            type=Path,
            action=Once,
            help="Trusted zstd executable (default /usr/bin/zstd)",
        )
        if name == "extract":
            action.add_argument(
                "--output",
                required=True,
                action=Once,
                type=Path,
                help="Absent destination in an owner-only directory",
            )


def run(args: argparse.Namespace) -> Response:
    try:
        record = Record.read(args.record)
        tools = Tools(args.age or Path("/usr/bin/age"), args.zstd or Path("/usr/bin/zstd"))
        if args.action == "extract":
            tools.extract(
                args.source,
                record.receipt,
                args.output,
                identity=args.identity,
                description=record.description,
            )
        else:
            tools.verify(
                args.source, record.receipt, identity=args.identity, description=record.description
            )
    except Refused:
        refuse("archive_refused")
    return {"verified": True, "extracted": args.action == "extract"}
