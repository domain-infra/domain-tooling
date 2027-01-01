"""Versioned dispatch shared by installed commands and trusted owner integrations."""

import argparse
import json
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Literal, Never

VERSION = 1
type Response = Mapping[str, object]
type Error = Literal[
    "invalid_request",
    "unsupported_version",
    "config_unavailable",
    "config_refused",
    "archive_refused",
    "service_unconfigured",
    "storage_unavailable",
    "record_refused",
    "subscription_refused",
    "identity_unavailable",
    "input_unavailable",
    "wake_refused",
    "wait_requires_linger",
    "workspace_requires_linger",
    "owner_refused",
    "owner_unavailable",
    "outcome_unknown",
    "operation_absent",
    "catalog_changed",
]


def refuse(code: Error, status: int = 1) -> Never:
    print(json.dumps({"version": VERSION, "error": code}), file=sys.stderr)
    raise SystemExit(status)


class Once(argparse.Action):
    """Never silently replace one explicit input with another."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: object,
        option_string: str | None = None,
    ) -> None:
        if getattr(namespace, self.dest, None) is not None:
            parser.error("Repeated argument")
        setattr(namespace, self.dest, values)


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        refuse("invalid_request", 2)


@dataclass(frozen=True)
class Command:
    summary: str
    arguments: Callable[[argparse.ArgumentParser], None]
    execute: Callable[[argparse.Namespace], Response | None]
    requires_user: bool = False
    protocol: Literal["json", "input"] = "json"

    def describe(self) -> Response:
        return {
            "summary": self.summary,
            "requires_user": self.requires_user,
            "protocol": self.protocol,
        }


def dispatch(argv: list[str] | None, commands: Mapping[str, Command]) -> None:
    parser = Parser(
        prog="domain",
        description="Inspect a domain and use authorized resources.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=f"domain {VERSION}")
    parser.add_argument(
        "--require-version",
        action="append",
        metavar="VERSION",
        help="Refuse an incompatible interface before dispatch",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    for name, command in commands.items():
        cmd = sub.add_parser(
            name, help=command.summary, description=command.summary, allow_abbrev=False
        )
        command.arguments(cmd)
    args = parser.parse_args(argv)
    if args.require_version is not None and args.require_version != [str(VERSION)]:
        refuse("unsupported_version", 2)
    selected = commands[args.command]
    result = selected.execute(args)
    if result is None:
        if selected.protocol != "input":
            refuse("owner_unavailable")
        return
    if "version" in result and (
        type(result["version"]) is not int or result["version"] != VERSION
    ):
        refuse("unsupported_version")
    print(json.dumps({**result, "version": VERSION}, sort_keys=True, allow_nan=False))
