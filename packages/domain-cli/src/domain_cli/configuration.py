"""Trust comes from the caller, never from a downloaded descriptor."""

import argparse
from pathlib import Path
from typing import Literal

from domain_config import NAME, Descriptor, Invalid, Trust, read, retain
from domain_config.statements import Verifier, positive

from domain_cli.interface import Once, Response, refuse


def trust_options(
    cmd: argparse.ArgumentParser, mode: Literal["verify", "install", "record"]
) -> None:
    cmd.add_argument("--domain", required=True, action=Once, help="Expected domain ID")
    cmd.add_argument(
        "--minisign",
        type=Path,
        action=Once,
        help="Trusted absolute Minisign executable (default /usr/bin/minisign)",
    )
    if mode == "record":
        cmd.add_argument(
            "--publisher",
            required=True,
            type=Path,
            action=Once,
            help="Independently registered publisher key",
        )
    selected = mode != "record"
    if mode != "install":
        cmd.add_argument(
            "--config",
            type=Path,
            action=Once,
            required=selected,
            help="Explicit absolute signed publication path",
        )
    cmd.add_argument(
        "--trust",
        type=Path,
        action=Once,
        required=selected,
        help="Independent publication verification key",
    )
    cmd.add_argument(
        "--minimum",
        type=int,
        action=Once,
        required=selected,
        help="Minimum approved publication generation",
    )
    cmd.add_argument(
        "--lab",
        action="store_true",
        help="Permit isolated loopback HTTP storage in the publication",
    )


def arguments(cmd: argparse.ArgumentParser) -> None:
    verbs = cmd.add_subparsers(dest="action", required=True)
    verify = verbs.add_parser(
        "verify", help="Check the selected descriptor and report its services", allow_abbrev=False
    )
    trust_options(verify, "verify")
    install = verbs.add_parser(
        "install", help="Initialize or refresh a retained copy", allow_abbrev=False
    )
    trust_options(install, "install")
    install.add_argument(
        "--source",
        type=Path,
        action=Once,
        required=True,
        help="Absolute path to the signed publication",
    )
    install.add_argument(
        "--output",
        type=Path,
        action=Once,
        required=True,
        help="Absolute destination in an owned directory",
    )


def policy(args: argparse.Namespace) -> Trust:
    if args.trust is None or not positive(args.minimum):
        refuse("invalid_request", 2)
    return Trust(
        args.domain, args.trust, args.minisign or Path("/usr/bin/minisign"), args.minimum, args.lab
    )


def resolve(args: argparse.Namespace) -> Descriptor:
    try:
        return policy(args).verify(read(args.config))
    except (Invalid, RuntimeError):
        refuse("config_refused")
    except OSError:
        refuse("config_unavailable")


def publisher(args: argparse.Namespace, service: Literal["health", "notifications"]) -> Verifier:
    """Enforce any selected publication in addition to the independent record signature."""
    if NAME.fullmatch(args.domain) is None:
        refuse("invalid_request", 2)
    if args.config is None:
        if args.trust is not None or args.minimum is not None or args.lab:
            refuse("invalid_request", 2)
    elif service not in dict(resolve(args).locations):
        refuse("service_unconfigured")
    return Verifier(args.publisher, args.minisign or Path("/usr/bin/minisign"))


def run(args: argparse.Namespace) -> Response:
    result: dict[str, object] = {}
    if args.action == "install":
        trust = policy(args)
        try:
            data = read(args.source)
            result["changed"] = retain(args.output, data, trust)
            descriptor = trust.verify(read(args.output))
        except (Invalid, RuntimeError):
            refuse("config_refused")
        except OSError:
            refuse("config_unavailable")
    else:
        descriptor = resolve(args)
    return {
        **result,
        "domain": descriptor.identity,
        "generation": descriptor.generation,
        "locations": {
            name: {"endpoint": loc.endpoint, "bucket": loc.bucket}
            for name, loc in descriptor.locations
        },
        "systems": descriptor.systems,
    }
