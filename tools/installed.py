"""Exercise the console script and verification tools without repository imports."""

import argparse
import json
import os
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
from typing import cast
from uuid import UUID


def require(condition: bool) -> None:
    if not condition:
        raise ValueError("Installed distribution check failed")


def prepare(root: Path, tool: Path) -> None:
    from tools.distributions import verify

    wheels = root / "wheels"
    actions: list[tuple[str, ...]] = [
        (
            "build",
            "uv",
            "build",
            "--offline",
            "--wheel",
            "--all-packages",
            "--out-dir",
            str(wheels),
        ),
        ("environment", "uv", "venv", "--offline", "--python", sys.executable, str(root / "venv")),
    ]
    python = root / "venv/bin/python"
    actions.append(
        (
            "install",
            "uv",
            "pip",
            "install",
            "--offline",
            "--no-index",
            "--find-links",
            str(wheels),
            "--python",
            str(python),
            "domain-cli",
        )
    )
    isolated = root / "approvals"
    actions.extend(
        [
            (
                "owner environment",
                "uv",
                "venv",
                "--offline",
                "--python",
                sys.executable,
                str(isolated),
            ),
            (
                "owner wheel",
                "uv",
                "pip",
                "install",
                "--offline",
                "--no-index",
                "--find-links",
                str(wheels),
                "--python",
                str(isolated / "bin/python"),
                "domain-approvals",
            ),
            (
                "owner decision",
                str(isolated / "bin/python"),
                "-IB",
                str(Path(__file__).resolve().with_name("installed_approvals.py")),
            ),
        ]
    )
    for stage, *command in actions:
        print("Checking", stage, flush=True)
        subprocess.run(
            command, stdin=subprocess.DEVNULL, capture_output=True, timeout=90, check=True
        )
    verify(root, wheels)
    print("Checking isolated commands", flush=True)
    subprocess.run(
        [str(python), "-IB", str(Path(__file__).resolve()), "--exercise", str(tool)],
        stdin=subprocess.DEVNULL,
        cwd=root,
        env={"HOME": str(root), "PATH": "/usr/bin:/bin", "TMPDIR": str(root)},
        capture_output=True,
        timeout=90,
        check=True,
    )


class Object:
    def __init__(self, path: Path):
        self.path = path

    def read(self, key: str, limit: int) -> bytes:
        return self.path.read_bytes()[: limit + 1]

    def create(self, key: str, wire: bytes) -> None:
        with self.path.open("xb") as f:
            f.write(wire)


def exercise(root: Path, tool: Path) -> None:
    from importlib.util import find_spec

    import domain_cli
    import domain_config as dc
    from domain_config.statements import Signer
    from domain_health import Assessment, Policy, Record, Status, encode
    from domain_notifications.event import Event, Kind, Severity
    from domain_notifications.feed import Feed
    from domain_records import Record as Envelope
    from domain_records import Stream, publish

    require(sys.flags.isolated == 1 and Path(sys.prefix).resolve() == root / "venv")
    require(Path(domain_cli.__file__).resolve().is_relative_to(root / "venv"))
    require(find_spec("domain_devtools") is None and find_spec("domain_system") is None)
    binary = root / "venv/bin/domain"

    def call(*args: str, error: str | None = None) -> dict[str, object]:
        result = subprocess.run(
            [str(binary), "--require-version", "1", *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=15,
        )
        if error:
            require(result.returncode == 1 and not result.stdout)
            require(json.loads(result.stderr) == {"version": 1, "error": error})
            return {}
        require(result.returncode == 0 and not result.stderr)
        response = cast(dict[str, object], json.loads(result.stdout))
        require(response["version"] == 1)
        return response

    require(
        {"health", "approvals", "archive"}
        <= cast(dict[str, object], call("discover")["commands"]).keys()
    )
    call("approvals", "list", "--resource", "offline-test-unassigned", error="owner_unavailable")
    call(
        "archive",
        "verify",
        "--source",
        str(root / "absent"),
        "--record",
        str(root / "absent"),
        "--identity",
        str(root / "absent"),
        error="archive_refused",
    )
    for name in ("owner", "publisher"):
        subprocess.run(
            [str(tool), "-G", "-W", "-s", name, "-p", name + ".pub"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=10,
            check=True,
        )
    source = root / "download"
    local = root / "verified"
    obj = root / "record"
    desc = dc.Descriptor(
        "example",
        1,
        (
            ("health", dc.Location("https://storage.example", "example-health")),
            ("notifications", dc.Location("https://storage.example", "example-notifications")),
        ),
    )
    direct = ["--domain", desc.identity, "--minisign", str(tool)]
    owner = ["--trust", str(root / "owner.pub"), "--minimum"]
    trust = [*direct, *owner, "1"]
    install = ["config", "install", *trust, "--source", str(source), "--output", str(local)]
    first = dc.sign(desc, root / "owner", tool)
    source.write_bytes(first)
    require(call(*install)["changed"] is True)
    require(call(*install)["changed"] is False)
    source.write_bytes(dc.sign(replace(desc, generation=2), root / "owner", tool))
    require(call(*install)["changed"] is True)
    source.write_bytes(first)
    call(*install, error="config_refused")
    selected = [*owner, "2", "--config", str(local)]
    require(call("config", "verify", *direct, *selected)["generation"] == 2)
    call("config", "verify", *direct, *owner, "2", "--config", str(source), error="config_refused")
    entity = UUID(int=19)
    args = [
        "health",
        *direct,
        "--entity",
        str(entity),
        "--publisher",
        str(root / "publisher.pub"),
        "--lifetime",
        "600",
        "--record",
        str(obj),
    ]
    call(*args, error="storage_unavailable")
    now = int(time())
    assessment = Record(
        Policy(entity, "c" * 40, now - 10, 120, 10), Assessment(now, Status.HEALTHY, "ready")
    )
    message = Envelope(1, now, now + 600, encode(assessment))
    publish(
        Object(obj),
        Stream(desc.identity, entity.hex, "current", "health"),
        message,
        Signer(root / "publisher", tool),
        now=now,
        lifetime=600,
    )
    require(call(*args, *selected)["status"] == "healthy")
    local.unlink()
    call(*args, *selected, error="config_unavailable")
    require(call(*args)["status"] == "healthy")
    call(*args, "--after", "1", error="record_refused")
    watch = ["monitor", "--state", str(root / "subscription")]
    create = [*watch, "subscribe", *args[1:-2], "--on", "healthy", "record-refused"]
    require(call(*create)["selected"] == ["healthy", "record-refused"])
    call(*create, error="subscription_refused")
    poll = [*watch, "poll", *args[1:]]
    require(call(*poll)["queued"] == 1)
    call(
        *[str(root / "owner.pub") if a == str(root / "publisher.pub") else a for a in poll],
        error="subscription_refused",
    )
    require(call(*poll)["queued"] == 1)
    event = cast(dict[str, object], call(*watch, "next")["event"])
    require(event["kind"] == "healthy" and event["sequence"] == 1)
    call(*watch, "ack", str(UUID(int=1)), error="subscription_refused")
    require(call(*watch, "next")["event"] == event)
    call(*watch, "ack", str(event["id"]))
    require(call(*watch, "next")["event"] is None)
    require(call(*watch, "show")["selected"] == ["healthy", "record-refused"])
    require(call(*watch, "select", "--on", "record-refused")["selected"] == ["record-refused"])
    obj.write_bytes(obj.read_bytes() + b"!")
    call(*args, error="record_refused")
    refused = call(*poll)
    require(
        refused["access"] == "record-refused"
        and refused["status"] is None
        and refused["queued"] == 1
    )

    issuer, audience = UUID(int=61), UUID(int=62)
    notice = Event(
        UUID(int=63), issuer, entity, audience, Kind.STALE, Severity.CRITICAL, now, now + 600
    )
    target = root / "notice"
    event_args = [
        "notification",
        *direct,
        "--sequence",
        "8",
        "--issuer",
        str(issuer),
        "--publisher",
        str(root / "publisher.pub"),
        "--audience",
        str(audience),
        "--record",
        str(target),
        "--subject",
        str(entity),
    ]
    call(*event_args, error="storage_unavailable")
    Feed(desc.identity, issuer, audience).publish(
        Object(target), notice, Signer(root / "publisher", tool), sequence=8, now=now
    )
    require(
        call(*event_args)
        == {
            "version": 1,
            "id": str(notice.identifier),
            "kind": "stale",
            "severity": "critical",
            "created": now,
            "expires": now + 600,
            "sequence": 8,
        }
    )
    call(*event_args, *selected, error="config_unavailable")
    call(*event_args, "--after", "8", error="record_refused")
    call(*event_args[:-1], str(issuer), error="record_refused")
    target.write_bytes(b"private invalid record")
    call(*event_args, error="record_refused")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--minisign", type=Path, help="Trusted absolute path to Minisign")
    group.add_argument("--exercise", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    os.umask(0o077)
    if args.exercise is not None:
        exercise(Path.cwd(), args.exercise)
        return
    try:
        require(args.minisign.is_absolute() and os.access(args.minisign, os.X_OK))
        with TemporaryDirectory() as tmp:
            prepare(Path(tmp).resolve(), args.minisign)
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit("Installed CLI verification failed") from None
    print("Verified isolated CLI installation and signed configuration and health")


if __name__ == "__main__":
    main()
