"""Standalone invocation without accounts, deployment, keys or network."""

import argparse
import json
from dataclasses import replace
from pathlib import Path
from typing import cast
from uuid import UUID

import domain_config as dc
import pytest
from domain_cli import Command, main
from domain_config.statements import Signer
from domain_health import Assessment, Policy, Record, Status, encode
from domain_notifications.event import Event, Kind, Severity
from domain_notifications.feed import Feed
from domain_records import Record as Envelope
from domain_records import Stream, publish

pytestmark = pytest.mark.usefixtures("signature_boundary")
TOOL = Path("/tools/synthetic")
OWNER = Path("/owner")
PUBLISHER = Path("/publisher")
LOCATION = dc.Location("https://storage.example", "example-health")
DESCRIPTOR = dc.Descriptor("example", 1, (("health", LOCATION),))
DIRECT = ["--domain", "example", "--minisign", str(TOOL)]
PUBLICATION = ["--trust", str(OWNER), "--minimum", "1"]
TRUST = [*DIRECT, *PUBLICATION]
SUBJECT = UUID(int=13)
POLICY = Policy(SUBJECT, "b" * 40, 90, 30, 5)


def execute(capsys: pytest.CaptureFixture[str], args: list[str]) -> dict[str, object]:
    main(["--require-version", "1", *args])
    receipt = capsys.readouterr()
    assert not receipt.err
    data = cast(dict[str, object], json.loads(receipt.out))
    assert data["version"] == 1
    return data


def rejected(
    capsys: pytest.CaptureFixture[str], args: list[str], error: str, code: int = 1
) -> None:
    with pytest.raises(SystemExit) as exc:
        main(args)
    output = capsys.readouterr()
    assert not output.out and exc.value.code == code
    assert json.loads(output.err) == {"version": 1, "error": error}


def test_installed_features_and_owner_dispatch(capsys: pytest.CaptureFixture[str]):
    data = execute(capsys, ["discover"])
    commands = cast(dict[str, dict[str, object]], data["commands"])
    assert set(commands) == {
        "discover",
        "config",
        "health",
        "monitor",
        "notification",
        "approvals",
        "archive",
    }
    assert all(c["requires_user"] is False for c in commands.values())
    calls: list[str] = []

    def run(args: argparse.Namespace) -> dict[str, object]:
        calls.append(args.command)
        return {"ok": True}

    owner = Command("Test local dispatch", lambda _: None, run, requires_user=True)
    with pytest.raises(ValueError):
        main(["discover"], additional={"config": owner})
    with pytest.raises(SystemExit):
        main(["--require-version", "2", "owner"], additional={"owner": owner})
    assert not calls
    assert json.loads(capsys.readouterr().err)["error"] == "unsupported_version"
    main(["--require-version", "1", "owner"], additional={"owner": owner})
    assert calls == ["owner"] and json.loads(capsys.readouterr().out) == {"ok": True, "version": 1}


@pytest.mark.parametrize(
    "args,code",
    [
        (["--require-version", "01", "discover"], "unsupported_version"),
        (["--require-version", "1", "--require-version", "1", "discover"], "unsupported_version"),
        (["--req", "1", "discover"], "invalid_request"),
        (["config", "verify", "--trust", "private-input"], "invalid_request"),
        (["health", *TRUST, "--entity", "private-input"], "invalid_request"),
        (["lease", "private-input"], "invalid_request"),
    ],
)
def test_errors_are_closed(args: list[str], code: str, capsys: pytest.CaptureFixture[str]):
    rejected(capsys, args, code, 2)


def test_user_initialization_refresh_and_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    download = tmp_path / "download"
    copy = tmp_path / "domain.toml"
    install = ["config", "install", *TRUST, "--output", str(copy), "--source", str(download)]
    check = ["config", "verify", *TRUST]
    verify = [*check, "--config", str(copy)]
    monkeypatch.setenv("DOMAIN_CONFIG", str(copy))
    rejected(capsys, check, "invalid_request", 2)
    rejected(capsys, verify, "config_unavailable")
    download.write_bytes(dc.sign(DESCRIPTOR, OWNER, TOOL))
    assert execute(capsys, install)["changed"] is True
    assert execute(capsys, install)["changed"] is False
    rejected(capsys, check, "invalid_request", 2)
    rejected(capsys, [*verify, "--config", str(download)], "invalid_request", 2)
    assert execute(capsys, verify)["generation"] == 1
    assert execute(capsys, verify)["systems"] == []
    advanced = replace(DESCRIPTOR, generation=2, systems=("system.example",))
    download.write_bytes(dc.sign(advanced, OWNER, TOOL))
    assert execute(capsys, install)["changed"] is True
    checkpoint = copy.read_bytes()
    for other in (
        dc.sign(DESCRIPTOR, OWNER, TOOL),
        dc.sign(advanced, PUBLISHER, TOOL),
        b"private-input",
        dc.sign(replace(advanced, systems=()), OWNER, TOOL),
    ):
        download.write_bytes(other)
        rejected(capsys, install, "config_refused")
        assert copy.read_bytes() == checkpoint
    assert execute(capsys, verify)["systems"] == ["system.example"]
    rejected(capsys, [*check[:-1], "3", "--config", str(copy)], "config_refused")
    # A valid alternate at the same generation cannot replace a pinned copy.
    # Independently selecting that signed file is a separate operation.
    assert execute(capsys, [*check, "--config", str(download)])["systems"] == []
    download.write_bytes(b"private-input")
    rejected(capsys, [*check, "--config", str(download)], "config_refused")
    rejected(capsys, [*check[:-1], "0", "--config", str(copy)], "invalid_request", 2)


class Destination:
    def __init__(self, path: Path):
        self.path = path

    def create(self, key: str, wire: bytes) -> None:
        self.path.write_bytes(wire)

    def read(self, key: str, limit: int) -> bytes:
        return self.path.read_bytes()[: limit + 1]


def report(
    path: Path, sample: Assessment | None, *, domain: str = "example", entity: UUID = SUBJECT
) -> None:
    channel = Stream(domain, entity.hex, "current", "health")
    item = Envelope(1, 100, 700, encode(Record(POLICY, sample)))
    publish(Destination(path), channel, item, Signer(PUBLISHER, TOOL), now=100, lifetime=600)


def options(root: Path) -> list[str]:
    return [
        "health",
        *DIRECT,
        "--entity",
        str(SUBJECT),
        "--publisher",
        str(PUBLISHER),
        "--record",
        str(root / "record"),
        "--lifetime",
        "600",
    ]


def test_unavailable_pending_failed_stale_and_expired_are_distinct(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    args = options(tmp_path)
    path = tmp_path / "record"
    clock = 100
    monkeypatch.setattr("domain_cli.health.time", lambda: clock)
    rejected(capsys, args, "storage_unavailable")
    report(path, None)
    assert execute(capsys, args)["status"] == "unknown"
    report(path, Assessment(100, Status.UNHEALTHY, "probe-failed"))
    result = execute(capsys, args)
    assert result["status"] == "unhealthy" and result["summary"] == "probe-failed"
    rejected(capsys, [*args, "--after", "1"], "record_refused")
    clock = 136
    assert execute(capsys, args)["status"] == "stale"
    clock = 700
    rejected(capsys, args, "record_refused")


def test_reader_rejects_substitution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    args = options(tmp_path)
    path = tmp_path / "record"
    monkeypatch.setattr("domain_cli.health.time", lambda: 101)
    report(path, None, domain="other")
    rejected(capsys, args, "record_refused")
    report(path, None, entity=UUID(int=14))
    rejected(capsys, args, "record_refused")
    report(path, None)
    rejected(capsys, [*args[:-1], "700"], "record_refused")
    rejected(capsys, [str(OWNER) if a == str(PUBLISHER) else a for a in args], "record_refused")
    path.write_bytes(b"private-input")
    rejected(capsys, args, "record_refused")


def test_publication_is_optional_and_never_implicit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    monkeypatch.setattr("domain_cli.health.time", lambda: 101)
    monkeypatch.setenv("HOME", str(tmp_path))
    ambient = tmp_path / ".config/domain/domain.toml"
    ambient.parent.mkdir(parents=True)
    ambient.write_bytes(b"invalid")
    monkeypatch.setenv("DOMAIN_CONFIG", str(ambient))
    report(tmp_path / "record", None)
    args = options(tmp_path)
    assert execute(capsys, args)["status"] == "unknown"
    config = ["--config", str(ambient)]
    for extra in (
        PUBLICATION,
        config,
        ["--lab"],
        ["--minimum", "1"],
        ["--trust", str(OWNER)],
        [*config, "--trust", str(OWNER)],
        [*config, "--minimum", "1"],
        ["--publisher", str(OWNER)],
        ["--domain", "other"],
        ["--minisign", str(TOOL)],
    ):
        rejected(capsys, [*args, *extra], "invalid_request", 2)
    selected = [*args, *config, *PUBLICATION]
    rejected(capsys, selected, "config_refused")
    ambient.unlink()
    rejected(capsys, selected, "config_unavailable")
    ambient.write_bytes(dc.sign(replace(DESCRIPTOR, locations=()), OWNER, TOOL))
    rejected(capsys, selected, "service_unconfigured")
    ambient.write_bytes(dc.sign(DESCRIPTOR, PUBLISHER, TOOL))
    rejected(capsys, selected, "config_refused")
    ambient.write_bytes(dc.sign(DESCRIPTOR, OWNER, TOOL))
    assert execute(capsys, selected)["status"] == "unknown"
    rejected(capsys, [*selected[:-1], "2"], "config_refused")
    rejected(
        capsys, [str(OWNER) if a == str(PUBLISHER) else a for a in selected], "record_refused"
    )


def test_direct_notification_pins_the_publisher_stream_and_audience(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    path = tmp_path / "notice"
    issuer, audience = UUID(int=2), UUID(int=3)
    event = Event(UUID(int=1), issuer, SUBJECT, audience, Kind.STALE, Severity.WARNING, 100, 200)
    Feed("example", issuer, audience).publish(
        Destination(path), event, Signer(PUBLISHER, TOOL), sequence=1, now=100
    )
    args = [
        "notification",
        *DIRECT,
        "--issuer",
        str(issuer),
        "--audience",
        str(audience),
        "--subject",
        str(SUBJECT),
        "--publisher",
        str(PUBLISHER),
        "--sequence",
        "1",
        "--record",
        str(path),
    ]
    monkeypatch.setattr("domain_cli.notification.time", lambda: 101)
    assert execute(capsys, args)["id"] == str(event.identifier)
    for original, other in [
        ("example", "other"),
        (str(PUBLISHER), str(OWNER)),
        (str(audience), str(issuer)),
        (str(issuer), str(audience)),
        (str(SUBJECT), str(issuer)),
    ]:
        rejected(capsys, [other if a == original else a for a in args], "record_refused")
    rejected(capsys, [*args, "--after", "1"], "record_refused")
    monkeypatch.setattr("domain_cli.notification.time", lambda: 200)
    rejected(capsys, args, "record_refused")


def test_archive_input_errors(capsys: pytest.CaptureFixture[str]):
    options = [
        "--record",
        "/absent/record",
        "--source",
        "/absent/archive",
        "--identity",
        "/absent/key",
    ]
    rejected(capsys, ["archive", "verify", *options], "archive_refused")
    rejected(capsys, ["archive", "verify", *options, "--record", "/other"], "invalid_request", 2)
    rejected(capsys, ["archive", "verify", *options, "--output", "/other"], "invalid_request", 2)
    rejected(capsys, ["archive", "extract", *options], "invalid_request", 2)
    rejected(
        capsys,
        ["archive", "extract", *options, "--output", "/other", "--age", "/one", "--age", "/two"],
        "invalid_request",
        2,
    )
