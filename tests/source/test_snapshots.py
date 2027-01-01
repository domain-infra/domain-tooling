"""Snapshot selection, custody, and unpublished restore failures."""

import json
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import pytest
from domain_config import Invalid, Location
from domain_recovery.process import execute
from domain_recovery.restic import Repository, secret
from domain_recovery.snapshots import Catalog, Snapshot, catalog, timestamp

SUBJECT = "1" * 32
FIRST = Snapshot("2" * 64, "2026-12-01T12:00:00.000000000Z", "3" * 40, "4" * 64)
SECOND = Snapshot("5" * 64, "2026-12-01T12:00:00.000000001Z", "6" * 40, "7" * 64)
FULL = Catalog("example", SUBJECT, (FIRST, SECOND))
PRIOR = Catalog("example", SUBJECT, (FIRST,))
RESPONSE = {
    "hostname": SUBJECT,
    "tags": ["domain-example", "revision-" + FIRST.revision],
    "id": FIRST.identifier,
    "time": "2026-12-01T12:00:00Z",
    "tree": FIRST.tree,
}


def test_nanosecond_order_exact_version_and_portable_encoding():
    wire = json.dumps([RESPONSE]).encode()
    assert catalog("example", SUBJECT, wire) == PRIOR
    assert FULL.select() == SECOND
    assert FULL.select(FIRST.identifier) == FIRST
    assert Catalog.parse(FULL.encode()) == FULL
    with pytest.raises(Invalid):
        FULL.select(FIRST.identifier[:8])
    with pytest.raises(Invalid):
        Catalog.parse(FULL.encode() + b"\n")
    with pytest.raises(Invalid):
        replace(FULL, snapshots=(SECOND, FIRST))
    with pytest.raises(Invalid):
        replace(FULL, snapshots=(FIRST, FIRST))
    with pytest.raises(Invalid):
        replace(FULL, snapshots=(FIRST, replace(SECOND, created=FIRST.created))).select()
    with pytest.raises(Invalid):
        replace(FULL, snapshots=()).select()


@pytest.mark.parametrize(
    "fields",
    [
        {"hostname": "another"},
        {"tags": []},
        {"tags": ["domain-example"] * 2},
        {"tags": ["domain-other", "revision-" + FIRST.revision]},
        {"tags": ["domain-example", "revision-main"]},
        {"tree": "NULL"},
        {"id": "latest"},
        {"time": "2026-02-29T00:00:00Z"},
        {"time": "2020-01-01T00:00:00+01:00"},
    ],
)
def test_foreign_or_ambiguous_snapshots_block_listing(fields: dict[str, object]):
    with pytest.raises(Invalid):
        catalog("example", SUBJECT, json.dumps([{**RESPONSE, **fields}]).encode())


def test_utc_fraction_preserves_subsecond_order():
    assert timestamp("2026-12-01T12:00:00.000000001Z") == SECOND.created
    assert timestamp("2026-12-01T12:00:00.1Z") > SECOND.created


@pytest.fixture
def repository(tmp_path: Path) -> Repository:
    tmp_path.chmod(0o700)
    return Repository(
        "example",
        SUBJECT,
        Location("https://store.example", "private"),
        Path("/bin/restic"),
        tmp_path / "access",
        tmp_path / "password",
        tmp_path / "scratch",
        30,
    )


def test_restore_requires_an_exact_approved_catalog_and_empty_target(
    tmp_path: Path, repository: Repository
):
    target = tmp_path / "stage"
    with (
        patch.object(Repository, "snapshots", return_value=FULL),
        patch.object(Repository, "_run") as run,
    ):
        for bad in (PRIOR, replace(FULL, subject="a" * 32), replace(FULL, domain="foreign")):
            with pytest.raises(Invalid):
                repository.restore(bad, target)
        target.symlink_to(tmp_path / "missing")
        with pytest.raises(Invalid):
            repository.restore(FULL, target)
        run.assert_not_called()


@pytest.mark.parametrize("failure", ["read", "drift", "race"])
def test_partial_or_conflicted_restore_cannot_replace_any_destination(
    tmp_path: Path, repository: Repository, failure: str
):
    target = tmp_path / "stage"

    def interrupted(*args: str) -> bytes:
        assert args[:3] == ("restore", FIRST.identifier, "--target")
        assert args[4:] == ("--verify", "--overwrite", "never")
        (Path(args[3]) / "partial").write_bytes(b"sample")
        if failure == "read":
            raise Invalid("Restore refused")
        if failure == "race":
            target.write_bytes(b"prior")
        return b""

    with (
        patch.object(
            Repository, "snapshots", side_effect=[FULL, PRIOR if failure == "drift" else FULL]
        ),
        patch.object(Repository, "_run", side_effect=interrupted),
        pytest.raises((Invalid, FileExistsError)),
    ):
        repository.restore(FULL, target, FIRST.identifier)
    if failure == "race":
        assert target.read_bytes() == b"prior"
    else:
        assert not target.exists()
    assert not list(tmp_path.rglob("partial"))


def test_no_credential_or_scratch_tree_backup(tmp_path: Path, repository: Repository):
    with patch.object(Repository, "_run") as run:
        with pytest.raises(Invalid):
            repository.backup(tmp_path, FIRST.revision)
        run.assert_not_called()


def test_endpoint_transport_and_file_custody(tmp_path: Path, repository: Repository):
    assert repository.address() == f"s3:https://store.example/private/example/{SUBJECT}"
    for bad in ("http://store.example", "http://127.0.0.1:9000", "https://a@store.example"):
        with pytest.raises(Invalid):
            replace(repository, location=Location(bad, "private")).address()
    assert replace(
        repository, location=Location("http://127.0.0.1:9000", "private"), lab=True
    ).address()
    key = tmp_path / "key"
    key.write_bytes(b"fixture")
    key.chmod(0o600)
    assert secret(key) == "fixture"
    key.chmod(0o644)
    with pytest.raises(Invalid):
        secret(key)
    key.chmod(0o600)
    (tmp_path / "alias").hardlink_to(key)
    with pytest.raises(Invalid):
        secret(key)


def test_tool_failure_never_includes_diagnostics_or_partial_success(tmp_path: Path):
    with pytest.raises(Invalid) as result:
        execute(["/bin/sh", "-c", "echo private >&2; echo incomplete; exit 3"], {}, tmp_path, 4)
    assert "private" not in str(result.value) and "incomplete" not in str(result.value)
    with patch("domain_recovery.process.MAX_OUTPUT", 3), pytest.raises(Invalid):
        execute(["/usr/bin/printf", "oversized"], {}, tmp_path, 4)
    with pytest.raises(Invalid):
        execute(["/bin/sleep", "2"], {}, tmp_path, 0)
