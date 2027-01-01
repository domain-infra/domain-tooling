"""Exercise a pre-provisioned, disposable loopback S3 repository in isolated accounts."""

import hashlib
import os
import secrets
import sys
from collections.abc import Callable
from dataclasses import replace
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory

from domain_config import Invalid, Location
from domain_recovery.restic import Repository
from domain_recovery.snapshots import Catalog


def refused(action: Callable[[], object]) -> None:
    try:
        action()
    except Invalid:
        return
    raise AssertionError


def create(repo: Repository, root: Path) -> None:
    assert not repo.snapshots().snapshots
    with TemporaryDirectory(dir=root) as private:
        source = Path(private)
        nested = source / "state"
        nested.mkdir()
        for index in (1, 2):
            marker = secrets.token_bytes(16384)
            (nested / "marker").write_bytes(marker)
            (source / "generation").write_text(str(index))
            selected, current = repo.backup(source, str(index) * 40)
            assert selected == current.select() and len(current.snapshots) == index
            (root / f"catalog-{index}").write_bytes(current.encode())
            (root / f"digest-{index}").write_bytes(hashlib.sha256(marker).digest())
    assert not source.exists()
    print("snapshots-created")


def recover(repo: Repository, root: Path, approved: Catalog) -> None:
    assert repo.snapshots() == approved
    stale = Catalog.parse((root / "catalog-1").read_bytes())
    assert stale.snapshots == approved.snapshots[:1] and len(approved.snapshots) == 2
    target = root / "rejected"
    refused(lambda: repo.restore(stale, target))
    assert not target.exists()
    print("stale-held")
    with TemporaryDirectory(dir=root) as private:
        wrong = Path(private) / "wrong"
        wrong.write_text(secrets.token_hex(32))
        refused(lambda: replace(repo, password=wrong).restore(approved, target))
    assert not target.exists()
    print("wrong-key-held")
    for index, identifier in enumerate((stale.select().identifier, None), start=1):
        destination = root / f"generation-{index}"
        selected = repo.restore(approved, destination, identifier)
        assert selected == approved.snapshots[index - 1] and selected.revision == str(index) * 40
        refused(lambda destination=destination: repo.restore(approved, destination))
        assert (destination / "generation").read_text() == str(index)
        marker = destination / "state" / "marker"
        assert marker.stat().st_mode & 0o777 == 0o600
        assert (
            hashlib.sha256(marker.read_bytes()).digest() == (root / f"digest-{index}").read_bytes()
        )
    print("restored-selected")
    print("restored-latest")


def main(phase: str) -> None:
    assert sys.flags.isolated and __debug__ and sys.version_info >= (3, 12)
    assert find_spec("domain_devtools") is None
    os.umask(0o077)
    root = Path.home()
    repo = Repository(
        "example",
        "1" * 32,
        Location("http://127.0.0.1:19101", "fixture-snapshots"),
        Path("/opt/snapshot/restic"),
        root / "grant",
        root / "password",
        root / "scratch",
        timeout=45,
        lab=True,
    )
    if phase == "create":
        create(repo, root)
    else:
        approved = Catalog.parse((root / "catalog-2").read_bytes())
        if phase == "recover":
            recover(repo, root, approved)
        else:
            assert phase in ("revoked", "tamper", "unavailable")
            if phase == "tamper":
                assert repo.snapshots() == approved
            target = root / "rejected"
            prior = set(root.iterdir())
            refused(lambda: repo.restore(approved, target))
            assert not target.exists() and set(root.iterdir()) == prior
            print(phase + "-held")
    assert not any(repo.scratch.iterdir())


if __name__ == "__main__":
    main(sys.argv[1])
