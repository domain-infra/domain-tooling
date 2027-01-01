"""Independent wheel exercise with generated trust and disposable private fixtures."""

import argparse
import hashlib
import os
import subprocess
import sys
from collections.abc import Callable
from dataclasses import replace
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory

import domain_recovery
from domain_config import Invalid
from domain_config.enrollment import Access, Binding, apply, approve
from domain_config.statements import Signer, Verifier, check
from domain_recovery import Artifact, Channel, Deployment, Retired, inspect_inventory, reconstruct
from domain_recovery.repository import checkout, git, preserve, revision


def run(*args: Path | str) -> bytes:
    return subprocess.run(
        args,
        check=True,
        capture_output=True,
        timeout=20,
        stdin=subprocess.DEVNULL,
        env={"PATH": "/usr/bin"},
    ).stdout


def reject(action: Callable[[], object]) -> None:
    try:
        action()
    except Invalid:
        return
    raise AssertionError


class Reader:
    def __init__(self, root: Path):
        self.root = root

    def path(self, key: str) -> Path:
        return self.root / hashlib.sha256(key.encode()).hexdigest()

    def read(self, key: str, limit: int) -> bytes:
        with self.path(key).open("rb") as source:
            return source.read(limit + 1)


class Writer(Reader):
    """Serialized fixture. The installed reader has no write interface."""

    def create(self, key: str, wire: bytes) -> None:
        with self.path(key).open("xb") as file:
            file.write(wire)

    def replace(self, key: str, expected: bytes, wire: bytes) -> None:
        check(self.read(key, len(expected)) == expected)
        self.path(key).write_bytes(wire)


def exercise(folder: Path, age: Path, keygen: Path, minisign: Path) -> None:
    check(
        sys.flags.isolated == 1
        and Path(domain_recovery.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
    )
    for name in ("domain_devtools", "domain_system", "domain_cli", "botocore"):
        check(find_spec(name) is None)

    def pair(name: str) -> tuple[Signer, Verifier]:
        secret = folder / (name + ".key")
        public = folder / (name + ".pub")
        run(minisign, "-G", "-W", "-s", secret, "-p", public)
        return Signer(secret, minisign), Verifier(public, minisign)

    identity = folder / "identity"
    other = folder / "other"
    for key in (identity, other):
        run(keygen, "-o", key)
    recipient = run(keygen, "-y", identity).decode("ascii").strip()
    host, app = "f" * 32, "1" * 32
    hs, hv = pair(host)
    sign, verify = pair(app)
    access = Access(1, os.urandom(48))
    binding = Binding("example", app, recipient, ("recovery.publish",))
    request = binding.request(sign, 100)
    grant = approve(binding, request, verify, hs, age, access, 101)
    check(apply(binding, request, verify, hv, age, identity, grant, after=0, now=102) == access)
    print("Verified isolated enrollment")

    root = folder / "records"
    root.mkdir(mode=0o700)
    writer = Writer(root)
    reader = Reader(root)
    channels = {host: Channel("example", host, hv, 300), app: Channel("example", app, verify, 300)}
    source = folder / "artifact"
    data = os.urandom(2048)
    source.write_bytes(data)
    ref = Artifact("preserved", "host/bundle", len(data), hashlib.sha256(data).hexdigest())
    machine = Deployment("host", "1" * 40, ref)
    bundle = folder / "source.bundle"
    with TemporaryDirectory(dir=folder) as tmp:
        repo = Path(tmp)
        git(repo, "init", "--quiet", "--initial-branch=main")
        (repo / "marker").write_bytes(data)
        git(repo, "add", "marker")
        git(
            repo,
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "deployed",
        )
        commit = revision(repo)
        digest = preserve(repo, bundle, commit, limit=2**20)
    release = Artifact("preserved", "app/source", bundle.stat().st_size, digest)
    service = Deployment("app", commit, release, (host,), access=access.credential)
    channels[host].publish(writer, hs, age, recipient, machine, previous=0, now=103)
    publication = channels[app]
    pin = publication.publish(writer, sign, age, recipient, service, previous=0, now=103)
    publication.verify(reader, pin, now=104)
    check(access.credential not in reader.read(publication.stream.current(), 131072))
    reject(lambda: publication.retrieve(reader, age, other, now=105))
    candidate = inspect_inventory("example", channels, reader, age, identity, now=105)
    checkpoint = candidate.checkpoint()
    expected = ((host, machine), (app, service))
    restored = reconstruct(
        "example", channels, reader, age, identity, expected=checkpoint, now=106
    )
    check(restored.order() == expected)
    with source.open("rb") as stored:
        restored.order()[0][1].repository.verify(stored, limit=len(data))
    deployment = restored.order()[1][1]
    with bundle.open("rb") as stored:
        deployment.repository.verify(stored, limit=2**20)
    target = folder / "replacement"
    checkout(
        bundle,
        target,
        deployment.revision,
        digest=deployment.repository.sha256,
        limit=deployment.repository.size,
    )
    check(revision(target) == commit and (target / "marker").read_bytes() == data)
    print("Verified independent repository recovery")
    print("Verified private recovery order")

    changed = replace(service, access=os.urandom(48), snapshots=replace(ref, key="app/catalog"))
    publication.publish(writer, sign, age, recipient, changed, previous=1, now=107)
    reject(
        lambda: reconstruct(
            "example", channels, reader, age, identity, now=108, expected=checkpoint
        )
    )
    updated = inspect_inventory(
        "example", channels, reader, age, identity, prior=restored, now=108
    )
    check(updated.order()[-1] == (app, changed))
    publication.publish(writer, sign, age, recipient, Retired(), previous=2, now=109)
    final = inspect_inventory("example", channels, reader, age, identity, prior=updated, now=110)
    check(final.order() == ((host, machine),))
    print("Verified retirement and superseded selection")


def main() -> None:
    parser = argparse.ArgumentParser(allow_abbrev=False)
    for name in ("age", "keygen", "minisign"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        os.umask(0o077)
        with TemporaryDirectory() as folder:
            exercise(Path(folder), args.age, args.keygen, args.minisign)
    except Exception:
        raise SystemExit("Installed recovery qualification refused") from None


if __name__ == "__main__":
    main()
