"""Run an owner-provisioned restic against one independently supplied S3 repository."""

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from tempfile import TemporaryDirectory

from domain_config import Location, table, text
from domain_config.statements import check

from .process import execute
from .snapshots import MAX_SNAPSHOTS, REVISION, Catalog, Snapshot, catalog, document


def private_folder(path: Path) -> None:
    check(path.is_absolute() and path.resolve(strict=True) == path)
    info = path.lstat()
    check(info.st_uid == os.geteuid() and info.st_mode == stat.S_IFDIR | 0o700)


def secret(path: Path) -> str:
    private_folder(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        check(
            info.st_uid == os.geteuid()
            and info.st_mode == stat.S_IFREG | 0o600
            and info.st_nlink == 1
            and 0 < info.st_size <= 4096
        )
        wire = os.read(fd, 4097)
        check(len(wire) == info.st_size)
        value = wire.removesuffix(b"\n")
        check(bool(value) and all(33 <= b <= 126 for b in value))
        return value.decode("ascii")
    finally:
        os.close(fd)


@dataclass(frozen=True, repr=False)
class Repository:
    """The owner selects the scope, target, custody and maximum operation time."""

    domain: str
    subject: str
    location: Location
    restic: Path
    credentials: Path = field(repr=False)
    password: Path = field(repr=False)
    scratch: Path
    timeout: int
    lab: bool = False

    def address(self) -> str:
        Catalog(self.domain, self.subject, ())
        self.location.check(self.lab)
        check(self.location.recipient is None)
        return f"s3:{self.location.endpoint}/{self.location.bucket}/{self.domain}/{self.subject}"

    def _run(self, *args: str, source: Path | None = None) -> bytes:
        check(self.restic.is_absolute() and self.restic.resolve(strict=True) == self.restic)
        check(type(self.timeout) is int and 0 < self.timeout <= 86400)
        private_folder(self.scratch)
        check(len(secret(self.password)) >= 32)
        with TemporaryDirectory(dir=self.scratch) as temp:
            environment = {
                "PATH": "/usr/bin:/bin",
                "HOME": temp,
                "TMPDIR": temp,
                "TZ": "UTC",
                "RESTIC_REPOSITORY": self.address(),
                "RESTIC_PASSWORD_FILE": str(self.password),
                "AWS_ACCESS_KEY_ID": secret(self.credentials / "access-key"),
                "AWS_SECRET_ACCESS_KEY": secret(self.credentials / "secret-key"),
                "AWS_EC2_METADATA_DISABLED": "true",
            }
            command = [
                str(self.restic),
                "--no-cache",
                "--json",
                "--quiet",
                "-o",
                "s3.bucket-lookup=path",
                "-o",
                "s3.retries=1",
                *args,
            ]
            return execute(command, environment, source or Path(temp), self.timeout)

    def snapshots(self) -> Catalog:
        return catalog(self.domain, self.subject, self._run("snapshots"))

    def _separate(self, path: Path) -> None:
        for item in (self.password, self.credentials, self.scratch, self.restic):
            check(not item.is_relative_to(path) and not path.is_relative_to(item))

    def backup(self, source: Path, revision: str) -> tuple[Snapshot, Catalog]:
        """Use only a private, fenced owner export. Never initialize storage here."""
        private_folder(source)
        self._separate(source)
        check(any(source.iterdir()))
        check(REVISION.fullmatch(text(revision)) is not None)
        before = self.snapshots()
        check(len(before.snapshots) < MAX_SNAPSHOTS)
        result = table(
            document(
                self._run(
                    "backup",
                    "--host",
                    self.subject,
                    "--tag",
                    "domain-" + self.domain,
                    "--tag",
                    "revision-" + revision,
                    ".",
                    source=source,
                )
            )
        )
        check(result.get("message_type") == "summary")
        after = self.snapshots()
        selected = after.select(text(result.get("snapshot_id")))
        check(selected.revision == revision and after.snapshots == (*before.snapshots, selected))
        check(after.select() == selected)
        return selected, after

    def restore(
        self, approved: Catalog, destination: Path, identifier: str | None = None
    ) -> Snapshot:
        """Materialize a verified selection into a fresh private location. Never activate it."""
        selected = approved.select(identifier)
        check((approved.domain, approved.subject) == (self.domain, self.subject))
        private_folder(destination.parent)
        check(destination.name not in ("", ".", "..") and not os.path.lexists(destination))
        self._separate(destination)
        check(self.snapshots() == approved)
        with TemporaryDirectory(dir=destination.parent) as temp:
            stage = Path(temp) / "contents"
            stage.mkdir(mode=0o700)
            self._run(
                "restore",
                selected.identifier,
                "--target",
                str(stage),
                "--verify",
                "--overwrite",
                "never",
            )
            private_folder(stage)
            check(self.snapshots() == approved)
            destination.mkdir(mode=0o700)
            try:
                stage.rename(destination)
            except OSError:
                destination.rmdir()
                raise
        return selected
