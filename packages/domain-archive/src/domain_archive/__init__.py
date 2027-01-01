"""Create or independently verify an owner-selected, encrypted archival collection."""

import os
import subprocess
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import BinaryIO, cast

from .custody import Passphrase, passphrase_fd
from .format import pack, transfer, unpack
from .model import Description, Limits, Receipt, Refused, require
from .record import Record
from .source import READ, checked_file, descriptor, empty_target, private_directory, signature

__all__ = ["Description", "Limits", "Passphrase", "Receipt", "Record", "Refused", "Tools"]


@contextmanager
def process(
    command: list[str], source: int | BinaryIO, sink: int | BinaryIO, *, phrase: int | None = None
) -> Generator[subprocess.Popen[bytes], None, None]:
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    if phrase is not None:
        env.update(
            PATH=str(Path(command[0]).parent),
            AGE_PASSPHRASE_FD=str(phrase),
            AGE_PASSPHRASE_MAX_WORK_FACTOR="18",
        )
    with subprocess.Popen(
        command,
        stdin=source,
        stdout=sink,
        stderr=subprocess.DEVNULL,
        env=env,
        pass_fds=() if phrase is None else (phrase,),
        start_new_session=True,
    ) as child:
        try:
            yield child
            require(child.wait(timeout=60) == 0)
        finally:
            if child.poll() is None:
                child.kill()


@contextmanager
def cipher(
    age: Path,
    custody: Path | Passphrase,
    source: int | BinaryIO,
    sink: int | BinaryIO,
    *,
    encrypt: bool,
) -> Generator[subprocess.Popen[bytes], None, None]:
    mode = "-e" if encrypt else "-d"
    if isinstance(custody, Passphrase):
        plugin = age.with_name("age-plugin-batchpass")
        checked_file(plugin, private=False)
        require(os.access(plugin, os.X_OK))
        with (
            passphrase_fd(custody) as fd,
            process([str(age), mode, "-j", "batchpass"], source, sink, phrase=fd) as child,
        ):
            yield child
    else:
        checked_file(custody, private=not encrypt)
        with process(
            [str(age), mode, "-R" if encrypt else "-i", str(custody)], source, sink
        ) as child:
            yield child


def receipt(stream: BinaryIO) -> Receipt:
    stream.seek(0)
    size = os.fstat(stream.fileno()).st_size
    return Receipt(size, transfer(stream, None, size))


@dataclass(frozen=True, repr=False)
class Tools:
    """The administrator supplies verified executables and independent custody paths."""

    age: Path
    zstd: Path
    limits: Limits = field(default_factory=Limits)

    def __post_init__(self) -> None:
        try:
            for tool in (self.age, self.zstd):
                checked_file(tool, private=False)
                require(os.access(tool, os.X_OK))
        except Exception:
            raise Refused("Archive tools unavailable") from None

    def create(
        self, source: Path, output: Path, info: Description, *, recipients: Path | Passphrase
    ) -> Receipt:
        """Never overwrite an existing artifact. Keep identity material outside the source."""
        try:
            empty_target(output)
            private_directory(source)
            key = recipients.path if isinstance(recipients, Passphrase) else recipients
            require(not output.is_relative_to(source) and not key.is_relative_to(source))
            with TemporaryDirectory(dir=output.parent) as directory:
                work = Path(directory)
                sealed = work / "collection"
                with sealed.open("x+b") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    compress = [str(self.zstd), "-q", "-T1", "-c"]
                    with process(compress, subprocess.PIPE, subprocess.PIPE) as compressor:
                        if compressor.stdin is None or compressor.stdout is None:
                            raise ValueError
                        with cipher(
                            self.age,
                            recipients,
                            cast(BinaryIO, compressor.stdout),
                            stream,
                            encrypt=True,
                        ):
                            compressor.stdout.close()
                            with compressor.stdin as pipe:
                                pack(source, info, self.limits, work, cast(BinaryIO, pipe))
                    os.fsync(stream.fileno())
                    result = receipt(stream)
                os.link(sealed, output)
            with descriptor(str(output.parent), READ | os.O_DIRECTORY) as fd:
                os.fsync(fd)
            return result
        except Exception:
            raise Refused("Archive creation refused") from None

    def verify(
        self,
        archive: Path,
        expected: Receipt,
        *,
        identity: Path | Passphrase,
        description: Description | None = None,
    ) -> Description:
        """Check the encrypted receipt, decryption, entire inventory and all payload bytes."""
        return self._read(archive, expected, identity, None, description)

    def extract(
        self,
        archive: Path,
        expected: Receipt,
        destination: Path,
        *,
        identity: Path | Passphrase,
        description: Description | None = None,
    ) -> Description:
        """Publish the selected contents under a new directory only after verification."""
        return self._read(archive, expected, identity, destination, description)

    def _read(
        self,
        archive: Path,
        expected: Receipt,
        identity: Path | Passphrase,
        destination: Path | None,
        description: Description | None,
    ) -> Description:
        try:
            start = checked_file(archive, private=True)
            require(start.st_size == expected.size)
            parent = archive.parent if destination is None else destination.parent
            private_directory(parent)
            if destination is not None:
                empty_target(destination)
            with TemporaryDirectory(dir=parent) as directory:
                work = Path(directory)
                tree = None if destination is None else work / "payload"
                if tree is not None:
                    tree.mkdir(mode=0o700)
                with (
                    descriptor(str(archive), READ) as fd,
                    os.fdopen(fd, "rb", closefd=False) as stream,
                ):
                    require(
                        signature(os.fstat(fd)) == signature(start) and receipt(stream) == expected
                    )
                    stream.seek(0)
                    decompress = [str(self.zstd), "-q", "-d", "-c", "--memory=128MB"]
                    with cipher(
                        self.age, identity, stream, subprocess.PIPE, encrypt=False
                    ) as decoder:
                        if decoder.stdout is None:
                            raise ValueError
                        with process(
                            decompress, cast(BinaryIO, decoder.stdout), subprocess.PIPE
                        ) as reader:
                            decoder.stdout.close()
                            if reader.stdout is None:
                                raise ValueError
                            info = unpack(
                                cast(BinaryIO, reader.stdout), self.limits, work, tree, description
                            )
                    require(signature(os.fstat(fd)) == signature(start))
                if destination is not None and tree is not None:
                    destination.mkdir(mode=0o700)
                    try:
                        tree.rename(destination)
                    except OSError:
                        destination.rmdir()
                        raise
                return info
        except Exception:
            raise Refused("Archive verification refused") from None
