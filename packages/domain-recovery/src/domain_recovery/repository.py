"""Preserve a deployed commit and materialize it without the original Git service."""

import os
import re
import stat
import tempfile
from pathlib import Path
from typing import BinaryIO

from domain_config import Invalid
from domain_config.statements import check, positive

from .model import HASH, digest_stream
from .process import execute
from .restic import private_folder

COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")


def git(root: Path, *args: str) -> str:
    """Run trusted administrative operations without ambient Git authority."""
    output = execute(
        [
            "/usr/bin/git",
            "--no-replace-objects",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            *args,
        ],
        {
            "PATH": "/usr/bin:/bin",
            "LC_ALL": "C",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_ALLOW_PROTOCOL": "file",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_NO_LAZY_FETCH": "1",
        },
        root,
        900,
    )
    try:
        return output.decode("utf-8").rstrip("\n")
    except UnicodeError:
        raise Invalid("Invalid repository output") from None


def revision(root: Path) -> str:
    """Require a clean, complete administrative checkout of a trusted repository."""
    check(
        root.resolve(strict=True) == root
        and Path(git(root, "rev-parse", "--show-toplevel")) == root
    )
    common = Path(git(root, "rev-parse", "--path-format=absolute", "--git-common-dir"))
    check(
        git(root, "rev-parse", "--is-shallow-repository") == "false"
        and not os.path.lexists(common / "objects/info/alternates")
        and not os.path.lexists(common / "info/grafts")
        and not any((common / "objects/pack").glob("*.promisor"))
        and not git(root, "for-each-ref", "--format=%(objectname)", "refs/replace")
    )
    commit = git(root, "rev-parse", "--verify", "HEAD^{commit}")
    check(COMMIT.fullmatch(commit) is not None)
    check(
        not git(
            root, "status", "--porcelain", "--untracked-files=normal", "--ignore-submodules=none"
        )
    )
    return commit


def _digest(path: Path, limit: int, copy: BinaryIO | None = None) -> str:
    private_folder(path.parent)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        check(
            info.st_mode == stat.S_IFREG | 0o600
            and info.st_nlink == 1
            and info.st_uid == os.geteuid()
            and positive(limit)
            and 0 < info.st_size <= limit
        )
        return digest_stream(source, info.st_size, copy)


def _restore(path: Path, target: Path, commit: str) -> None:
    """Validate against an empty object database so no implicit prerequisites can succeed."""
    target.mkdir(mode=0o700)
    algorithm = "sha1" if len(commit) == 40 else "sha256"
    git(target, "init", "--quiet", "--template=", "--object-format=" + algorithm)
    check(git(target, "bundle", "list-heads", str(path)) == commit + " HEAD")
    git(target, "bundle", "verify", "--quiet", str(path))
    git(
        target,
        "fetch",
        "--quiet",
        "--no-tags",
        "--no-write-fetch-head",
        "--no-recurse-submodules",
        str(path),
        "HEAD",
    )
    check(git(target, "cat-file", "-t", commit) == "commit")
    check(
        "160000" not in git(target, "ls-tree", "-r", "--format=%(objectmode)", commit).splitlines()
    )
    git(target, "fsck", "--full", "--strict", "--no-progress", commit)
    git(target, "checkout", "--quiet", "--detach", commit)
    check(
        revision(target) == commit
        and not git(target, "remote")
        and not git(target, "for-each-ref")
    )


def _new(path: Path) -> None:
    private_folder(path.parent)
    check(not os.path.lexists(path))


def preserve(root: Path, destination: Path, commit: str, *, limit: int) -> str:
    """Return the digest of a verified private HEAD bundle for subsequent protection."""
    _new(destination)
    check(positive(limit) and revision(root) == commit)
    check(not destination.is_relative_to(root))
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        work = Path(temp)
        path = work / "repository.bundle"
        git(root, "bundle", "create", str(path), "HEAD")
        digest = _digest(path, limit)
        _restore(path, work / "check", commit)
        check(revision(root) == commit and _digest(path, limit) == digest)
        os.link(path, destination)
    return digest


def checkout(path: Path, destination: Path, commit: str, *, digest: str, limit: int) -> None:
    """Restore a verified selection from private staging. Never reuse an existing clone."""
    _new(destination)
    check(COMMIT.fullmatch(commit) is not None and HASH.fullmatch(digest) is not None)
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        stage = Path(temp) / "repo"
        verified = Path(temp) / "selected.bundle"
        with verified.open("xb") as output:
            os.fchmod(output.fileno(), 0o600)
            check(_digest(path, limit, output) == digest)
        _restore(verified, stage, commit)
        destination.mkdir(mode=0o700)
        try:
            stage.rename(destination)
        except OSError:
            destination.rmdir()
            raise
