"""Run committed administrative code from a trusted clone over standard OpenSSH."""

import json
import re
import shlex
import subprocess
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


def _git(root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "--no-replace-objects", "--literal-pathspecs", *args],
        cwd=root,
        capture_output=True,
    )
    if proc.returncode:
        raise ValueError("Cannot read committed source")
    return proc.stdout.decode("utf-8")


def repository_path(path: str) -> str:
    parsed = PurePosixPath(path)
    if (
        not parsed.parts
        or not path.isprintable()
        or parsed.is_absolute()
        or ".." in parsed.parts
        or str(parsed) != path
    ):
        raise ValueError("Expected a repository-relative path")
    return path


@dataclass(frozen=True)
class Revision:
    root: Path
    commit: str

    @classmethod
    def current(cls, root: Path = Path(".")) -> "Revision":
        root = root.resolve(strict=True)
        if _git(root, "rev-parse", "--show-prefix").strip():
            raise ValueError("Run from the repository root")
        commit = _git(root, "rev-parse", "--verify", "HEAD^{commit}").strip()
        if _git(root, "status", "--porcelain", "--untracked-files=normal"):
            raise RuntimeError("Commit or set aside pending changes before deployment")
        return cls(root, commit)

    def __post_init__(self) -> None:
        if not re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", self.commit):
            raise ValueError("Expected a full Git commit ID")

    def changes_since(self, base: "Revision") -> tuple[str, ...]:
        """Compare exact commits, preserving additions and removals across renames."""
        if self.root != base.root:
            raise ValueError("Expected one repository")
        for revision in (base, self):
            commit = _git(self.root, "rev-parse", "--verify", revision.commit + "^{commit}")
            if commit.strip() != revision.commit:
                raise ValueError("Expected an exact commit")
        changes = _git(
            self.root,
            "diff-tree",
            "-r",
            "-z",
            "--no-commit-id",
            "--name-only",
            "--no-relative",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            "--ignore-submodules=none",
            base.commit,
            self.commit,
            "--",
        )
        return tuple(repository_path(path) for path in changes.split("\0") if path)

    def files(self, first: str, *others: str) -> list[str]:
        paths = [repository_path(p) for p in (first, *others)]
        output = _git(self.root, "ls-tree", "-rz", self.commit, "--", *paths)
        names: list[str] = []
        for line in output.split("\0"):
            if line:
                mode, _, name = line.partition("\t")
                if not mode.startswith(("100644 blob ", "100755 blob ")):
                    raise ValueError("Only regular files may be deployed")
                names.append(repository_path(name))
        return names

    def read(self, path: str) -> str:
        if self.files(path) != [path]:
            raise ValueError("Missing deployment source")
        return _git(self.root, "cat-file", "blob", f"{self.commit}:{path}")


@dataclass(frozen=True)
class Target:
    alias: str
    ssh_config: Path | None = None

    def ssh(self) -> list[str]:
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._@-]*", self.alias):
            raise ValueError("Use a configured SSH alias")
        args = [
            "ssh",
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "StrictHostKeyChecking=yes",
        ]
        if self.ssh_config is not None:
            args.extend(["-F", str(self.ssh_config)])
        return [*args, self.alias]

    def invoke(
        self,
        revision: Revision,
        script: str,
        payload: object,
        *,
        success: Collection[str],
        refusals: Mapping[str, str],
        timeout: int = 240,
    ) -> str:
        """Send JSON on stdin. Only caller-defined outcomes may cross the boundary."""
        source = revision.read(script)
        command = [*self.ssh(), "/usr/bin/python3 -IB -c " + shlex.quote(source)]
        body = json.dumps(payload, allow_nan=False).encode()
        reason = "transport or runtime"
        try:
            proc = subprocess.run(command, input=body, capture_output=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired):
            pass
        else:
            if proc.returncode == 0:
                for result in success:
                    if proc.stdout.strip() == result.encode():
                        return result
            else:
                for diagnostic, category in refusals.items():
                    if proc.stderr.strip() == diagnostic.encode():
                        reason = category
                        break
        raise RuntimeError(f"Administrative operation refused ({reason})")
