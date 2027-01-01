"""Synthetic checkouts and a fake SSH client. No connections or host account required."""

import os
import subprocess
from pathlib import Path

import pytest
from domain_devtools.administration import Revision, Target


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    def git(*args: str) -> None:
        subprocess.run(
            [
                "git",
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=a@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
                *args,
            ],
            cwd=tmp_path,
            check=True,
            capture_output=True,
        )

    git("init", "-q")
    (tmp_path / "tools").mkdir()
    (tmp_path / "tools/activate.py").write_text("print('ready')\n")
    (tmp_path / "link").symlink_to("tools/activate.py")
    git("add", "tools", "link")
    git("commit", "-qm", "fixture")
    return tmp_path


def test_read_exact_version_and_refuse_drift(repo: Path):
    revision = Revision.current(repo)
    assert revision.files("tools") == ["tools/activate.py"]
    (repo / "pending").write_text("draft")
    with pytest.raises(RuntimeError):
        Revision.current(repo)
    (repo / "pending").unlink()
    (repo / "tools/activate.py").write_text("changed")
    with pytest.raises(RuntimeError):
        Revision.current(repo)
    assert revision.read("tools/activate.py") == "print('ready')\n"
    with pytest.raises(ValueError):
        Revision.current(repo / "tools")
    with pytest.raises(ValueError):
        Revision(repo, "HEAD")


@pytest.mark.parametrize(
    "path",
    [
        "link",
        "/tmp/example",
        "../tools",
        "./tools/activate.py",
        "tools/",
        "missing",
        ":(glob)*",
        "",
    ],
)
def test_reject_indirection(repo: Path, path: str):
    with pytest.raises(ValueError):
        Revision.current(repo).read(path)


def test_config_and_alias():
    command = Target("app@server", Path("test config")).ssh()
    assert command[-3:] == ["-F", "test config", "app@server"]
    assert "StrictHostKeyChecking=yes" in command and "BatchMode=yes" in command
    for alias in ["-oProxyCommand=true", "a\nb", "", "x y", "remote;other"]:
        with pytest.raises(ValueError):
            Target(alias).ssh()


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        ("echo ready", "ready"),
        ("echo private;exit 0", "transport or runtime"),
        ("echo refused >&2;exit 1", "policy"),
        ("echo private >&2;exit 1", "transport or runtime"),
        ("echo ready;exit 1", "transport or runtime"),
        ("echo refused >&2;echo private >&2;exit 1", "transport or runtime"),
    ],
)
def test_ssh_keeps_payload_off_argv_and_reports_only_known_outcomes(
    repo: Path, monkeypatch: pytest.MonkeyPatch, result: str, expected: str
):
    revision = Revision.current(repo)
    ssh = repo / "ssh"
    ssh.write_text(
        """#!/bin/sh
case "$*" in *private*) exit 2;; esac
case "$*" in *"/usr/bin/python3 -IB -c "*) ;; *) exit 3;; esac
read -r data || test -n "$data" || exit 4
case "$data" in *private*) ;; *) exit 5;; esac
"""
        + result
        + "\n"
    )
    ssh.chmod(0o700)
    monkeypatch.setenv("PATH", str(repo) + os.pathsep + os.defpath)

    def run() -> str:
        return Target("fixture").invoke(
            revision,
            "tools/activate.py",
            {"input": "private"},
            success={"ready"},
            refusals={"refused": "policy"},
        )

    if expected == "ready":
        assert run() == expected
    else:
        with pytest.raises(RuntimeError) as failure:
            run()
        assert str(failure.value) == f"Administrative operation refused ({expected})"
