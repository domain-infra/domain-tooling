"""Reusable pytest assertions for the administrative interface."""

import os
import tomllib
from pathlib import Path
from typing import Literal

type Repository = Literal["domain", "app", "host", "library"]

SOURCE_TASKS = ("setup", "format", "lint", "typecheck", "ci", "test/source")
DEPLOYMENT_TASKS = ("test/preflight", "deploy", "test/live")
DOMAIN_TASKS = (
    "enroll",
    "enroll/approve",
    "enroll/rotate",
    "enroll/revoke",
    "recover",
    "archive",
    "archive/verify",
    "retire",
)


def check_task(root: Path, task: str) -> None:
    script = root / "mise-tasks" / task
    if script.is_dir():
        script = script / "default"
    assert script.is_file(), f"Missing task {task}"
    assert os.access(script, os.X_OK), f"Task {task} is not executable"
    lines = script.read_text().splitlines()
    assert lines and lines[0].startswith("#!"), f"Missing interpreter for {task}"
    assert any(
        line.startswith("#MISE description=") and line.split("=", 1)[1].strip(" '\"")
        for line in lines
    ), f"Missing task description for {task}"


def check_repository(root: Path, kind: Repository, *, operations: tuple[str, ...] = ()) -> None:
    """Validate required tasks for the role and additional owner operations."""
    assert kind in ("domain", "app", "host", "library"), "Unknown repository type"
    for name in (
        "README.md",
        "AGENTS.md",
        ".python-version",
        "mise.toml",
        "mise.lock",
        "pyproject.toml",
        "uv.lock",
    ):
        path = root / name
        assert path.is_file() and path.stat().st_size, f"Missing or empty {name}"
    for name in ("mise.toml", "mise.lock", "pyproject.toml", "uv.lock"):
        with (root / name).open("rb") as file:
            assert tomllib.load(file), f"Empty configuration in {name}"
    project = tomllib.loads((root / "pyproject.toml").read_text())
    assert project["tool"]["pyright"]["typeCheckingMode"] == "strict", "Require strict Pyright"
    assert (root / "tests/source").is_dir(), "Missing source tests"
    for task in SOURCE_TASKS:
        check_task(root, task)
    if kind not in ("host", "domain"):
        assert not (root / "mise-tasks/bootstrap").exists(), (
            "Bootstrap belongs to a domain or host"
        )
        assert not (root / "PRE_BOOTSTRAP.md").exists(), (
            "Bootstrap preparation belongs to a domain or host"
        )
    if kind != "library":
        for task in DEPLOYMENT_TASKS:
            check_task(root, task)
        for name in ("preflight", "live"):
            assert (root / "tests" / name).is_dir(), f"Missing {name} tests"
    if kind in ("domain", "host"):
        check_task(root, "bootstrap")
    if kind == "domain":
        for task in DOMAIN_TASKS:
            check_task(root, task)
    for task in operations:
        check_task(root, task)

    tasks = root / "mise-tasks"
    for script in tasks.rglob("*"):
        if script.is_file() and not script.name.startswith("."):
            check_task(root, script.relative_to(tasks).as_posix())
