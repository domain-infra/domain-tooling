import shutil
from pathlib import Path

import pytest
from domain_devtools.repository import check_repository

ROOT = Path(__file__).resolve().parents[2]


def test_own_checkout():
    check_repository(ROOT, "library")


@pytest.fixture
def fixture(tmp_path: Path) -> Path:
    for name in (
        "README.md",
        "AGENTS.md",
        ".python-version",
        "mise.toml",
        "mise.lock",
        "pyproject.toml",
        "uv.lock",
    ):
        shutil.copy(ROOT / name, tmp_path / name)
    for task in ("setup", "format", "lint", "typecheck", "ci", "test/source"):
        target = tmp_path / "mise-tasks" / task
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / "mise-tasks" / task, target)
    for name in ("source", "preflight", "live"):
        (tmp_path / "tests" / name).mkdir(parents=True)
    return tmp_path


def test_only_libraries_can_omit_deployment(fixture: Path):
    check_repository(fixture, "library")
    for role in ("app", "host", "domain"):
        with pytest.raises(AssertionError, match="preflight"):
            check_repository(fixture, role)


def test_app_specific_operations_and_host_bootstrap(fixture: Path):
    tasks = fixture / "mise-tasks"
    for name in ("test/preflight", "test/live", "deploy"):
        shutil.copy(tasks / "setup", tasks / name)
    check_repository(fixture, "app")
    with pytest.raises(AssertionError, match="snapshots"):
        check_repository(fixture, "app", operations=("snapshots",))
    shutil.copy(tasks / "setup", tasks / "snapshots")
    check_repository(fixture, "app", operations=("snapshots",))
    with pytest.raises(AssertionError, match="bootstrap"):
        check_repository(fixture, "host")
    shutil.copy(tasks / "setup", tasks / "bootstrap")
    check_repository(fixture, "host")
    with pytest.raises(AssertionError, match="Bootstrap"):
        check_repository(fixture, "app")


def test_all_shipped_tasks_need_documentation(fixture: Path):
    extra = fixture / "mise-tasks" / "publish"
    extra.write_text("#!/bin/sh\ntrue\n")
    extra.chmod(0o755)
    with pytest.raises(AssertionError, match="description for publish"):
        check_repository(fixture, "library")


@pytest.mark.parametrize("mode", ["missing", "description", "executable"])
def test_source_task_contract(fixture: Path, mode: str) -> None:
    task = fixture / "mise-tasks/lint"
    if mode == "missing":
        task.unlink()
    elif mode == "description":
        task.write_text("#!/bin/sh\ntrue\n")
    else:
        task.chmod(0o600)
    with pytest.raises(AssertionError, match="lint"):
        check_repository(fixture, "app")


def test_strict_type_checking_is_required(fixture: Path) -> None:
    project = fixture / "pyproject.toml"
    project.write_text(project.read_text().replace('"strict"', '"basic"'))
    with pytest.raises(AssertionError, match="strict Pyright"):
        check_repository(fixture, "library")


def test_domain_contract_is_distinct_from_host_and_app(fixture: Path):
    tasks = fixture / "mise-tasks"
    names = (
        "bootstrap",
        "test/preflight",
        "test/live",
        "deploy",
        "enroll/default",
        "enroll/approve",
        "enroll/revoke",
        "enroll/rotate",
        "recover/default",
        "archive/default",
        "archive/verify",
        "retire/default",
    )
    for name in names:
        path = tasks / name
        path.parent.mkdir(exist_ok=True)
        shutil.copy(tasks / "setup", path)
    check_repository(fixture, "domain")
    (tasks / "recover/default").unlink()
    with pytest.raises(AssertionError, match="recover"):
        check_repository(fixture, "domain")
    shutil.copy(tasks / "setup", tasks / "recover/default")
    (tasks / "enroll/revoke").unlink()
    with pytest.raises(AssertionError, match="revoke"):
        check_repository(fixture, "domain")
    with pytest.raises(AssertionError, match="Bootstrap"):
        check_repository(fixture, "app")
