"""Exercise a downstream commit with wheels built from this Tooling checkout."""

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

WHEELS = Path(".local/tooling")


def read_lock(project: Path) -> list[dict[str, Any]]:
    with (project / "uv.lock").open("rb") as stream:
        return tomllib.load(stream)["package"]


def select(project: Path, builds: Path) -> dict[str, str]:
    """Replace only explicit Tooling pins in the disposable top-level project."""
    config = project / "pyproject.toml"
    text = config.read_text()
    selected: dict[str, str] = {}
    for package in read_lock(project):
        path = Path(package["source"].get("path", ""))
        if path.parent != WHEELS:
            continue
        name = package["name"]
        module = name.replace("-", "_")
        (wheel,) = builds.glob(f"{module}-*-py3-none-any.whl")
        version = wheel.name.split("-")[1]
        if text.count(path.as_posix()) != 1:
            raise ValueError(f"Expected one wheel path for {name}")
        text = text.replace(path.as_posix(), (WHEELS / wheel.name).as_posix())
        pin = re.escape(package["version"])
        # Keep library compatibility ranges intact. Only move exact release pins.
        text = re.sub(
            rf'("{re.escape(name)}(?:\[[^\]]+\])?==){pin}"',
            rf'\g<1>{version}"',
            text,
        )
        selected[name] = wheel.name
    if not selected:
        raise ValueError("No downstream Tooling dependencies")
    config.write_text(text)
    return selected


def verify(original: list[dict[str, Any]], project: Path, selected: dict[str, str]) -> None:
    """Reject drift in external packages or a lock that still selects old bytes."""
    current = read_lock(project)

    def registry(packages: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        return {p["name"]: p for p in packages if "registry" in p["source"]}

    if registry(current) != registry(original):
        raise ValueError("Compatibility resolution changed registry packages")
    for name, filename in selected.items():
        (entry,) = (p for p in current if p["name"] == name)
        path = WHEELS / filename
        digest = hashlib.sha256((project / path).read_bytes()).hexdigest()
        if entry["source"] != {"path": path.as_posix()} or entry["wheels"] != [
            {"filename": filename, "hash": "sha256:" + digest}
        ]:
            raise ValueError(f"Candidate was not selected for {name}")
        print(f"Verified {filename} {digest}", flush=True)


def check(consumer: Path) -> None:
    with TemporaryDirectory() as work:
        project = Path(work) / "consumer"
        subprocess.run(
            ["git", "clone", "--quiet", "--no-hardlinks", "--no-tags", "--", consumer, project],
            check=True,
        )
        subprocess.run(["git", "rev-parse", "HEAD"], cwd=project, check=True)
        original = read_lock(project)
        builds = Path(work) / "builds"
        subprocess.run(
            ["uv", "build", "--offline", "--wheel", "--all-packages", "--out-dir", builds],
            check=True,
        )
        selected = select(project, builds)
        (project / WHEELS).mkdir(parents=True)
        for filename in selected.values():
            shutil.copyfile(builds / filename, project / WHEELS / filename)
        # Refresh hashes even when a candidate changes bytes at the same version.
        upgrades = [arg for name in selected for arg in ("--upgrade-package", name)]
        subprocess.run(["uv", "lock", *upgrades], cwd=project, check=True)
        verify(original, project, selected)
        env = os.environ | {"MISE_TRUSTED_CONFIG_PATHS": str(project)}
        subprocess.run(["mise", "run", "ci"], env=env, cwd=project, check=True)
        verify(original, project, selected)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("consumer", type=Path, help="Trusted downstream checkout")
    check(parser.parse_args().consumer.resolve(strict=True))
