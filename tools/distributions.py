"""Test the published dependency edges in isolated, offline environments."""

import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

# Modules that intentionally require an extra are checked in a second installation.
FEATURES = {
    "domain-delegation": (
        "grantor",
        {
            "domain_delegation.accounts",
            "domain_delegation.coverage",
            "domain_delegation.owner",
            "domain_delegation.ledger",
            "domain_delegation.fulfillment",
            "domain_delegation.roster",
        },
    ),
    "domain-health": ("signed", {"domain_health.monitor", "domain_health.signed"}),
    "domain-devtools": ("guest", set[str]()),
}


def run(*args: str | Path, cwd: Path) -> None:
    subprocess.run(
        args, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=True
    )


def verify(root: Path, wheels: Path) -> None:
    tools = Path(__file__).resolve().parent
    source = tools.parent
    builds = sorted(wheels.glob("*.whl"))
    projects = {p.parent.name for p in (source / "packages").glob("*/pyproject.toml")}
    if (
        len(builds) != len(projects)
        or {p.name.split("-")[0].replace("_", "-") for p in builds} != projects
    ):
        raise ValueError("Wheel set differs from workspace")
    for build in builds:
        name = build.name.split("-")[0].replace("_", "-")
        print("Checking distribution", name, flush=True)
        dest = root / name
        python = dest / "bin/python"
        run("uv", "venv", "--offline", "--python", sys.executable, dest, cwd=root)
        install = (
            "uv",
            "pip",
            "install",
            "--python",
            python,
            "--offline",
            "--no-index",
            "--find-links",
            wheels,
        )
        run(*install, build, cwd=root)
        with ZipFile(build) as wheel:
            modules = sorted(
                path[:-3].replace("/", ".").removesuffix(".__init__")
                for path in wheel.namelist()
                if path.endswith(".py") and not path.endswith("/__main__.py")
            )
        extra, optional = FEATURES.get(name, ("", set[str]()))
        if not modules or not optional.issubset(modules):
            raise ValueError("Invalid module inventory")
        probe = (
            python,
            "-IB",
            "-c",
            "import importlib, sys; [importlib.import_module(m) for m in sys.argv[1:]]",
        )
        run(*probe, *(m for m in modules if m not in optional), cwd=root)
        if name == "domain-config":
            run(python, "-IB", source / "tests/source/test_ssh.py", cwd=root)
        if name == "domain-delegation":
            run(python, "-IB", tools / "installed_delegation.py", cwd=root)
        if not extra:
            continue
        if name == "domain-devtools":
            run(python, "-IB", tools / "guest_dependency.py", cwd=root)
            # Seed only the declared external dependency from the workspace lock.
            # Do not re-resolve an exported requirement against an offline index.
            run(
                "env",
                f"UV_PROJECT_ENVIRONMENT={dest}",
                "uv",
                "sync",
                "--offline",
                "--locked",
                "--no-dev",
                "--package",
                name,
                "--extra",
                extra,
                "--no-install-workspace",
                cwd=source,
            )
        run(*install, f"{name}[{extra}]", cwd=root)
        run(*probe, *modules, cwd=root)
        if name == "domain-devtools":
            run(*probe, "pycdlib", cwd=root)
        if name == "domain-delegation":
            run(python, "-IB", tools / "installed_fulfillment.py", cwd=root)
            run(*install, "domain-notifications", cwd=root)
            run(python, "-IB", tools / "installed_fulfillment.py", "--interruption", cwd=root)
