"""The candidate must replace every selected wheel without unrelated upgrades."""

import hashlib
from pathlib import Path

import pytest

from tools.compatibility import WHEELS, read_lock, select, verify

OLD = "domain_config-1.2.0-py3-none-any.whl"


def lock(project: Path, wheel: str, data: bytes, *, external: str = "2") -> None:
    digest = hashlib.sha256(data).hexdigest()
    (project / "uv.lock").write_text(
        f"""[[package]]
name = "domain-config"
version = "{wheel.split("-")[1]}"
source = {{ path = ".local/tooling/{wheel}" }}
wheels = [{{ filename = "{wheel}", hash = "sha256:{digest}" }}]

[[package]]
name = "other"
version = "{external}"
source = {{ registry = "https://example.invalid/simple" }}
"""
    )


@pytest.mark.parametrize("version", ["1.2.0", "1.2.1"])
def test_candidate_selection(tmp_path: Path, version: str) -> None:
    builds = tmp_path / WHEELS
    builds.mkdir(parents=True)
    wheel = f"domain_config-{version}-py3-none-any.whl"
    (builds / wheel).write_bytes(b"candidate")
    config = tmp_path / "pyproject.toml"
    config.write_text(
        'dependencies = ["domain-config[signed]==1.2.0", "domain-config>=1.0,<2"]\n'
        f'domain-config = {{ path = ".local/tooling/{OLD}" }}\n'
    )
    lock(tmp_path, OLD, b"release")
    original = read_lock(tmp_path)
    chosen = select(tmp_path, builds)
    assert chosen == {"domain-config": wheel}
    assert f'"domain-config[signed]=={version}"' in config.read_text()
    assert '"domain-config>=1.0,<2"' in config.read_text()
    assert wheel in config.read_text()
    with pytest.raises(ValueError, match="Candidate"):
        verify(original, tmp_path, chosen)
    lock(tmp_path, wheel, b"candidate")
    verify(original, tmp_path, chosen)
    lock(tmp_path, wheel, b"candidate", external="3")
    with pytest.raises(ValueError, match="registry"):
        verify(original, tmp_path, chosen)


def test_empty_selection_is_not_compatibility(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text("")
    (tmp_path / "uv.lock").write_text("package = []")
    with pytest.raises(ValueError, match="No downstream"):
        select(tmp_path, tmp_path)
