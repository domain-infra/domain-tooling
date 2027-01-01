"""Only a private single-line file can be an independent archival passphrase."""

import os
import secrets
from pathlib import Path
from typing import Literal

import pytest
from domain_archive import Passphrase, Refused
from domain_archive.custody import passphrase_fd


def material(tmp_path: Path) -> Passphrase:
    tmp_path.chmod(0o700)
    path = tmp_path / "input"
    path.write_bytes(secrets.token_hex(32).encode())
    path.chmod(0o600)
    return Passphrase(path)


def test_descriptor_has_no_prior_reads_or_ambient_inheritance(tmp_path: Path):
    key = material(tmp_path)
    assert str(key.path) not in repr(key)
    with passphrase_fd(key) as fd:
        assert os.lseek(fd, 0, os.SEEK_CUR) == 0
        assert not os.get_inheritable(fd)
        assert len(os.read(fd, 128)) == 64
    with pytest.raises(OSError):
        os.fstat(fd)


@pytest.mark.parametrize("defect", ["short", "large", "newline", "binary", "spaces"])
def test_ambiguous_input(tmp_path: Path, defect: str):
    key = material(tmp_path)
    data = key.path.read_bytes()
    payload = {
        "short": data[:31],
        "large": data * 65,
        "newline": data + b"\n",
        "binary": data + b"\x00" + data,
        "spaces": b" " + data,
    }
    key.path.write_bytes(payload[defect])
    with pytest.raises(Refused), passphrase_fd(key):
        pytest.fail("Invalid passphrase was accepted")


@pytest.mark.parametrize("defect", ["shared", "parent", "link", "alias"])
def test_private_custody(tmp_path: Path, defect: Literal["shared", "parent", "link", "alias"]):
    key = material(tmp_path)
    match defect:
        case "shared":
            key.path.chmod(0o640)
        case "parent":
            tmp_path.chmod(0o750)
        case "link":
            (tmp_path / "extra").hardlink_to(key.path)
        case "alias":
            alias = tmp_path / "extra"
            alias.symlink_to(key.path)
            key = Passphrase(alias)
    with pytest.raises(Refused), passphrase_fd(key):
        pytest.fail("Shared custody was accepted")


def test_replaced_during_use(tmp_path: Path):
    key = material(tmp_path)
    with pytest.raises(Refused), passphrase_fd(key):
        replacement = tmp_path / "replacement"
        replacement.write_bytes(secrets.token_hex(32).encode())
        replacement.replace(key.path)
