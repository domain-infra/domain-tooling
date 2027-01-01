from pathlib import Path

import pytest
from domain_devtools.guest import digest, prepare, qemu_args


def test_guest_is_offline_without_host_shares(tmp_path: Path) -> None:
    args = qemu_args(tmp_path, 20330)
    assert "q35,accel=kvm" in args
    assert "user,id=net,restrict=on,hostfwd=tcp:127.0.0.1:20330-:22" in args
    assert "-virtfs" not in args and "-fsdev" not in args
    assert "-nodefaults" in args and "-no-user-config" in args


@pytest.mark.parametrize(
    ("path", "port"), [("/tmp/demo", 0), ("/tmp/demo", 65536), ("/tmp/demo,option", 20330)]
)
def test_invalid_guest_configuration(path: str, port: int) -> None:
    with pytest.raises(ValueError):
        qemu_args(Path(path), port)


def test_refuse_mutable_or_changed_base_before_writing(tmp_path: Path) -> None:
    image = tmp_path / "base"
    image.write_bytes(b"fixture")
    home = tmp_path / "guest"
    with pytest.raises(ValueError, match="digest"):
        prepare(image, "0" * 64, home, 20330)
    with pytest.raises(ValueError, match="read-only"):
        prepare(image, digest(image), home, 20330)
    assert not home.exists()
