"""Offline guest configuration for isolated KVM tests."""

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
from importlib.util import find_spec
from pathlib import Path


def digest(image: Path) -> str:
    with image.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def qemu_args(home: Path, port: int) -> list[str]:
    if not 1024 <= port <= 65535 or "," in str(home):
        raise ValueError("Invalid guest address")
    return [
        "qemu-system-x86_64",
        "-nodefaults",
        "-no-user-config",
        "-machine",
        "q35,accel=kvm",
        "-cpu",
        "host",
        "-smp",
        "4",
        "-m",
        "8192",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "none",
        "-device",
        "virtio-rng-pci",
        "-drive",
        f"if=virtio,file={home / 'root.qcow2'},format=qcow2,cache=none",
        "-drive",
        f"if=virtio,file={home / 'seed.iso'},format=raw,readonly=on",
        "-netdev",
        f"user,id=net,restrict=on,hostfwd=tcp:127.0.0.1:{port}-:22",
        "-device",
        "virtio-net-pci,netdev=net,mac=52:54:00:12:34:56",
    ]


def _key(home: Path, name: str) -> str:
    key = home / name
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-C", "fixture", "-N", "", "-f", str(key)],
        check=True,
    )
    return key.with_suffix(".pub").read_text().strip()


def _seed(home: Path, port: int) -> None:
    import pycdlib

    host = _key(home, "host")
    client = _key(home, "client")
    (home / "known_hosts").write_text(f"[127.0.0.1]:{port} {host}\n")
    config = {
        "users": [
            {
                "name": "tester",
                "shell": "/bin/bash",
                "sudo": "ALL=(ALL) NOPASSWD:ALL",
                "lock_passwd": True,
                "ssh_authorized_keys": [client],
            }
        ],
        "ssh_pwauth": False,
        "disable_root": True,
        "ssh_keys": {"ed25519_private": (home / "host").read_text(), "ed25519_public": host},
        "ssh_publish_hostkeys": {"enabled": False},
        "package_update": False,
        "package_upgrade": False,
    }
    # Slirp exposes only the forwarded SSH port. Do not wait for Internet DNS.
    interface = {
        "match": {"macaddress": "52:54:00:12:34:56"},
        "addresses": ["10.0.2.15/24"],
        "dhcp4": False,
        "dhcp6": False,
        "accept-ra": False,
        "optional": True,
    }
    files = {
        "network-config": json.dumps({"version": 2, "ethernets": {"fixture": interface}}) + "\n",
        "user-data": "#cloud-config\n" + json.dumps(config) + "\n",
        "meta-data": json.dumps({"instance-id": home.name, "local-hostname": "fixture"}) + "\n",
    }
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, vol_ident="CIDATA", rock_ridge="1.09", joliet=3)
    for name, content in files.items():
        data = content.encode()
        iso.add_fp(
            io.BytesIO(data),
            len(data),
            iso_path="/" + name.upper().replace("-", "_") + ";1",
            rr_name=name,
            joliet_path="/" + name,
        )
    iso.write(str(home / "seed.iso"))
    iso.close()
    (home / "host").unlink()


def prepare(image: Path, expected: str, home: Path, port: int) -> None:
    qemu_args(home, port)
    if not re.fullmatch("[0-9a-f]{64}", expected) or digest(image) != expected:
        raise ValueError("Guest image digest mismatch")
    if image.stat().st_mode & 0o222 or image.stat().st_dev != home.parent.stat().st_dev:
        raise ValueError("Expected a read-only base on the fixture volume")
    if find_spec("pycdlib") is None:
        raise RuntimeError("Guest preparation requires domain-devtools[guest]")
    home.mkdir(mode=0o700)
    _seed(home, port)
    subprocess.run(
        [
            "qemu-img",
            "create",
            "-q",
            "-f",
            "qcow2",
            "-F",
            "qcow2",
            "-b",
            str(image.resolve()),
            str(home / "root.qcow2"),
            "32G",
        ],
        check=True,
    )
    (home / "port").write_text(str(port))


def main() -> None:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("home", type=Path)
    sub = parser.add_subparsers(dest="operation", required=True)
    create = sub.add_parser("prepare")
    create.add_argument("image", type=Path)
    create.add_argument("digest")
    create.add_argument("--port", type=int, required=True)
    sub.add_parser("run")
    sub.add_parser("ssh").add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    home = args.home.absolute()
    if args.operation == "prepare":
        prepare(args.image, args.digest, home, args.port)
        return
    port = int((home / "port").read_text())
    if args.operation == "run":
        argv = qemu_args(home, port)
    else:
        argv = [
            "ssh",
            "-F",
            "/dev/null",
            "-oBatchMode=yes",
            "-oIdentitiesOnly=yes",
            "-oConnectTimeout=4",
            "-oStrictHostKeyChecking=yes",
            f"-oUserKnownHostsFile={home / 'known_hosts'}",
            "-i",
            str(home / "client"),
            "-p",
            str(port),
            "tester@127.0.0.1",
            *args.command,
        ]
    os.execvp(argv[0], argv)


if __name__ == "__main__":
    main()
