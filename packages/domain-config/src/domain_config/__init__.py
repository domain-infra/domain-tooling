"""Verify explicitly supplied domain publications independently of hosted services."""

import base64
import fcntl
import json
import os
import re
import stat
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import cast
from urllib.parse import urlsplit

LIMIT = 65536
MARK = b"# minisign "
RECORDS = ("health", "recovery", "notifications", "approvals")
NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
HOST = re.compile(r"[a-z0-9][a-z0-9.-]{0,251}[a-z0-9]")


class Invalid(ValueError):
    """A fixed refusal without descriptor or tool diagnostics."""


def require(ok: bool) -> None:
    if not ok:
        raise Invalid("Domain discovery refused")


def table(value: object) -> dict[str, object]:
    require(type(value) is dict)
    return cast(dict[str, object], value)


def text(value: object) -> str:
    if type(value) is not str:
        raise Invalid("Domain discovery refused")
    return value


@dataclass(frozen=True)
class Location:
    endpoint: str
    bucket: str
    recipient: str | None = None

    def check(self, lab: bool) -> None:
        uri = urlsplit(self.endpoint)
        host = uri.hostname
        if host is None:
            raise Invalid("Domain discovery refused")
        require(
            HOST.fullmatch(host) is not None and all(NAME.fullmatch(s) for s in host.split("."))
        )
        require(uri.scheme == "https" or (lab and host == "127.0.0.1" and uri.scheme == "http"))
        require(uri.port != 0)
        suffix = "" if uri.port is None else f":{uri.port}"
        require(self.endpoint == f"{uri.scheme}://{host}{suffix}")
        require(len(self.bucket) >= 3 and NAME.fullmatch(self.bucket) is not None)
        if self.recipient is not None:
            require(re.fullmatch(r"age1[a-z0-9]{50,3000}", self.recipient) is not None)


@dataclass(frozen=True)
class Descriptor:
    identity: str
    generation: int
    locations: tuple[tuple[str, Location], ...]
    systems: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        # TOML puts the archive in a separate table. The order on the wire is
        # canonical even when the caller or parser groups the records first.
        ordered = sorted(self.locations, key=lambda pair: pair[0])
        object.__setattr__(self, "locations", tuple(ordered))

    def body(self, *, lab: bool = False) -> bytes:
        require(NAME.fullmatch(self.identity) is not None)
        require(type(self.generation) is int and 1 <= self.generation < 2**63)
        lines = [
            "[domain]",
            f'id = "{self.identity}"',
            "version = 1",
            f"generation = {self.generation}",
        ]
        seen: set[str] = set()
        for name, loc in self.locations:
            require(name in (*RECORDS, "archive") and name not in seen)
            seen.add(name)
            loc.check(lab)
            section = name if name == "archive" else f"records.{name}"
            lines.extend(
                ["", f"[{section}]", f'endpoint = "{loc.endpoint}"', f'bucket = "{loc.bucket}"']
            )
            if loc.recipient is not None:
                lines.append(f'recipient = "{loc.recipient}"')
        if self.systems:
            require(len(set(self.systems)) == len(self.systems) <= 32)
            for address in self.systems:
                require(
                    HOST.fullmatch(address) is not None
                    and all(NAME.fullmatch(s) for s in address.split("."))
                )
            lines.extend(["", "[system]", f"addresses = {json.dumps(self.systems)}"])
        return ("\n".join(lines) + "\n").encode("ascii")


def parse(body: bytes, expected: str, *, lab: bool = False) -> Descriptor:
    """Parse canonical, non-secret fields only. This does not establish trust."""
    try:
        require(0 < len(body) <= LIMIT)
        data = table(tomllib.loads(body.decode("ascii")))
        header = table(data["domain"])
        require(header["id"] == expected)
        locations = table(data.get("records", {}))
        require("archive" not in locations)
        if "archive" in data:
            locations["archive"] = data["archive"]
        addresses = table(data.get("system", {})).get("addresses", [])
        require(type(addresses) is list)
        result = Descriptor(
            expected,
            cast(int, header["generation"]),
            tuple(
                (name, Location(**cast(dict[str, str], table(loc))))
                for name, loc in locations.items()
            ),
            tuple(text(a) for a in cast(list[object], addresses)),
        )
        require(result.body(lab=lab) == body)
        return result
    except (TypeError, ValueError, AttributeError, KeyError, RecursionError, OverflowError):
        raise Invalid("Domain discovery refused") from None


def signature(
    body: bytes, key: Path, tool: Path, signed: bytes | None = None, *, purpose: str = "descriptor"
) -> bytes:
    require(key.is_absolute() and tool.is_absolute())
    try:
        with tempfile.TemporaryDirectory() as temp:
            msg = Path(temp) / "descriptor"
            sig = Path(temp) / "signature"
            msg.write_bytes(body)
            if signed is None:
                args = ["-S", "-s", str(key), "-t", f"domain {purpose} v1", "-c", "domain"]
            else:
                sig.write_bytes(signed)
                args = ["-V", "-H", "-p", str(key)]
            subprocess.run(
                [str(tool), *args, "-q", "-m", str(msg), "-x", str(sig)],
                timeout=10,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=True,
                env={"PATH": "/usr/bin"},
            )
            return sig.read_bytes()
    except (OSError, subprocess.SubprocessError):
        raise Invalid("Domain signature refused") from None


def sign(descriptor: Descriptor, private: Path, tool: Path, *, lab: bool = False) -> bytes:
    body = descriptor.body(lab=lab)
    data = body + MARK + base64.b64encode(signature(body, private, tool)) + b"\n"
    require(len(data) <= LIMIT)
    return data


@dataclass(frozen=True)
class Trust:
    identity: str
    public: Path
    tool: Path
    minimum: int = 1
    lab: bool = False

    def verify(self, data: bytes) -> Descriptor:
        require(0 < len(data) <= LIMIT and data.endswith(b"\n") and data.count(MARK) == 1)
        body, _, token = data[:-1].partition(MARK)
        try:
            signed = base64.b64decode(token, validate=True)
        except ValueError:
            raise Invalid("Domain signature refused") from None
        require(base64.b64encode(signed) == token and 0 < len(signed) <= 2048)
        signature(body, self.public, self.tool, signed)
        result = parse(body, self.identity, lab=self.lab)
        require(result.generation >= self.minimum)
        return result


def read(path: Path) -> bytes:
    require(path.is_absolute())
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= LIMIT and info.st_nlink == 1)
        data = os.read(fd, LIMIT + 1)
        require(len(data) == info.st_size)
        return data
    finally:
        os.close(fd)


def retain(path: Path, data: bytes, trust: Trust) -> bool:
    """Replace a trusted local copy only after independent signature and ordering checks."""
    incoming = trust.verify(data)
    root = path.parent
    require(
        root.resolve() == root
        and root.stat().st_uid == os.geteuid()
        and not root.stat().st_mode & 0o022
    )
    fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            old = read(path)
        except FileNotFoundError:
            old = None
        if old is not None:
            prior = Trust(trust.identity, trust.public, trust.tool, lab=trust.lab).verify(old)
            if prior == incoming:
                return False
            require(incoming.generation > prior.generation)
        with tempfile.NamedTemporaryFile(dir=root, delete=False) as stream:
            tmp = Path(stream.name)
            try:
                stream.write(data)
                stream.flush()
                os.fchmod(stream.fileno(), 0o644)
                os.fsync(stream.fileno())
                tmp.replace(path)
                os.fsync(fd)
            finally:
                tmp.unlink(missing_ok=True)
        return True
    finally:
        os.close(fd)
