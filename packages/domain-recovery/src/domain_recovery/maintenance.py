"""Assemble a standalone owner program and run it through an administrative SSH target."""

import base64
import hashlib
import io
import json
import os
import shlex
import tempfile
import zipfile
from collections.abc import Mapping
from importlib.resources import files
from pathlib import Path, PurePosixPath
from typing import Protocol

from domain_config.statements import check

from .operations import approved, preserve
from .process import execute
from .restic import private_folder
from .snapshots import MAX_CATALOG, REVISION, Catalog

MAX_PROGRAM = 8 * 1024 * 1024


class Target(Protocol):
    def ssh(self) -> list[str]: ...


def program(entries: Mapping[str, bytes]) -> bytes:
    """Package committed owner inputs and the three installed pure Python distributions."""
    contents = dict(entries)
    check("__main__.py" in contents)
    for module in ("domain_config", "domain_records", "domain_recovery"):
        check(not any(name.startswith(module + "/") for name in contents))
        for source in files(module).iterdir():
            if source.is_file() and source.name.endswith(".py"):
                contents[module + "/" + source.name] = source.read_bytes()
    result = io.BytesIO()
    with zipfile.ZipFile(result, "w") as output:
        for name, data in sorted(contents.items()):
            path = PurePosixPath(name)
            check(
                bool(path.parts)
                and not path.is_absolute()
                and str(path) == name
                and ".." not in path.parts
                and name.isprintable()
                and "\\" not in name
            )
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            output.writestr(info, data)
    wire = result.getvalue()
    check(0 < len(wire) <= MAX_PROGRAM)
    return wire


def invoke(
    target: Target,
    archive: bytes,
    args: list[str],
    data: bytes = b"",
    *,
    refusals: tuple[str, ...] = (),
) -> bytes:
    check(0 < len(archive) <= MAX_PROGRAM and len(data) <= MAX_CATALOG)
    request = {
        "program": base64.b64encode(archive).decode("ascii"),
        "digest": hashlib.sha256(archive).hexdigest(),
        "input": base64.b64encode(data).decode("ascii"),
        "args": args,
    }
    command = [
        *target.ssh(),
        "/usr/bin/python3 -ISB -c "
        + shlex.quote(
            files("domain_recovery").joinpath("dispatch.py").read_text(encoding="utf-8")
        ),
    ]
    with tempfile.TemporaryFile() as stream:
        stream.write(json.dumps(request, allow_nan=False).encode("ascii"))
        stream.seek(0)
        return execute(
            command, dict(os.environ), Path.cwd(), 7200, stdin=stream.fileno(), refusals=refusals
        )


def operate(
    target: Target,
    archive: bytes,
    revision: str,
    action: str,
    *,
    catalog: Path | None = None,
    digest: str | None = None,
    identifier: str | None = None,
    drain: bool = False,
    refusals: tuple[str, ...] = (),
) -> Catalog:
    """Return only checked metadata. Never replay an uncertain SSH request."""
    check(REVISION.fullmatch(revision) is not None)
    args = [action]
    if action == "restore":
        if catalog is None or digest is None or drain:
            raise ValueError
        authorized = approved(catalog, digest)
        item = authorized.select(identifier)
        check(item.revision == revision)
        if identifier is not None:
            args.append(item.identifier)
        reply = invoke(target, archive, args, authorized.encode(), refusals=refusals)
        check(reply == item.identifier.encode("ascii"))
        return authorized
    check(action in ("backup", "snapshots") and digest is None and identifier is None)
    check(action == "backup" or not drain)
    check(action == "snapshots" or catalog is not None)
    if catalog is not None:
        private_folder(catalog.parent)
        check(not os.path.lexists(catalog))
    if drain:
        args.append("--drain")
    current = Catalog.parse(invoke(target, archive, args, refusals=refusals))
    if action == "backup":
        check(current.select().revision == revision)
    if catalog is not None:
        preserve(catalog, current)
    return current
