"""Bound a storage or maintenance command and publish only a verified response."""

import os
import selectors
import subprocess
import time
from pathlib import Path

from domain_config import Invalid
from domain_config.statements import check

MAX_OUTPUT = 16 * 1024 * 1024
MAX_REFUSAL = 160


class Refused(Invalid):
    """An exact refusal supplied by the local owner."""


def response(
    process: subprocess.Popen[bytes], deadline: float, refusals: tuple[str, ...]
) -> bytes:
    output = process.stdout
    if output is None:
        raise Invalid("No output channel")
    result = bytearray()
    diagnostic = bytearray()
    with selectors.DefaultSelector() as watch:
        watch.register(output, selectors.EVENT_READ)
        if process.stderr is not None:
            watch.register(process.stderr, selectors.EVENT_READ)
        while watch.get_map():
            remaining = deadline - time.monotonic()
            check(remaining > 0)
            ready = watch.select(remaining)
            check(bool(ready))
            for key, _ in ready:
                block = os.read(key.fd, 65536)
                if not block:
                    watch.unregister(key.fd)
                elif key.fileobj is output:
                    check(len(result) + len(block) <= MAX_OUTPUT)
                    result.extend(block)
                else:
                    check(len(diagnostic) + len(block) <= MAX_REFUSAL + 1)
                    diagnostic.extend(block)
    status = process.wait(timeout=deadline - time.monotonic())
    if status == 1 and not result:
        for message in refusals:
            if bytes(diagnostic) == message.encode("ascii") + b"\n":
                raise Refused(message)
    check(status == 0 and not diagnostic)
    return bytes(result)


def execute(
    command: list[str],
    environment: dict[str, str],
    root: Path,
    timeout: int,
    *,
    stdin: int = subprocess.DEVNULL,
    refusals: tuple[str, ...] = (),
) -> bytes:
    """Discard stderr by default. Only recognize fixed, complete administrative refusals."""
    for message in refusals:
        check(0 < len(message) <= MAX_REFUSAL and message.isascii() and message.isprintable())
    deadline = time.monotonic() + timeout
    try:
        with subprocess.Popen(
            command,
            stdin=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE if refusals else subprocess.DEVNULL,
            env=environment,
            cwd=root,
            umask=0o077,
        ) as process:
            try:
                return response(process, deadline, refusals)
            finally:
                if process.poll() is None:
                    process.kill()
    except (OSError, subprocess.SubprocessError):
        raise Invalid("Snapshot operation unavailable") from None
