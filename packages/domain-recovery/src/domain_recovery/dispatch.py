"""Isolated remote entry point. All operational inputs arrive via stdin."""

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def run() -> int:
    os.umask(0o077)
    if not sys.flags.isolated or os.getuid() != os.geteuid() or not os.geteuid():
        raise ValueError
    limit = 18 * 1024 * 1024
    wire = sys.stdin.buffer.read(limit + 1)
    if len(wire) > limit:
        raise ValueError
    request = json.loads(wire)
    archive = base64.b64decode(request["program"], validate=True)
    if (
        not 0 < len(archive) <= 8 * 1024 * 1024
        or hashlib.sha256(archive).hexdigest() != request["digest"]
    ):
        raise ValueError
    with tempfile.TemporaryDirectory() as directory:
        program = Path(directory) / "maintenance.pyz"
        with program.open("xb") as stream:
            stream.write(archive)
        data = base64.b64decode(request["input"], validate=True)
        return subprocess.run(
            ["/usr/bin/python3", "-ISB", program, *request["args"]], input=data
        ).returncode


if __name__ == "__main__":
    try:
        raise SystemExit(run())
    except Exception:
        raise SystemExit(1) from None
