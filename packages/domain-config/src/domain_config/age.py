"""Bounded age operations for small private statements."""

import re
import subprocess
from pathlib import Path

from domain_config import Invalid
from domain_config.statements import check

LIMIT = 32 * 1024


def _age(tool: Path, args: tuple[str, ...], data: bytes) -> bytes:
    check(tool.is_absolute() and 0 < len(data) <= LIMIT)
    try:
        result = subprocess.run(
            [tool, *args],
            input=data,
            timeout=15,
            capture_output=True,
            check=True,
            env={"PATH": "/usr/bin"},
        )
    except (OSError, subprocess.SubprocessError):
        raise Invalid("Age operation refused") from None
    check(0 < len(result.stdout) <= LIMIT)
    return result.stdout


def seal(tool: Path, recipient: str, data: bytes) -> bytes:
    check(type(recipient) is str and re.fullmatch("age1[a-z0-9]{58}", recipient) is not None)
    return _age(tool, ("-e", "-r", recipient), data)


def unseal(tool: Path, identity: Path, data: bytes) -> bytes:
    check(identity.is_absolute() and identity.resolve() == identity)
    return _age(tool, ("-d", "-i", str(identity)), data)
