"""Independent owner trust record for offline verification and extraction."""

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from .format import encode, metadata, parse
from .model import Description, Receipt, Refused, require
from .source import READ, checked_file, descriptor, private_directory, signature

MAX_RECORD = 8192


@dataclass(frozen=True, repr=False)
class Record:
    """Keep this private record in trusted custody separately from the download."""

    description: Description
    receipt: Receipt

    def encode(self) -> bytes:
        return metadata(self.description) + encode(
            {"size": self.receipt.size, "sha256": self.receipt.sha256}
        )

    @classmethod
    def read(cls, path: Path) -> "Record":
        try:
            private_directory(path.parent)
            before = checked_file(path, private=True)
            require(before.st_size <= MAX_RECORD)
            with descriptor(str(path), READ) as fd:
                wire = os.read(fd, MAX_RECORD + 1)
                require(
                    len(wire) == before.st_size
                    and signature(before) == signature(os.fstat(fd)) == signature(path.lstat())
                )
            first, second = wire.split(b"\n", 1)
            fields: dict[str, object] = json.loads(second)
            pin = Receipt(cast(int, fields["size"]), cast(str, fields["sha256"]))
            value = cls(parse(first + b"\n"), pin)
            require(wire == value.encode())
            return value
        except Exception:
            raise Refused("Archive record refused") from None
