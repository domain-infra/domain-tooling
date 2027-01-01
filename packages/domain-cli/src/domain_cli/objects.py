"""A bounded read of a previously retrieved signed object."""

from dataclasses import dataclass
from pathlib import Path

from domain_config import Invalid, read


@dataclass(frozen=True)
class Snapshot:
    path: Path

    def read(self, key: str, limit: int) -> bytes:
        # Callers verify the exact stream key in the signed body.
        data = read(self.path.absolute())
        if len(data) > limit:
            raise Invalid("Oversized snapshot")
        return data
