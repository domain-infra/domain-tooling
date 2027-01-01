"""Opt-in opaque signature adapter for transport and CLI tests only."""

from pathlib import Path

import domain_config
import pytest
from domain_config import Invalid, statements


@pytest.fixture
def signature_boundary(monkeypatch: pytest.MonkeyPatch) -> None:
    signatures: dict[bytes, tuple[Path, bytes]] = {}

    def signature(
        body: bytes,
        key: Path,
        tool: Path,
        signed: bytes | None = None,
        *,
        purpose: str = "descriptor",
    ) -> bytes:
        assert tool == Path("/tools/synthetic")
        if signed is None:
            marker = str(len(signatures)).encode()
            signatures[marker] = (key, body)
            return marker
        if signatures.get(signed) != (key, body):
            raise Invalid("signature refused")
        return signed

    monkeypatch.setattr(domain_config, "signature", signature)
    monkeypatch.setattr(statements, "signature", signature)
