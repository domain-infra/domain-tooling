"""Use a synthetic signature boundary for parser, trust and replacement tests."""

from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import domain_config as dc
import pytest

DESCRIPTOR = dc.Descriptor(
    "example", 1, (("health", dc.Location("https://storage.example", "example-health")),)
)


def test_parser_accepts_absent_system_and_optional_records():
    assert dc.parse(DESCRIPTOR.body(), "example") == DESCRIPTOR
    extended = replace(DESCRIPTOR, systems=("system.example",))
    assert dc.parse(extended.body(), "example") == extended
    with pytest.raises(dc.Invalid):
        dc.parse(extended.body(), "another")


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://storage.example",
        "https://example.com/token",
        "https://user@example.com",
        "https://example.com?path",
        "https://example.com:0",
        "http://localhost",
        "https://example.com#test",
        "https://example..com",
    ],
)
def test_endpoint_refusal(endpoint: str):
    with pytest.raises(dc.Invalid):
        dc.Descriptor("example", 1, (("health", dc.Location(endpoint, "example-health")),)).body()


def test_local_http_requires_explicit_lab_selection():
    value = dc.Descriptor(
        "example", 1, (("recovery", dc.Location("http://127.0.0.1:9011", "example-recovery")),)
    )
    wire = value.body(lab=True)
    with pytest.raises(dc.Invalid):
        dc.parse(wire, "example")
    assert dc.parse(wire, "example", lab=True) == value


@pytest.mark.parametrize(
    "extra",
    [
        b"password = 'fixture'",
        b"generation = 2",
        b"[owner]",
        b"[records.unknown]",
        b"version = false",
        b"# alternate representation",
    ],
)
def test_unknown_fields_and_alternate_formats_refused(extra: bytes):
    with pytest.raises(dc.Invalid):
        dc.parse(DESCRIPTOR.body() + extra + b"\n", "example")


def test_explicit_publication_and_authenticated_rollback(tmp_path: Path):
    initial = tmp_path / "initial"
    direct = tmp_path / "explicit"
    trust = dc.Trust("example", tmp_path / "trust", tmp_path / "verify")
    with patch.object(dc, "signature", return_value=b"fixture"):
        for generation, path in enumerate((initial, direct), 1):
            data = dc.sign(
                replace(DESCRIPTOR, generation=generation), tmp_path / "sign", trust.tool
            )
            assert dc.retain(path, data, trust)
            assert not dc.retain(path, data, trust)
            res = trust.verify(dc.read(path))
            assert res.generation == generation
        with pytest.raises(dc.Invalid):
            dc.retain(direct, initial.read_bytes(), trust)
        with pytest.raises(dc.Invalid):
            dc.retain(
                direct,
                dc.sign(
                    replace(DESCRIPTOR, generation=2, systems=("foreign.example",)),
                    tmp_path / "sign",
                    trust.tool,
                ),
                trust,
            )
        assert dc.retain(initial, direct.read_bytes(), replace(trust, minimum=2))
        assert initial.read_bytes() == direct.read_bytes()
        with pytest.raises(dc.Invalid):
            replace(trust, minimum=3).verify(initial.read_bytes())
    with pytest.raises(dc.Invalid):
        trust.verify(direct.read_bytes())


def test_failed_verifier_keeps_existing_publication(tmp_path: Path):
    path = tmp_path / "domain.toml"
    path.write_bytes(b"existing")
    trust = dc.Trust("example", tmp_path / "trust", tmp_path / "tool")
    with patch.object(dc, "signature", side_effect=dc.Invalid), pytest.raises(dc.Invalid):
        dc.retain(path, DESCRIPTOR.body() + b"# minisign YQ==\n", trust)
    assert path.read_bytes() == b"existing"


def test_archive_and_record_locations_round_trip_in_canonical_order():
    locations = tuple(
        (name, dc.Location("https://storage.example", f"example-{name}"))
        for name in (*dc.RECORDS, "archive")
    )
    value = replace(DESCRIPTOR, locations=locations)
    parsed = dc.parse(value.body(), "example")
    assert parsed == value == replace(value, locations=tuple(reversed(locations)))
    assert tuple(name for name, _ in parsed.locations) == tuple(sorted((*dc.RECORDS, "archive")))
    with pytest.raises(dc.Invalid):
        replace(value, locations=(*locations, locations[0])).body()
