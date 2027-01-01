"""Contracts for publishers, readers, storage failure and time boundaries."""

import fcntl
import os
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from uuid import UUID

import pytest
from domain_health import (
    Assessment,
    Conflict,
    Directory,
    InvalidRecord,
    Policy,
    Record,
    Status,
    Unavailable,
    assess,
    decode,
    deploy,
    effective,
    encode,
    publish,
    retrieve,
)
from domain_health.contracts import check_publication, check_store

ID = UUID(int=1)
POLICY = Policy(ID, "d" * 40, 100, 20, 5)
FIRST = Assessment(104, Status.HEALTHY, "available")
WIRE = encode(Record(POLICY, FIRST))


def test_shared_store_contract(tmp_path: Path):
    check_store(Directory(tmp_path), Directory(tmp_path), ID)


@pytest.mark.parametrize("status", [Status.HEALTHY, Status.DEGRADED, Status.UNHEALTHY])
def test_boundary_and_clock_skew(status: Status):
    assert effective(None, now=400) is Status.UNKNOWN
    assert effective(Record(POLICY), now=125) is Status.UNKNOWN
    assert effective(Record(POLICY), now=126) is Status.STALE
    record = Record(POLICY, replace(FIRST, status=status))
    assert effective(record, now=103) is Status.UNKNOWN
    assert effective(record, now=104) is status
    assert effective(record, now=129) is status
    assert effective(record, now=130) is Status.STALE


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\\",
        b"[]",
        b"{}",
        "é".encode(),
        b" " * 2049,
        WIRE + b"\n",
        WIRE.replace(b'"version":1', b'"version":2'),
        WIRE.replace(b'"version":1', b'"version":true'),
        WIRE.replace(b'"version":1', b'"version":1,"version":1'),
        WIRE.replace(b'"version":1', b'"version":1,"x":0'),
        WIRE.replace(b'"delay":5', b'"delay":false'),
        WIRE.replace(b'"delay":5', b'"delay":-1'),
        WIRE.replace(b'"cadence":20', b'"cadence":0'),
        WIRE.replace(b'"cadence":20', b'"cadence":0.5'),
        WIRE.replace(b'"assessed_at":104', b'"assessed_at":99'),
        WIRE.replace(b'"assessed_at":104', b'"assessed_at":true'),
        WIRE.replace(b'"healthy"', b'"stale"'),
        WIRE.replace(b'"healthy"', b'"unknown"'),
        WIRE.replace(b'"healthy"', b"{}"),
        WIRE.replace(b'"available"', b'"unexpected output"'),
        WIRE.replace(b'"available"', b'"' + b"a" * 700 + b'"'),
        WIRE.replace(b"d" * 40, b"d" * 39),
    ],
)
def test_canonical_only(data: bytes):
    assert data != WIRE
    with pytest.raises(InvalidRecord, match=r"^Invalid health record$"):
        decode(data, ID)


def test_replacement_and_rollback(tmp_path: Path):
    store = Directory(tmp_path)
    with pytest.raises(Conflict):
        publish(store, POLICY, FIRST, now=114)
    deploy(store, POLICY, now=100)
    with pytest.raises(InvalidRecord):
        publish(store, POLICY, FIRST, now=103)
    initial = publish(store, POLICY, FIRST, now=104)
    assert initial == publish(store, POLICY, FIRST, now=105) == deploy(store, POLICY, now=105)
    with pytest.raises(InvalidRecord):
        retrieve(store, UUID(int=2))
    for sample in (replace(FIRST, assessed_at=103), replace(FIRST, status=Status.UNHEALTHY)):
        with pytest.raises(Conflict):
            publish(store, POLICY, sample, now=105)
    with pytest.raises(Conflict):
        deploy(store, replace(POLICY, deployed_at=104), now=110)
    with pytest.raises(Conflict):
        deploy(store, replace(POLICY, delay=1), now=110)
    second = replace(POLICY, revision="e" * 64, deployed_at=110)
    with pytest.raises(InvalidRecord):
        deploy(store, second, now=109)
    deploy(store, second, now=110)
    with pytest.raises(Conflict):
        deploy(store, POLICY, now=115)
    rolled = replace(POLICY, deployed_at=115)
    assert deploy(store, rolled, now=115) == Record(rolled)
    for policy in (POLICY, second):
        with pytest.raises(Conflict):
            publish(store, policy, replace(FIRST, assessed_at=116), now=117)
    check_publication(store, rolled, now=118, expected=Status.UNKNOWN)
    with pytest.raises(AssertionError, match="Deployment mismatch"):
        check_publication(store, POLICY, now=118, expected=Status.UNKNOWN)


def test_failed_probe_becomes_fixed_published_failure(tmp_path: Path):
    def failed() -> tuple[Status, str]:
        raise RuntimeError("synthetic cause")

    store = Directory(tmp_path)
    assert assess(lambda: (Status.DEGRADED, "partial"), now=105).status is Status.DEGRADED
    observed = assess(failed, now=104)
    deploy(store, POLICY, now=100)
    publish(store, POLICY, observed, now=105)
    assert observed == Assessment(104, Status.UNHEALTHY, "assessment-failed")
    check_publication(store, POLICY, now=105, expected=Status.UNHEALTHY)
    assert b"synthetic" not in (store.read() or b"")


def test_storage_loss_is_distinct_from_absence_and_failure(tmp_path: Path):
    folder = tmp_path / "mount"
    store = Directory(folder)
    with pytest.raises(Unavailable):
        retrieve(store, ID)
    folder.mkdir(mode=0o700)
    assert retrieve(store, ID) is None
    path = folder / "health.json"
    path.write_bytes(b"bad")
    path.chmod(0o640)
    with pytest.raises(InvalidRecord):
        retrieve(store, ID)
    with pytest.raises(InvalidRecord):
        deploy(store, POLICY, now=101)
    assert path.read_bytes() == b"bad"
    path.unlink()
    path.symlink_to(tmp_path / "absent")
    with pytest.raises(Unavailable):
        retrieve(store, ID)
    folder.chmod(0o777)
    with pytest.raises(Unavailable):
        retrieve(store, ID)


def test_contended_or_interrupted_write_preserves_prior(tmp_path: Path):
    store = Directory(tmp_path)
    original = deploy(store, POLICY, now=100)
    fd = os.open(tmp_path, os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(Unavailable):
            publish(store, POLICY, FIRST, now=105)
        assert retrieve(store, ID) == original
    finally:
        os.close(fd)
    with patch("os.replace", side_effect=OSError), pytest.raises(Unavailable):
        publish(store, POLICY, FIRST, now=105)
    assert retrieve(store, ID) == original
    assert list(tmp_path.iterdir()) == [tmp_path / "health.json"]
    info = (tmp_path / "health.json").stat()
    assert info.st_mode & 0o777 == 0o640
    assert publish(store, POLICY, FIRST, now=106) == Record(POLICY, FIRST)
