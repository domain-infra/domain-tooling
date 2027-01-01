"""Independent owner records and whole-inventory recovery contracts."""

import hashlib
import io
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import pytest
from domain_config import Invalid
from domain_config.age import unseal
from domain_config.statements import Signer, Verifier, check
from domain_records import Record, poll, update
from domain_recovery import (
    Artifact,
    Channel,
    Deployment,
    Inventory,
    Retired,
    inspect_inventory,
    reconstruct,
)
from domain_recovery.model import parse
from record_store import Memory

TOOL = Path("/tools/synthetic")
IDENTITY = Path("/owner")
RECIPIENT = "age1" + "a" * 58
HOST = "9" * 32
SYSTEM = "3" * 32
APP = "1" * 32
OLD = "2" * 32
DATA = b"preserved-data"
SOURCE = Artifact("repositories", "host/repo.bundle", len(DATA), hashlib.sha256(DATA).hexdigest())
MACHINE = Deployment("host", "c" * 40, SOURCE)
SERVICE = Deployment("app", "d" * 40, replace(SOURCE, key="service/source"), (HOST,))
WORKLOAD = Deployment(
    "app",
    "e" * 40,
    replace(SOURCE, key="workload/source"),
    (SYSTEM,),
    (replace(SOURCE, key="workload/image"),),
    replace(SOURCE, key="workload/snapshots"),
    b"synthetic-access",
)


def channels(*subjects: str) -> dict[str, Channel]:
    return {s: Channel("example", s, Verifier(Path("/") / s, TOOL), 100) for s in subjects}


OWNERS = channels(APP, HOST, SYSTEM, OLD)


def write(storage: Memory, subject: str, value: Deployment | Retired, previous: int = 0):
    return OWNERS[subject].publish(
        storage,
        Signer(Path("/") / subject, TOOL),
        TOOL,
        RECIPIENT,
        value,
        previous=previous,
        now=100 + previous,
    )


def inspect(storage: Memory, *, prior: Inventory | None = None, now: int = 110) -> Inventory:
    return inspect_inventory("example", OWNERS, storage, TOOL, IDENTITY, now=now, prior=prior)


@pytest.fixture
def storage(monkeypatch: pytest.MonkeyPatch, signature_boundary: None) -> Memory:
    ciphertext: dict[bytes, bytes] = {}

    def age(tool: Path, args: tuple[str, ...], data: bytes) -> bytes:
        check(tool == TOOL)
        if args == ("-e", "-r", RECIPIENT):
            token = str(len(ciphertext)).encode()
            ciphertext[token] = data
            return token
        check(args == ("-d", "-i", str(IDENTITY)) and data in ciphertext)
        return ciphertext[data]

    monkeypatch.setattr("domain_config.age._age", age)
    store = Memory()
    write(store, APP, WORKLOAD)
    write(store, HOST, MACHINE)
    write(store, SYSTEM, SERVICE)
    write(store, OLD, Retired())
    return store


def test_inventory_uses_owner_dependencies_and_excludes_retirements(storage: Memory):
    first = inspect(storage)
    assert first.order() == ((HOST, MACHINE), (SYSTEM, SERVICE), (APP, WORKLOAD))
    assert (
        reconstruct(
            "example",
            dict(reversed(list(OWNERS.items()))),
            storage,
            TOOL,
            IDENTITY,
            now=111,
            expected=first.checkpoint(),
        )
        == first
    )
    assert inspect(storage, prior=first) == first
    for display in (
        repr(first),
        repr(first.order()),
        repr(first.participants),
        repr(storage.objects),
    ):
        assert "synthetic-access" not in display and "workload/snapshots" not in display
    with pytest.raises(Invalid):
        reconstruct(
            "example",
            channels(HOST, SYSTEM),
            storage,
            TOOL,
            IDENTITY,
            now=111,
            expected=first.checkpoint(),
        )
    with pytest.raises(Invalid):
        inspect_inventory(
            "example", channels(HOST, SYSTEM), storage, TOOL, IDENTITY, now=111, prior=first
        )


def test_publisher_verifies_without_identity_and_rollback_refuses(storage: Memory):
    before = inspect(storage)
    old = storage.objects.copy()
    pin = write(storage, APP, replace(WORKLOAD, revision="3" * 64, access=b"replacement"), 1)
    with patch("domain_recovery.publication.unseal") as decrypt:
        OWNERS[APP].verify(storage, pin, now=111)
        decrypt.assert_not_called()
    later = inspect(storage, prior=before)
    assert later.checkpoint() != before.checkpoint()
    with pytest.raises(Invalid):
        reconstruct(
            "example", OWNERS, storage, TOOL, IDENTITY, now=110, expected=before.checkpoint()
        )
    with pytest.raises(Invalid):
        write(storage, APP, WORKLOAD, 1)
    storage.objects = old
    with pytest.raises(Invalid):
        inspect(storage, prior=later)
    with pytest.raises(Invalid):
        OWNERS[APP].verify(storage, pin, now=111)


def test_encrypted_context_cannot_be_transplanted(storage: Memory):
    owner = OWNERS[APP]
    previous = poll(storage, owner.stream, owner.publisher, after=0, now=105, lifetime=100)
    update(
        storage,
        owner.stream,
        Record(2, 106, 206, previous.payload),
        Signer(Path("/") / APP, TOOL),
        owner.publisher,
        previous=1,
        now=106,
        lifetime=100,
    )
    with pytest.raises(Invalid):
        inspect(storage)


def test_wrong_key_location_expiry_or_partial_inventory_cannot_pass(storage: Memory):
    for moment in (99, 200):
        with pytest.raises(Invalid):
            inspect(storage, now=moment)
    with pytest.raises(Invalid):
        inspect_inventory("example", OWNERS, storage, TOOL, Path("/wrong"), now=110)
    with pytest.raises(Invalid):
        inspect_inventory("other", OWNERS, storage, TOOL, IDENTITY, now=110)
    with pytest.raises(Invalid):
        inspect_inventory(
            "example",
            {**OWNERS, APP: replace(OWNERS[APP], publisher=OWNERS[HOST].publisher)},
            storage,
            TOOL,
            IDENTITY,
            now=110,
        )
    with pytest.raises(Invalid):
        inspect_inventory("example", channels(APP, HOST), storage, TOOL, IDENTITY, now=110)
    storage.online = False
    with pytest.raises(OSError):
        inspect(storage)
    storage.online = True
    del storage.objects[OWNERS[APP].stream.current()]
    with pytest.raises(KeyError):
        inspect(storage)


def test_retired_identity_cannot_return(storage: Memory):
    before = inspect(storage)
    carried = inspect_inventory(
        "example", channels(APP, HOST, SYSTEM), storage, TOOL, IDENTITY, now=110, prior=before
    )
    assert carried.checkpoint() == before.checkpoint()
    write(storage, OLD, MACHINE, 1)
    with pytest.raises(Invalid):
        inspect(storage, prior=carried)


def test_self_reference_cycle_and_retired_dependency(storage: Memory):
    with pytest.raises(Invalid):
        write(storage, APP, replace(WORKLOAD, dependencies=(APP,)), 1)
    write(storage, HOST, replace(MACHINE, dependencies=(APP,)), 1)
    with pytest.raises(Invalid, match="cycle"):
        inspect(storage)
    write(storage, HOST, Retired(), 2)
    with pytest.raises(Invalid):
        inspect(storage)


@pytest.mark.parametrize(
    "key",
    ["", "/absolute", "scheme://other", "../../x", "foo//bar", "a/./b", "a\x00b", "a?x=1", "a\\b"],
)
def test_untrusted_locators_are_not_paths_or_urls(key: str):
    with pytest.raises(Invalid):
        replace(SOURCE, key=key).fields()


@pytest.mark.parametrize(
    "value",
    [
        {"lifecycle": "retired", "access": "extra"},
        {"lifecycle": "unknown"},
        {"lifecycle": "active"},
        {**WORKLOAD.fields(), "dependencies": [HOST, HOST]},
        {**WORKLOAD.fields(), "revision": "branch"},
        {**WORKLOAD.fields(), "role": "operator"},
        {**WORKLOAD.fields(), "access": "bad"},
        {**WORKLOAD.fields(), "repository": {**SOURCE.fields(), "size": True}},
        {**WORKLOAD.fields(), "snapshots": WORKLOAD.repository.fields()},
        {**WORKLOAD.fields(), "extra": "field"},
    ],
)
def test_only_complete_canonical_records(value: dict[str, object]):
    with pytest.raises(Invalid):
        parse(value)


def test_exact_bounded_transfer_and_custody_path(tmp_path: Path):
    SOURCE.verify(io.BytesIO(DATA), limit=len(DATA))
    for content in (b"", DATA[:-1], b"X" + DATA[1:], DATA + b"X"):
        with pytest.raises(Invalid):
            SOURCE.verify(io.BytesIO(content), limit=1000)
    with pytest.raises(Invalid):
        SOURCE.verify(io.BytesIO(DATA), limit=1)
    alias = tmp_path / "link"
    alias.symlink_to(tmp_path / "absent")
    with patch("domain_config.age._age") as operation:
        for path in [alias, Path("relative")]:
            with pytest.raises(Invalid):
                unseal(TOOL, path, b"sealed")
        operation.assert_not_called()
