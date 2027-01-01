"""Synthetic wire, budget and extraction tests. Native age runs in the installed trial."""

import io
import os
import tarfile
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import BinaryIO, cast
from uuid import UUID

import pytest
from domain_archive import Description, Limits, Receipt, Record, Refused
from domain_archive import format as wire
from domain_archive.source import validate_name

BUDGET = Limits()
INFO = Description(UUID(int=1), "repository", "test-resource", 1730000000, 1740000000)


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    path = tmp_path / "source"
    path.mkdir(mode=0o700)
    (path / "empty").mkdir()
    (path / "bin").mkdir()
    file = path / "bin" / "run"
    file.write_bytes(b"unique contents")
    file.chmod(0o755)
    (path / "zero").touch()
    return path


def pack(tree: Path, limits: Limits = BUDGET) -> bytes:
    with TemporaryDirectory(dir=tree.parent) as work, io.BytesIO() as stream:
        wire.pack(tree, INFO, limits, Path(work), cast(BinaryIO, stream))
        return stream.getvalue()


def unpack(
    base: Path, data: bytes, limits: Limits = BUDGET, output: Path | None = None
) -> Description:
    with TemporaryDirectory(dir=base) as work, io.BytesIO(data) as stream:
        return wire.unpack(cast(BinaryIO, stream), limits, Path(work), output)


def test_standard_tar_and_extract(tree: Path):
    name = "à" + "a" * 200
    (tree / name).write_bytes(b"large name")
    data = pack(tree)
    assert data == pack(tree)
    assert unpack(tree.parent, data) == INFO
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as t:
        assert t.getmember("payload/empty").isdir()
        assert t.getmember("payload/zero").size == 0
        assert t.getmember("payload/" + name).size == 10
        assert t.getmember("payload/bin/run").mode == 0o700
        assert t.getnames()[-1] == "SHA256SUMS"
    out = tree.parent / "recovered"
    out.mkdir(mode=0o700)
    assert unpack(tree.parent, data, output=out) == INFO
    assert (out / "empty").is_dir()
    assert (out / "zero").stat().st_size == 0
    assert (out / "bin" / "run").read_bytes() == b"unique contents"
    assert (out / "bin" / "run").stat().st_mode & 0o777 == 0o700
    assert (out / name).read_bytes() == b"large name"


def test_empty_selection_and_more_than_128_files(tmp_path: Path):
    folder = tmp_path / "selection"
    folder.mkdir(mode=0o700)
    assert unpack(tmp_path, pack(folder)) == INFO
    for i in range(513):
        (folder / str(i)).touch()
    assert unpack(tmp_path, pack(folder)) == INFO


@pytest.mark.parametrize(
    "name",
    [
        "",
        "/",
        "/outside",
        "..",
        "x/../file",
        "x/./file",
        "bad//name",
        "dir/",
        "a\\b",
        "a\nb",
        "x\0y",
        "z" * 256,
        "x/" * 64 + "a",
    ],
)
def test_reject_paths(name: str):
    with pytest.raises(Refused):
        validate_name(name)


@pytest.mark.parametrize("kind", ["hardlink", "symlink", "broken", "fifo", "linked-directory"])
def test_reject_aliases_and_special_files(tree: Path, kind: str):
    target = tree / "second"
    if kind == "hardlink":
        target.hardlink_to(tree / "zero")
    elif kind == "fifo":
        os.mkfifo(target)
    else:
        target.symlink_to(
            {"broken": "missing", "symlink": "zero", "linked-directory": "bin"}[kind]
        )
    with pytest.raises(Refused):
        pack(tree)


@pytest.mark.parametrize("limits", [Limits(entries=3), Limits(payload=8), Limits(catalog=64)])
def test_independent_budgets(tree: Path, limits: Limits):
    with pytest.raises(Refused):
        pack(tree, limits)
    data = pack(tree)
    with pytest.raises(Refused):
        unpack(tree.parent, data, limits)


def test_source_content_changes_between_passes(tree: Path, monkeypatch: pytest.MonkeyPatch):
    inventory = wire.inventory

    def change(source: Path, info: Description, limits: Limits, catalog: BinaryIO) -> None:
        inventory(source, info, limits, catalog)
        (source / "bin" / "run").write_bytes(b"altered content")

    monkeypatch.setattr(wire, "inventory", change)
    with pytest.raises(Refused):
        pack(tree)


def test_reject_ambiguous_or_invalid_metadata():
    line = wire.metadata(INFO)
    with pytest.raises(Refused):
        wire.parse(b'{"format":1,' + line[1:])
    with pytest.raises(Refused):
        wire.parse(line.replace(b'"format":1', b'"format":true'))
    with pytest.raises(Refused):
        replace(INFO, retain_until=INFO.created)
    with pytest.raises(Refused):
        replace(INFO, created=True)
    with pytest.raises(Refused):
        replace(INFO, kind="Invalid")
    with pytest.raises(Refused):
        replace(INFO, identity="\n")
    with pytest.raises(Refused):
        Receipt(True, "a" * 64)
    with pytest.raises(Refused):
        Receipt(100, "0" * 63)
    with pytest.raises(Refused):
        Limits(entries=0)


def test_reject_extra_data_damage_and_link_headers(tree: Path):
    data = pack(tree)
    offset = data.index(b"payload/bin/run")
    link = tarfile.TarInfo("payload/bin/run")
    link.type = tarfile.SYMTYPE
    link.linkname = "../../outside"
    for bad in (
        data[:-1],
        data + b"x",
        data.replace(b"unique contents", b"changed content"),
        data[:offset] + link.tobuf() + data[offset + 512 :],
        data.replace(b'"path":"zero"', b'"path":"../a"'),
        data.replace(b'"path":"zero"', b'"path":"bin/"'),
        data.replace(b'"path":"bin/run"', b'"path":"bin/../"'),
        data.replace(b'"mode":448', b'"mode":511'),
        data[:offset] + wire.header("x", 0) + data[offset:],
        data[:-1025] + b"x" + data[-1024:],
        wire.header(wire.CATALOG, 2**30) + data[512:],
    ):
        assert bad != data
        with pytest.raises(Refused):
            unpack(tree.parent, bad)


@pytest.mark.parametrize("names", [["a", "a"], ["z", "a"], ["a/b"], ["a", "a/b"], ["a/x", "a/y"]])
def test_reject_duplicate_missing_and_non_directory_parents(names: list[str]):
    data = b"".join(wire.entry_line(n, 0o600, 0, "a" * 64) for n in names)
    with io.BytesIO(data) as stream, pytest.raises(Refused):
        list(wire.records(cast(BinaryIO, stream), Limits()))


def test_independent_record(tmp_path: Path):
    tmp_path.chmod(0o700)
    record = Record(INFO, Receipt(400, "4" * 64))
    file = tmp_path / "record"
    file.write_bytes(record.encode())
    file.chmod(0o600)
    assert Record.read(file) == record
    assert b"repository" in record.encode() and INFO.identity not in repr(record)
    file.chmod(0o640)
    with pytest.raises(Refused):
        Record.read(file)
    file.chmod(0o600)
    link = tmp_path / "alias"
    link.symlink_to(file)
    with pytest.raises(Refused):
        Record.read(link)
    for wire_data in (
        b"",
        record.encode()[:-1],
        record.encode() + b"x",
        record.encode().replace(b'"size":400', b'"size":1,"size":400'),
        record.encode().replace(b'"size":400', b'"size":true'),
        b"w" * 8193,
    ):
        file.write_bytes(wire_data)
        with pytest.raises(Refused, match="Archive record refused"):
            Record.read(file)


@pytest.mark.parametrize(
    "other",
    [
        replace(INFO, identity="other"),
        replace(INFO, kind="user"),
        replace(INFO, archive=UUID(int=2)),
        replace(INFO, created=INFO.created + 1),
        replace(INFO, retain_until=None),
    ],
)
def test_identity_checked_before_extraction(tree: Path, other: Description):
    output = tree.parent / "output"
    output.mkdir()
    with (
        TemporaryDirectory(dir=tree.parent) as work,
        io.BytesIO(pack(tree)) as stream,
        pytest.raises(Refused),
    ):
        wire.unpack(cast(BinaryIO, stream), BUDGET, Path(work), output, other)
    assert not list(output.iterdir())
