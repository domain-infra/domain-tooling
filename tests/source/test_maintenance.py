"""Check deterministic programs, bounded replies and private catalog custody."""

import hashlib
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from domain_config import Invalid
from domain_recovery import maintenance
from domain_recovery.operations import approved, preserve, provisioned
from domain_recovery.process import Refused, execute
from domain_recovery.snapshots import Catalog, Snapshot

REV = "1" * 40
ITEM = Snapshot("a" * 64, "2026-12-01T01:01:01.000000000Z", REV, "c" * 64)
CATALOG = Catalog("example", "b" * 32, (ITEM,))
DIGEST = hashlib.sha256(CATALOG.encode()).hexdigest()


class Local:
    def ssh(self) -> list[str]:
        return ["/bin/sh", "-c"]


@pytest.fixture
def root(tmp_path: Path) -> Path:
    tmp_path.chmod(0o700)
    return tmp_path


def test_program_is_reproducible_and_independent(root: Path):
    entry = b"""from domain_recovery.operations import preserve
from domain_recovery.maintenance import operate
from importlib.util import find_spec
import sys
assert sys.flags.isolated and find_spec('domain_devtools') is None
sys.stdout.buffer.write(sys.stdin.buffer.read())
"""
    artifact = maintenance.program({"__main__.py": entry})
    assert artifact == maintenance.program({"__main__.py": entry})
    path = root / "job.pyz"
    path.write_bytes(artifact)
    result = subprocess.run(
        [sys.executable, "-ISB", path], check=True, input=b"ready", timeout=10, capture_output=True
    )
    assert result.stdout == b"ready" and not result.stderr


@pytest.mark.parametrize(
    "path",
    ["/root", "../bad", "a//b", "a\\b", "domain_recovery/restic.py", "domain_records/__init__.py"],
)
def test_unsafe_program_members_refused(path: str):
    with pytest.raises(Invalid):
        maintenance.program({"__main__.py": b"pass", path: b"pass"})


def test_local_transport_handles_only_canonical_receipts(root: Path):
    path = root / "catalog"
    body = f"""import sys
from domain_recovery.snapshots import Catalog
wire={CATALOG.encode()!r}
c=Catalog.parse(wire)
match sys.argv[1:]:
 case ['backup','--drain'] | ['snapshots']:
    sys.stdout.buffer.write(wire)
 case ['restore',identifier]:
    assert sys.stdin.buffer.read()==wire
    sys.stdout.write(c.select(identifier).identifier)
 case _:
    raise ValueError
"""
    archive = maintenance.program({"__main__.py": body.encode()})
    if os.getuid() == 0:
        with pytest.raises(Invalid):
            maintenance.operate(Local(), archive, REV, "snapshots")
        return
    assert (
        maintenance.operate(Local(), archive, REV, "backup", catalog=path, drain=True) == CATALOG
    )
    assert approved(path, DIGEST) == CATALOG
    assert maintenance.operate(Local(), archive, REV, "snapshots") == CATALOG
    assert (
        maintenance.operate(
            Local(),
            archive,
            REV,
            "restore",
            catalog=path,
            digest=DIGEST,
            identifier=ITEM.identifier,
        )
        == CATALOG
    )


def test_no_ssh_when_selection_or_destination_invalid(root: Path):
    path = root / "catalog"
    preserve(path, CATALOG)
    with patch.object(maintenance, "invoke") as send:
        with pytest.raises(Invalid):
            maintenance.operate(Local(), b"a", REV, "backup", catalog=path)
        for rev, digest, item in (
            (REV, "0" * 64, None),
            ("d" * 40, DIGEST, None),
            (REV, DIGEST, "bad"),
        ):
            with pytest.raises(Invalid):
                maintenance.operate(
                    Local(), b"a", rev, "restore", catalog=path, digest=digest, identifier=item
                )
        path.chmod(0o644)
        with pytest.raises(Invalid):
            approved(path, DIGEST)
        send.assert_not_called()


def test_failed_return_never_publishes_or_retries(root: Path):
    path = root / "catalog"
    with (
        patch.object(maintenance, "invoke", return_value=CATALOG.encode() + b"extra") as send,
        pytest.raises(Invalid),
    ):
        maintenance.operate(Local(), b"a", REV, "backup", catalog=path)
    assert send.call_count == 1 and not path.exists()
    preserve(path, CATALOG)
    with (
        patch.object(maintenance, "invoke", return_value=b"unconfirmed") as send,
        pytest.raises(Invalid),
    ):
        maintenance.operate(Local(), b"a", REV, "restore", catalog=path, digest=DIGEST)
    assert send.call_count == 1


def test_provisioned_trust_and_local_policy(root: Path):
    storage = root / "storage.toml"
    (root / "scratch").mkdir(mode=0o700)
    executable = Path("/usr/bin/true").resolve(strict=True)
    digest = hashlib.sha256(executable.read_bytes()).hexdigest()
    template = f'domain="example"\nsubject="{"a" * 32}"\nbucket="store"\nendpoint="https://store.example"\nrestic_sha256="{digest}"\nlab=false\ntimeout=60\n'
    storage.write_text(template)
    storage.chmod(0o600)
    assert provisioned(root, executable).timeout == 60
    alias = root / "linked-tool"
    alias.symlink_to(executable)
    with pytest.raises(Invalid):
        provisioned(root, alias)
    for bad in (
        template.replace(digest, "0" * 64),
        template.replace("https", "http"),
        template + "extra=true\n",
        template.replace("60\n", "0\n"),
    ):
        storage.write_text(bad)
        with pytest.raises(Invalid):
            provisioned(root, executable)
    storage.write_text(template)
    storage.chmod(0o644)
    with pytest.raises(Invalid):
        provisioned(root, executable)


@pytest.mark.parametrize(
    ("code", "reply", "error"),
    [
        (1, "", "held\nextra\n"),
        (1, "", "held"),
        (1, "", "held\r\n"),
        (1, "partial", "held\n"),
        (1, "", "private" * 32),
        (0, "complete", "held\n"),
        (255, "", "held\n"),
    ],
)
def test_ambiguous_failure_retains_no_diagnostic(
    tmp_path: Path, code: int, reply: str, error: str
):
    command = [
        sys.executable,
        "-ISB",
        "-c",
        f"import sys;sys.stdout.write({reply!r});sys.stderr.write({error!r});sys.exit({code})",
    ]
    with pytest.raises(Invalid) as failed:
        execute(command, {}, tmp_path, 10, refusals=("held",))
    assert not isinstance(failed.value, Refused)
    assert all(token not in str(failed.value) for token in ("held", "private", "partial"))


@pytest.mark.parametrize("message", ["", "line\nbreak", "a" * 161, "λ"])
def test_invalid_refusal_rejected_before_launch(tmp_path: Path, message: str):
    with patch.object(subprocess, "Popen") as spawn, pytest.raises(Invalid):
        execute(["unused"], {}, tmp_path, 1, refusals=(message,))
    spawn.assert_not_called()


def test_owner_refusal_needs_exact_match(root: Path):
    archive = maintenance.program({"__main__.py": b"raise SystemExit('drain required')"})
    path = root / "catalog"
    if os.getuid() != 0:
        with pytest.raises(Refused, match=r"^drain required$"):
            maintenance.operate(
                Local(), archive, REV, "backup", catalog=path, refusals=("drain required",)
            )
    with pytest.raises(Invalid) as error:
        maintenance.operate(Local(), archive, REV, "backup", catalog=path)
    assert "drain required" not in str(error.value)
    assert not path.exists()
