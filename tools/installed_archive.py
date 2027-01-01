"""Exercise a separately installed archive wheel using disposable custody only."""

import argparse
import hashlib
import json
import os
import secrets
import subprocess
import sys
from collections.abc import Callable
from dataclasses import replace
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

import domain_archive
from domain_archive import Description, Limits, Passphrase, Receipt, Record, Refused, Tools
from domain_archive.s3 import Target


def check(value: bool) -> None:
    if not value:
        raise ValueError


def denied(operation: Callable[[], object]) -> None:
    try:
        operation()
    except Refused as e:
        check(str(e) in ("Archive creation refused", "Archive verification refused"))
        return
    raise ValueError


def run(*args: str | Path, data: bytes = b"", cwd: Path | None = None) -> bytes:
    return subprocess.run(
        args,
        input=data,
        capture_output=True,
        timeout=30,
        cwd=cwd,
        check=True,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    ).stdout


def custody(folder: Path, keygen: Path) -> tuple[Path, Path]:
    folder.mkdir(mode=0o700)
    identity = folder / "identity"
    recipients = folder / "recipients"
    run(keygen, "-o", identity)
    recipients.write_bytes(run(keygen, "-y", identity))
    return identity, recipients


def exercise(root: Path, tools: Tools, keygen: Path, domain: Path) -> None:
    check(
        sys.flags.isolated == 1
        and Path(domain_archive.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
    )
    check(
        find_spec("domain_cli") is None
        and find_spec("domain_devtools") is None
        and find_spec("domain_system") is None
    )
    key, recipients = custody(root / "first", keygen)
    other, second = custody(root / "second", keygen)
    source = root / "source"
    source.mkdir()
    (source / "empty").mkdir()
    marker = os.urandom(64)
    payload = marker + os.urandom(2**20)
    (source / "selected").write_bytes(payload)
    (source / "zero").touch()
    (source / ("long-é" + "x" * 120)).write_bytes(marker)
    info = Description(uuid4(), "leased-state", "example", 1730000000, 1737776000)
    storage = root / "collection"
    storage.mkdir()
    inner = storage / "member.tar.zst.age"
    pin = tools.create(source, inner, info, recipients=recipients)
    target = Target("example", "example", info.archive.hex, pin)
    state = root / "progress"
    target.prepare(state)
    check(state.is_file() and state.stat().st_mode & 0o777 == 0o600)
    encrypted = inner.read_bytes()
    check(
        marker not in encrypted
        and pin == Receipt(len(encrypted), hashlib.sha256(encrypted).hexdigest())
    )
    check(tools.verify(inner, pin, identity=key) == info)
    print("Verified isolated encrypted creation and full inventory", flush=True)
    output = root / "output"
    denied(lambda: tools.extract(inner, pin, output, identity=other))
    denied(lambda: tools.extract(inner, Receipt(pin.size, "0" * 64), output, identity=key))
    damaged = root / "partial"
    damaged.write_bytes(encrypted[:-1])
    invalid = Receipt(len(encrypted) - 1, hashlib.sha256(encrypted[:-1]).hexdigest())
    denied(lambda: tools.extract(damaged, invalid, output, identity=key))
    small = Tools(tools.age, tools.zstd, Limits(payload=128))
    denied(lambda: small.extract(inner, pin, output, identity=key))
    check(not output.exists())
    denied(lambda: tools.create(source, inner, info, recipients=recipients))
    denied(lambda: tools.create(source, source / "self", info, recipients=recipients))
    missing = root / "unpublished"
    denied(lambda: small.create(source, missing, info, recipients=recipients))
    invalid_recipient = root / "invalid-recipient"
    invalid_recipient.write_bytes(b"invalid\n")
    denied(lambda: tools.create(source, missing, info, recipients=invalid_recipient))
    check(not missing.exists() and inner.read_bytes() == encrypted)
    print("Verified wrong custody, truncation, bounds and publication refusal", flush=True)
    outer = root / "collection.tar.zst.age"
    summary = Description(uuid4(), "domain", "example", 1730000001)
    receipt = tools.create(storage, outer, summary, recipients=second)
    check(tools.extract(outer, receipt, output, identity=other) == summary)
    recovered = output / inner.name
    check(recovered.read_bytes() == encrypted)
    denied(lambda: tools.verify(recovered, pin, identity=other))
    clear = root / "retrieved"
    check(tools.extract(recovered, pin, clear, identity=key) == info)
    denied(lambda: tools.extract(recovered, pin, clear, identity=key))
    check((clear / "selected").read_bytes() == payload)
    print("Verified nested retrieval with independent identities", flush=True)
    phrase = Passphrase(root / "phrase")
    wrong = Passphrase(root / "wrong")
    for secret in (phrase, wrong):
        secret.path.write_bytes(secrets.token_hex(32).encode())
    wrapped = root / "owner.age"
    back = root / "verified"
    sealed = tools.create(storage, wrapped, summary, recipients=phrase)
    check(phrase.path.read_bytes() not in wrapped.read_bytes())
    denied(lambda: tools.extract(wrapped, sealed, back, identity=wrong))
    denied(lambda: tools.verify(wrapped, sealed, identity=key))
    denied(lambda: tools.verify(inner, pin, identity=phrase))
    check(not back.exists())
    check(tools.verify(wrapped, sealed, identity=phrase) == summary)
    check(tools.extract(wrapped, sealed, back, identity=phrase) == summary)
    check(tools.verify(back / inner.name, pin, identity=key) == info)
    denied(lambda: tools.create(root, missing, summary, recipients=phrase))
    accidental = Passphrase(storage / "mistake")
    accidental.path.write_bytes(secrets.token_hex(32).encode())
    denied(lambda: tools.create(storage, missing, summary, recipients=accidental))
    check(not missing.exists())
    print("Verified independent passphrase and nested key retrieval", flush=True)

    record = root / "trusted"
    target_output = root / "cli-output"

    def command(action: str, secret: Path, *, success: bool) -> None:
        args = [
            domain,
            "--require-version",
            "1",
            "archive",
            action,
            "--source",
            recovered,
            "--record",
            record,
            "--identity",
            secret,
            "--age",
            tools.age,
            "--zstd",
            tools.zstd,
        ]
        if action == "extract":
            args.extend(["--output", target_output])
        result = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=30,
            env={"PATH": "/usr/bin:/bin", "HOME": str(root)},
        )
        if success:
            check(
                result.returncode == 0
                and not result.stderr
                and json.loads(result.stdout)
                == {"version": 1, "verified": True, "extracted": action == "extract"}
            )
        else:
            check(
                result.returncode == 1
                and not result.stdout
                and json.loads(result.stderr) == {"version": 1, "error": "archive_refused"}
            )

    record.write_bytes(Record(replace(info, identity="different"), pin).encode())
    command("extract", key, success=False)
    record.write_bytes(Record(info, pin).encode())
    command("extract", other, success=False)
    command("verify", key, success=True)
    check(not target_output.exists())
    command("extract", key, success=True)
    command("extract", key, success=False)
    check((target_output / "selected").read_bytes() == payload)
    print("Verified independent CLI extraction, owner identity and refusal boundaries", flush=True)
    # Bounded interoperability sample only. The package itself streams large members.
    raw = run(tools.age, "-d", "-i", key, recovered)
    tar = run(tools.zstd, "-dc", data=raw)
    independent = root / "standard"
    independent.mkdir()
    run("/usr/bin/tar", "--no-same-owner", "-xf", "-", data=tar, cwd=independent)
    run("/usr/bin/sha256sum", "-c", "--quiet", "SHA256SUMS", cwd=independent)
    check((independent / "payload" / "selected").read_bytes() == payload)
    print("Verified independent standard tool extraction and checksums", flush=True)


def main() -> None:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("age", "keygen", "zstd", "domain"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        check(args.keygen.is_absolute() and os.access(args.keygen, os.X_OK))
        with TemporaryDirectory() as temp:
            exercise(Path(temp).resolve(), Tools(args.age, args.zstd), args.keygen, args.domain)
    except Exception:
        raise SystemExit("Archive installation trial failed") from None


if __name__ == "__main__":
    main()
