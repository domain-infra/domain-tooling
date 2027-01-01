"""Independent deployments use a selected revision and an empty object database."""

import hashlib
import os
import shutil
from pathlib import Path

import pytest
from domain_config import Invalid
from domain_recovery.repository import checkout, git, preserve, revision

LIMIT = 2**20
AUTHOR = ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    tmp_path.chmod(0o700)
    source = tmp_path / "work"
    source.mkdir()
    git(source, "init", "--quiet", "--initial-branch=main")
    (source / "a").write_bytes(b"expected")
    (source / ".gitignore").write_text("omitted\n")
    git(source, "add", ".")
    git(source, *AUTHOR, "commit", "-qm", "base")
    return source


def test_independent_checkout(repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    git(repo, "checkout", "-qb", "unrelated")
    git(repo, *AUTHOR, "commit", "--allow-empty", "-qm", "side")
    other = revision(repo)
    git(repo, "checkout", "-q", "main")
    git(repo, *AUTHOR, "commit", "--allow-empty", "-qm", "deployed")
    git(repo, "remote", "add", "origin", "https://example.invalid/owner")
    git(repo, "config", "fixture.local", "never publish")
    git(repo, "tag", "other")
    (repo / "omitted").write_bytes(b"local")
    commit = revision(repo)
    out = tmp_path / "bundle"
    recovered = tmp_path / "restored"
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "wrong"))
    monkeypatch.setenv("GIT_CONFIG_COUNT", "42")
    digest = preserve(repo, out, commit, limit=LIMIT)
    assert digest == hashlib.sha256(out.read_bytes()).hexdigest()
    with pytest.raises(Invalid):
        preserve(repo, out, commit, limit=LIMIT)
    shutil.rmtree(repo)
    checkout(out, recovered, commit, digest=digest, limit=LIMIT)
    assert revision(recovered) == commit
    assert git(recovered, "rev-list", "--count", "HEAD") == "2"
    assert not git(recovered, "remote") and not git(recovered, "for-each-ref")
    assert "fixture.local" not in git(recovered, "config", "--local", "--name-only", "--list")
    assert (recovered / "a").read_bytes() == b"expected"
    assert not (recovered / "omitted").exists()
    with pytest.raises(Invalid):
        git(recovered, "cat-file", "-t", other)
    with pytest.raises(Invalid):
        checkout(out, recovered, commit, digest=digest, limit=LIMIT)


@pytest.mark.parametrize(
    "case",
    [
        "dirty",
        "extra",
        "moved",
        "shallow",
        "alternate",
        "promisor",
        "graft",
        "replace",
        "limit",
        "symlink",
        "gitlink",
    ],
)
def test_reject_incomplete_selection(repo: Path, tmp_path: Path, case: str):
    commit = revision(repo)
    output = tmp_path / "bundle"
    if case == "dirty":
        (repo / "a").write_text("dirty")
    elif case == "extra":
        (repo / "new").touch()
    elif case == "moved":
        git(repo, *AUTHOR, "commit", "--allow-empty", "-qm", "later")
    elif case == "shallow":
        git(tmp_path, "clone", "--quiet", "--depth=1", repo.as_uri(), "shallow")
        repo = tmp_path / "shallow"
    elif case == "alternate":
        (repo / ".git/objects/info/alternates").touch()
    elif case == "promisor":
        (repo / ".git/objects/pack/partial.promisor").touch()
    elif case == "graft":
        (repo / ".git/info/grafts").touch()
    elif case == "replace":
        git(repo, "update-ref", "refs/replace/" + commit, commit)
    elif case == "symlink":
        output.symlink_to(tmp_path / "unused")
    elif case == "gitlink":
        (repo / "component").mkdir()
        git(repo, "update-index", "--add", "--cacheinfo", "160000," + commit + ",component")
        git(repo, *AUTHOR, "commit", "-qm", "unbound dependency")
        commit = revision(repo)
    with pytest.raises(Invalid):
        preserve(repo, output, commit, limit=1 if case == "limit" else LIMIT)
    assert not output.exists()


@pytest.mark.parametrize(
    "case", ["corrupt", "wrong", "mixed", "link", "short", "mode", "digest", "prerequisite"]
)
def test_reject_before_publication(repo: Path, tmp_path: Path, case: str):
    commit = revision(repo)
    data = tmp_path / "data"
    if case == "prerequisite":
        git(repo, *AUTHOR, "commit", "--allow-empty", "-qm", "later")
        commit = revision(repo)
    refs = {"mixed": ["HEAD", "main"], "prerequisite": ["HEAD", "^HEAD^"]}
    git(repo, "bundle", "create", str(data), *refs.get(case, ["HEAD"]))
    if case == "corrupt":
        data.write_bytes(data.read_bytes()[:-5])
    if case == "link":
        os.link(data, tmp_path / "alias")
    if case == "mode":
        data.chmod(0o644)
    pin = hashlib.sha256(data.read_bytes()).hexdigest()
    dest = tmp_path / "restored"
    with pytest.raises(Invalid):
        checkout(
            data,
            dest,
            "f" * 40 if case == "wrong" else commit,
            digest="0" * 64 if case == "digest" else pin,
            limit=1 if case == "short" else LIMIT,
        )
    assert not dest.exists()


def test_long_commit_id(tmp_path: Path):
    tmp_path.chmod(0o700)
    source = tmp_path / "owner"
    source.mkdir()
    git(source, "init", "--quiet", "--object-format=sha256")
    git(source, *AUTHOR, "commit", "--allow-empty", "-qm", "release")
    commit = revision(source)
    assert len(commit) == 64
    path = tmp_path / "selected"
    digest = preserve(source, path, commit, limit=LIMIT)
    checkout(path, tmp_path / "copy", commit, digest=digest, limit=LIMIT)
    assert revision(tmp_path / "copy") == commit
