"""Reconcile participant placements from one committed revision over pinned SSH."""

import base64
import hashlib
import io
import json
import re
import subprocess
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal
from uuid import UUID

from domain_devtools.administration import Revision, Target

type Action = Literal["preflight", "deploy", "live"]
type Scope = Literal["all", "operational", "administrative"]
type Component = Callable[[Revision, Action], str]
OUTCOMES = {"preflight": {"ready"}, "deploy": {"unchanged", "activated"}, "live": {"healthy"}}
COMMAND = "/usr/bin/python3 -IB -m domain_system.placement"


@dataclass(frozen=True, slots=True)
class Publisher:
    """An enrolled authority and one target for the administrative component."""

    system: Target
    owner: UUID
    generation: UUID
    previous: str | None = None

    def __post_init__(self) -> None:
        if not self.owner.int or not self.generation.int:
            raise ValueError("Missing enrollment")
        if self.previous is not None and not re.fullmatch("[0-9a-f]{64}", self.previous):
            raise ValueError("Invalid previous digest")

    def artifact(self, revision: Revision) -> bytes:
        """Package only the committed Python entry point and its own modules."""
        root = "administrative"
        files = revision.files(root)
        if root + "/__main__.py" not in files:
            raise ValueError("Missing publisher")
        target = io.BytesIO()
        with zipfile.ZipFile(target, "w") as archive:
            for path in sorted(files):
                name = path.removeprefix(root + "/")
                if not re.fullmatch(r"(?:[a-z_][a-z0-9_]*/)*[a-z_][a-z0-9_]*\.py", name):
                    raise ValueError("Unexpected publisher file")
                archive.writestr(zipfile.ZipInfo(name), revision.read(path).encode())
            manifest = {
                "revision": revision.commit,
                "owner": str(self.owner),
                "generation": str(self.generation),
            }
            archive.writestr(
                zipfile.ZipInfo("release.json"), json.dumps(manifest, sort_keys=True).encode()
            )
        data = target.getvalue()
        if len(data) > 95 * 1024:
            raise ValueError("Publisher exceeds allocation")
        return data

    def message(self, revision: Revision, action: Action) -> bytes:
        artifact = self.artifact(revision)
        request = {
            "version": 1,
            "action": action,
            "owner": str(self.owner),
            "generation": str(self.generation),
            "digest": hashlib.sha256(artifact).hexdigest(),
            "previous": self.previous,
            "artifact": base64.b64encode(artifact).decode("ascii") if action == "deploy" else "",
        }
        return json.dumps(request, sort_keys=True, separators=(",", ":")).encode("ascii")

    def operate(self, revision: Revision, action: Action) -> str:
        packet = self.message(revision, action)
        try:
            proc = subprocess.run(
                [*self.system.ssh(), COMMAND], input=packet, capture_output=True, timeout=60
            )
        except (OSError, subprocess.TimeoutExpired):
            raise RuntimeError("Publisher outcome unknown") from None
        for outcome in OUTCOMES[action]:
            if proc.returncode == 0 and proc.stdout == outcome.encode() + b"\n":
                return outcome
        raise RuntimeError("Publisher placement unverified")


@dataclass(frozen=True, slots=True)
class Report:
    revision: str
    action: Action
    scope: Scope
    operational: str
    administrative: str

    @property
    def success(self) -> bool:
        return all(
            status == "excluded" or status in OUTCOMES[self.action]
            for status in (self.operational, self.administrative)
        )

    def summary(self) -> str:
        return f"{self.action} {self.revision} operational={self.operational} administrative={self.administrative}"


def reconcile(
    revision: Revision,
    action: Action,
    *,
    operational: Component,
    administrative: Component,
    scope: Scope = "all",
) -> Report:
    """Preflight all selected targets first. Preserve observed results after partial work."""
    if action not in OUTCOMES or scope not in ("all", "operational", "administrative"):
        raise ValueError("Unknown placement selection")
    components = {"operational": operational, "administrative": administrative}
    selected = [name for name in components if scope in ("all", name)]
    statuses = {name: "pending" if name in selected else "excluded" for name in components}
    steps: tuple[Action, ...] = ("preflight", "deploy") if action == "deploy" else (action,)
    for step in steps:
        for name in selected:
            try:
                outcome = components[name](revision, step)
                if outcome not in OUTCOMES[step]:
                    raise ValueError
            except Exception:
                statuses[name] = "unverified" if step == "deploy" else "failed"
                return Report(
                    revision.commit,
                    action,
                    scope,
                    statuses["operational"],
                    statuses["administrative"],
                )
            statuses[name] = outcome
    return Report(
        revision.commit, action, scope, statuses["operational"], statuses["administrative"]
    )
