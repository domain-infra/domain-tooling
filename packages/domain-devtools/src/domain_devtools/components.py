"""Check delegated operations against an owner-controlled Git repository."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from domain_devtools.administration import Revision, repository_path

type Operation = Literal["review", "merge", "qualify", "deploy"]


@dataclass(frozen=True, slots=True)
class Component:
    """Paths are literal files or directories. Dependencies name other components."""

    name: str
    inputs: tuple[str, ...]
    requires: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class OperationScope:
    """The owner computes this value before review and again at execution."""

    operation: Operation
    base: Revision
    candidate: Revision
    selected: frozenset[str]
    affected: frozenset[str]

    @property
    def required(self) -> frozenset[str]:
        return self.affected | self.selected


def _affected(components: tuple[Component, ...], paths: tuple[str, ...]) -> frozenset[str]:
    names = frozenset(c.name for c in components)
    if not names or len(names) != len(components):
        raise ValueError("Expected distinct components")
    for item in components:
        if not item.name or not item.inputs or not names.issuperset(item.requires):
            raise ValueError("Incomplete component declaration")
        for source in item.inputs:
            repository_path(source)

    affected: set[str] = set()
    for path in paths:
        users = {
            item.name
            for item in components
            for source in item.inputs
            if path == source or path.startswith(source + "/")
        }
        if not users:
            return names
        affected.update(users)

    # Propagate shared changes through all consumers, including cycles.
    while True:
        consumers = {c.name for c in components if not affected.isdisjoint(c.requires)}
        if consumers <= affected:
            return frozenset(affected)
        affected.update(consumers)


def scope(
    components: tuple[Component, ...],
    operation: Operation,
    base: Revision,
    candidate: Revision,
    selected: frozenset[str] | None = None,
) -> OperationScope:
    """Use the owner's baseline, current declarations and actual Git objects."""
    if operation not in ("review", "merge", "qualify", "deploy"):
        raise ValueError("Unknown operation")
    names = frozenset(c.name for c in components)
    if selected is not None and (not selected or not names.issuperset(selected)):
        raise ValueError("Unknown component selection")
    changed = _affected(components, candidate.changes_since(base))
    if selected is None:
        selected = names if operation == "deploy" or not changed else changed
    return OperationScope(operation, base, candidate, selected, changed)


def execute[T](
    expected: OperationScope,
    *,
    current: Callable[[], OperationScope],
    grants: Callable[[OperationScope], frozenset[str]],
    effect: Callable[[OperationScope], T],
) -> T:
    """Call only inside the authority's serialized operation, using its own callbacks."""
    actual = current()
    if actual != expected or not actual.required.issubset(grants(actual)):
        raise PermissionError("Component operation refused")
    return effect(actual)
