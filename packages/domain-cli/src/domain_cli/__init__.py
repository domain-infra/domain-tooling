"""An independent Domain CLI. Only the embedding application may add local commands."""

from collections.abc import Callable, Mapping

from domain_cli import approvals, archive, configuration, health, monitor, notification
from domain_cli.interface import VERSION, Command, dispatch, refuse

__all__ = ["VERSION", "Command", "main", "refuse"]


def main(
    argv: list[str] | None = None,
    *,
    additional: Mapping[str, Command] | None = None,
    reviewer: Callable[[], str] | None = None,
) -> None:
    commands: dict[str, Command] = {
        "discover": Command(
            "List installed commands and their interfaces",
            lambda _: None,
            lambda _: {"commands": {k: c.describe() for k, c in commands.items()}},
        ),
        "approvals": approvals.command(reviewer),
        "archive": Command(
            "Verify or extract a previously retrieved archive", archive.arguments, archive.run
        ),
        "config": Command(
            "Install, refresh or verify a signed domain descriptor",
            configuration.arguments,
            configuration.run,
        ),
        "notification": Command(
            "Verify an owner notification", notification.arguments, notification.run
        ),
        "monitor": Command("Subscribe to signed health changes", monitor.arguments, monitor.run),
        "health": Command(
            "Interpret a signed health publication independently", health.arguments, health.run
        ),
    }
    if additional is not None:
        if commands.keys() & additional.keys():
            raise ValueError("Duplicate domain command")
        commands.update(additional)
    dispatch(argv, commands)
