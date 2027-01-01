"""Exercise a publisher and a separate client with only the installed delegation wheel."""

import os
import subprocess
import sys
from importlib.util import find_spec
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID

import domain_delegation
from domain_delegation import Caller, Invocation, Operation, Route, Ticket
from domain_delegation.enrollment import Enrollment, assignments
from domain_delegation.publisher import Service
from domain_delegation.relay import Relay
from domain_delegation.schema import Message, Refused, check, mapping, sequence
from domain_delegation.transport import Publisher, exchange

OWNER, GENERATION, ACTOR, CONSUMER, REVIEWER, POLICY, REQUEST = (UUID(int=n) for n in range(1, 8))
ROUTE = Route(OWNER, GENERATION, "workspace", "build")
CALLER = Caller(ROUTE, ACTOR)
OFFER: Message = {
    "operation": "lease",
    "revision": str(POLICY),
    "description": "Reserve an isolated build slot",
    "responsible": {"kind": "group", "id": str(REVIEWER)},
    "eligibility": "requestable",
    "approval": "required",
    "lifetime": "lease",
    "renewable": False,
    "inputs": {"seconds": {"type": "integer", "min": 1, "max": 60}},
    "requires": [],
}


class LabGrantor:
    """A synthetic request queue. No storage, credentials or external effects."""

    def __init__(self) -> None:
        self.calls: list[Invocation] = []
        self.state = "pending"

    def describe(self, caller: Caller) -> tuple[Operation, ...]:
        return (Operation(OFFER),) if caller == CALLER else ()

    def authorize(self, request: Invocation) -> bool:
        return request.consumer == CONSUMER and request.ticket.caller == CALLER

    def request(self, request: Invocation) -> Message:
        check(self.authorize(request) and request.offer == Operation(OFFER))
        self.calls.append(request)
        return self.status(request.ticket)

    def status(self, ticket: Ticket) -> Message:
        check(len(self.calls) == 1 and self.calls[0].ticket == ticket)
        return {
            "operation": "lease",
            "revision": str(POLICY),
            "consumer": str(CONSUMER),
            "state": self.state,
            "deadline": 100,
            "reference": None,
            "use": None,
        }

    def cancel(self, ticket: Ticket) -> Message:
        self.status(ticket)
        self.state = "cancelled"
        return self.status(ticket)


def current() -> Publisher:
    return Publisher(ROUTE, os.geteuid())


def resolve(uid: int) -> UUID:
    check(uid == os.getuid())
    return ACTOR


def client(root: Path) -> None:
    def call(packet: Message) -> Message:
        return exchange(current, packet, root=root, administrator=os.getuid())

    descriptions = sequence(call(CALLER.query())["result"], 1)
    offer = Operation(mapping(descriptions[0]))
    packet = CALLER.request(REQUEST, offer, CONSUMER, {"seconds": 30})
    for invalid in [
        packet | {"identity": str(REVIEWER)},
        packet | {"consumer": str(ACTOR)},
        packet | {"revision": str(REQUEST)},
        packet | {"task": "deploy"},
    ]:
        try:
            call(invalid)
        except Refused:
            continue
        raise AssertionError("Invalid delegation accepted")
    for request, state in [
        (packet, "pending"),
        (CALLER.query("status", REQUEST), "pending"),
        (CALLER.query("cancel", REQUEST), "cancelled"),
    ]:
        check(mapping(call(request)["result"])["state"] == state)


def installed() -> None:
    check(Path(domain_delegation.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()))
    for module in ("domain_system", "domain_approvals", "domain_devtools"):
        check(find_spec(module) is None)
    if len(sys.argv) == 2:
        client(Path(sys.argv[1]))
        return
    owner = LabGrantor()
    with TemporaryDirectory() as tmp:
        root = Path(tmp).resolve() / "authorities"
        root.mkdir(mode=0o755)
        (root / str(OWNER)).mkdir(mode=0o700)
        enrollment = Enrollment(root, os.geteuid())
        enrollment.record.write_bytes(assignments((current(),)))
        enrollment.record.chmod(0o644)
        service = Service(OWNER, GENERATION, enrollment)
        check(
            Relay(service).authorize(
                Invocation(
                    Ticket(CALLER, REQUEST),
                    CONSUMER,
                    Operation(OFFER),
                    Operation(OFFER).bind({"seconds": 30}),
                )
            )
        )
        with service.listener() as listener:
            listener.settimeout(5)
            with subprocess.Popen(
                [sys.executable, "-IB", str(Path(__file__).resolve()), str(root)],
                cwd=root,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ) as child:
                try:
                    for _ in range(8):
                        service.accept(listener, resolve, owner)
                    check(child.wait(timeout=5) == 0)
                finally:
                    if child.poll() is None:
                        child.kill()
        check(
            len(owner.calls) == 1
            and owner.calls[0].terms == (("seconds", 30),)
            and owner.state == "cancelled"
        )


if __name__ == "__main__":
    installed()
    print("Installed delegation contract verified")
