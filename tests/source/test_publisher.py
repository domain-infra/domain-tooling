"""Prove the server holds only its current assignment and never replaces other files."""

import os
import socket
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

import pytest
from domain_delegation import Indeterminate
from domain_delegation.enrollment import Enrollment, assignments
from domain_delegation.publisher import Service, ready
from domain_delegation.schema import Refused
from domain_delegation.transport import Publisher

from tools.installed_delegation import (
    CALLER,
    GENERATION,
    OWNER,
    ROUTE,
    LabGrantor,
    current,
    resolve,
)


@pytest.fixture
def service() -> Iterator[Service]:
    with TemporaryDirectory() as tmp:
        directory = Path(tmp).resolve() / "authorities"
        directory.mkdir(mode=0o755)
        (directory / str(OWNER)).mkdir(mode=0o711)
        enrollment = Enrollment(directory, os.geteuid())
        enrollment.record.write_bytes(assignments((current(),)))
        enrollment.record.chmod(0o644)
        yield Service(OWNER, GENERATION, enrollment)


def path(service: Service) -> Path:
    return service.enrollment.root / str(service.owner) / "operations.sock"


def test_exclusive_until_closed_and_restartable(service: Service):
    with service.listener() as listener:
        assert listener.getsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED) == 1
        with pytest.raises(BlockingIOError), service.listener():
            pytest.fail("two live publishers")
        assert path(service).is_socket()
    with service.listener():
        assert path(service).is_socket()


def test_protect_existing_listener_without_lock(service: Service):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as prior:
        prior.bind(str(path(service)))
        prior.listen()
        before = path(service).lstat()
        with pytest.raises(ValueError), service.listener():
            pytest.fail("live endpoint replaced")
        assert os.path.samestat(before, path(service).lstat())


@pytest.mark.parametrize("kind", ["regular", "link", "multiple", "directory"])
def test_unexpected_state_is_never_removed(service: Service, kind: str):
    node = path(service)
    if kind == "regular":
        node.touch()
    elif kind == "link":
        node.symlink_to("missing")
    elif kind == "multiple":
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as old:
            old.bind(str(node))
        (node.parent / "another").hardlink_to(node)
    else:
        node.mkdir()
    before = node.lstat()
    with pytest.raises(Refused), service.listener():
        pytest.fail("unexpected state accepted")
    assert os.path.samestat(before, node.lstat())


def test_replacement_rechecked_before_dispatch(service: Service):
    with service.listener() as listener, ThreadPoolExecutor(max_workers=1) as pool:
        listener.settimeout(3)
        request = pool.submit(service.accept, listener, resolve, LabGrantor())
        other = Publisher(replace(ROUTE, generation=uuid4()), os.geteuid())
        service.enrollment.record.write_bytes(assignments((other,)))
        with pytest.raises(Refused):
            service.enrollment.contact(other, replace(CALLER, route=other.route).query())
        request.result(timeout=4)
    with pytest.raises(ValueError), service.listener():
        pytest.fail("old assignment restarted")


def test_indeterminate_closes_only_one_connection(service: Service):
    def unavailable(uid: int):
        raise Indeterminate

    with service.listener() as listener, ThreadPoolExecutor(max_workers=1) as pool:
        listener.settimeout(3)
        owner = LabGrantor()
        request = pool.submit(service.accept, listener, unavailable, owner)
        with pytest.raises(Indeterminate):
            service.enrollment.contact(current(), CALLER.query())
        request.result(timeout=4)
        request = pool.submit(service.accept, listener, resolve, owner)
        assert service.enrollment.contact(current(), CALLER.query())["result"]
        request.result(timeout=4)


def test_readiness_is_a_single_fixed_message(service: Service):
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as manager:
        address = str(service.enrollment.root / "notify")
        manager.bind(address)
        manager.settimeout(3)
        ready(address)
        assert manager.recv(24) == b"READY=1"
        with pytest.raises(Refused):
            ready("relative")
