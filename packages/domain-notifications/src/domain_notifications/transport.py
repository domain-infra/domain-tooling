"""Fixed provider POST with a private certificate for each end of the connection."""

import http.client
import ssl
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from uuid import UUID

from domain_config import HOST, NAME
from domain_config.statements import check

from .event import Channel
from .handoff import PATH, Dispatch

CONNECT_TIMEOUT = 2
WAKE_RECEIPT_TIMEOUT = 7


@dataclass(frozen=True, slots=True, repr=False)
class Identity:
    """Service-owned enrollment. Trust only the configured certificate of the other role."""

    certificate: Path
    key: Path
    peer: Path

    def context(self, *, server: bool) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_cert_chain(self.certificate, self.key)
        context.load_verify_locations(cafile=str(self.peer))
        context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        if not server:
            context.hostname_checks_common_name = False
        return context

    def require_peer(self, connection: ssl.SSLSocket | ssl.SSLObject) -> None:
        check(connection.context.verify_mode == ssl.CERT_REQUIRED)
        expected = ssl.PEM_cert_to_DER_cert(self.peer.read_text(encoding="ascii"))
        check(connection.getpeercert(binary_form=True) == expected)


@dataclass(frozen=True, slots=True, repr=False)
class Endpoint:
    """Construct from private operator configuration only. A notice never selects a URL."""

    provider: Channel
    host: str
    port: int
    identity: Identity
    now: Callable[[], int] = field(repr=False)

    def __post_init__(self) -> None:
        check(
            HOST.fullmatch(self.host) is not None
            and all(NAME.fullmatch(s) for s in self.host.split("."))
        )
        check(type(self.port) is int and 0 < self.port <= 65535)

    def post(self, request: Dispatch) -> UUID:
        request.require_current(self.provider, self.now())
        client = http.client.HTTPSConnection(
            self.host,
            self.port,
            context=self.identity.context(server=False),
            timeout=CONNECT_TIMEOUT,
        )
        try:
            client.connect()
            if not isinstance(client.sock, ssl.SSLSocket):
                raise ValueError("Provider TLS required")
            self.identity.require_peer(client.sock)
            request.require_current(self.provider, self.now())
            client.request(
                "POST",
                PATH,
                request.encode(),
                {"Content-Type": "application/json", "Connection": "close"},
            )
            if self.provider is Channel.WAKE:
                # The authenticated app rechecks the assignment and live duty through
                # its six-second local relay. Only the receipt needs this extra time.
                client.sock.settimeout(WAKE_RECEIPT_TIMEOUT)
            with client.getresponse() as response:
                expected = request.accepted()
                check(
                    response.status == 200
                    and response.getheader("Content-Type") == "application/json"
                )
                check(
                    response.getheader("Transfer-Encoding") is None
                    and response.getheader("Content-Encoding") is None
                )
                check(response.getheader("Content-Length") == str(len(expected)))
                check(response.read(len(expected) + 1) == expected)
                request.require_current(self.provider, self.now())
                return request.notice.identifier
        finally:
            client.close()
