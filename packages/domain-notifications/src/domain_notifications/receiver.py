"""One private provider POST per mutually authenticated connection."""

import http.client
import socket
from collections.abc import Callable

from domain_config.statements import check

from .handoff import LIMIT, PATH
from .transport import Identity

type Accept = Callable[[bytes], bytes | None]


def receive(connection: socket.socket, identity: Identity, authority: str, accept: Accept) -> None:
    """Serve an already accepted socket under the service manager's per-call deadline."""
    context = identity.context(server=True)
    connection.settimeout(2)
    with context.wrap_socket(connection, server_side=True) as peer:
        identity.require_peer(peer)
        try:
            with peer.makefile("rb") as stream:
                check(stream.readline(128) == f"POST {PATH} HTTP/1.1\r\n".encode())
                headers = http.client.parse_headers(stream)
                names = {k.lower() for k in headers}
                check(not headers.defects and len(headers) == len(names))
                check(
                    names
                    <= {"host", "connection", "accept-encoding", "content-type", "content-length"}
                )
                check(headers.get("Host") == authority and headers.get("Connection") == "close")
                check(headers.get("Accept-Encoding", "identity") == "identity")
                check(headers.get("Content-Type") == "application/json")
                length = headers.get("Content-Length", "")
                size = int(length)
                check(0 < size <= LIMIT and str(size) == length)
                body = stream.read(size)
                check(len(body) == size)
                response = accept(body)
                if response is None:
                    peer.sendall(
                        b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                    )
                    return
                check(0 < len(response) <= LIMIT)
        except Exception:
            peer.sendall(
                b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            )
            return
        peer.sendall(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {len(response)}\r\n\r\n".encode()
            + response
        )
