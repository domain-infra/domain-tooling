"""One request on an authenticated local owner socket, shared by the CLI and collector."""

import os
import re
import socket
import stat
from pathlib import Path

from domain_approvals import canonical
from domain_approvals.client import Message, decode

LOCAL = Path("/run/domain-owners")
SYSTEM = Path("/opt/domain-owners")


def exchange(directory: Path, resource: str, sent: Message) -> Message:
    if re.fullmatch(r"[a-z][a-z0-9-]{0,47}", resource) is None:
        raise ValueError
    info = directory.lstat()
    # Host root may be unmapped in the System's user namespace. Require
    # the administrator-provided read-only bind there, root ownership locally.
    protected = (
        bool(os.statvfs(directory).f_flag & os.ST_RDONLY)
        if directory == SYSTEM
        else info.st_uid == 0
    )
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_mode & 0o022
        or not protected
        or directory.resolve(strict=True) != directory
    ):
        raise ValueError
    target = directory / (resource + ".sock")
    if not stat.S_ISSOCK(target.lstat().st_mode):
        raise ValueError
    packet = canonical(sent).encode("ascii")
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as peer:
        peer.settimeout(5)
        peer.connect(str(target))
        if peer.send(packet) != len(packet):
            raise ValueError
        return decode(sent, peer.recv(4097))
