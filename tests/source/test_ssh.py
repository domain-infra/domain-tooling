"""Run the same synthetic enrollment checks against source and an isolated wheel."""

import base64
import unittest

from domain_config import Invalid
from domain_config.ssh import Destination, public_key


def record(algorithm: bytes = b"ssh-ed25519", size: int = 32) -> str:
    data = (
        len(algorithm).to_bytes(4, "big") + algorithm + size.to_bytes(4, "big") + bytes(range(32))
    )
    return "ssh-ed25519 " + base64.b64encode(data).decode("ascii")


class Enrollment(unittest.TestCase):
    def test_exact_record(self):
        self.assertEqual(public_key(record()), record())

    def test_reject_decorated_or_ambiguous_records(self):
        line = record()
        for bad in (
            None,
            line.encode(),
            "",
            "restrict " + line,
            line + " comment",
            line + "\n",
            line + "\n" + line,
            line + "=",
            line[:-1] + "!",
            record(b"ssh-unknown"),
            record(size=31),
        ):
            with self.assertRaises(Invalid):
                public_key(bad)

    def test_numeric_destinations(self):
        for address, port in (("192.0.2.17", 22), ("2001:db8::1", 65535), ("127.0.0.1", 1)):
            self.assertEqual(Destination.parse(address, port), Destination(address, port))

    def test_refuse_noncanonical_addresses(self):
        for address in (
            None,
            1,
            "0.0.0.0",
            "::",
            "224.1.2.3",
            "ff02::1",
            "localhost",
            "::1%x",
            "2001:0db8::1",
            "192.0.2.1\nHost other",
            "-p22",
        ):
            with self.assertRaises(Invalid):
                Destination.parse(address, 22)

    def test_refuse_non_integer_or_invalid_ports(self):
        for port in (False, True, 0, -1, 65536, "22", 22.0, None):
            with self.assertRaises(Invalid):
                Destination.parse("2001:db8::1", port)


if __name__ == "__main__":
    unittest.main()
