"""Conditional in-memory storage shared by owner contract tests."""


class Memory:
    def __init__(self):
        self.objects: dict[str, bytes] = {}
        self.online = True

    def create(self, key: str, wire: bytes):
        if key in self.objects:
            raise FileExistsError
        self.objects[key] = wire

    def replace(self, key: str, expected: bytes, wire: bytes) -> None:
        if self.objects[key] != expected:
            raise FileExistsError
        self.objects[key] = wire

    def read(self, key: str, limit: int) -> bytes:
        if not self.online:
            raise OSError
        return self.objects[key][: limit + 1]
