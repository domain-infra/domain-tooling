"""Check conditional writes without a real storage endpoint."""

import io

import pytest
from domain_config import Invalid
from domain_records.s3 import Response, Storage


class Objects:
    def __init__(self):
        self.version = '"version"'
        self.conditions: dict[str, str] = {}
        self.wire = b"first"
        self.body = io.BytesIO(self.wire)

    def get_object(self, *, Bucket: str, Key: str) -> Response:
        self.body = io.BytesIO(self.wire)
        return {"ContentLength": len(self.wire), "ETag": self.version, "Body": self.body}

    def put_object(self, *, Bucket: str, Key: str, Body: bytes, **conditions: str) -> object:
        self.conditions = conditions
        self.wire = Body
        return None


def test_scoped_sdk_access_requires_exact_preconditions():
    client = Objects()
    store = Storage("test", client)
    with pytest.raises(Invalid):
        store.read("record", 2)
    assert client.body.closed
    store.create("record", b"second")
    assert client.conditions == {"IfNoneMatch": "*"}
    with pytest.raises(Invalid):
        store.replace("record", b"first", b"third")
    assert client.wire == b"second"
    store.replace("record", b"second", b"third")
    assert client.conditions == {"IfMatch": client.version} and client.body.closed
    assert store.read("record", 10) == b"third"


@pytest.mark.parametrize("invalid", ["", "*", " * ", "a,b", "\nbad", "z" * 257])
def test_missing_or_wildcard_versions_refused(invalid: str):
    client = Objects()
    client.version = invalid
    with pytest.raises(Invalid):
        Storage("test", client).replace("record", b"first", b"changed")
    assert client.wire == b"first"
