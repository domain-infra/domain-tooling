"""Check that missing seed tooling is reported before guest state is created."""

from pathlib import Path

from domain_devtools.guest import digest, prepare

if __name__ == "__main__":
    image = Path("base")
    image.write_bytes(b"example")
    image.chmod(0o400)
    try:
        prepare(image, digest(image), Path("guest"), 30222)
    except RuntimeError as refusal:
        assert "domain-devtools[guest]" in str(refusal)
        assert not Path("guest").exists()
    else:
        raise AssertionError("Missing guest dependency accepted")
