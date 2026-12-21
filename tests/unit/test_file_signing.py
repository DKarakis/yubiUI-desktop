from threading import Event
from unittest.mock import Mock

import pytest

from yubiui.core import file_signing as files


@pytest.mark.parametrize("size", [0, 1, files.MAX_METADATA, files.MAX_METADATA + 1])
def test_signature_size(tmp_path, size):
    path = tmp_path / "signature"
    path.write_bytes(b"x" * size)
    if 0 < size <= files.MAX_METADATA:
        assert files.read_signature(path) == b"x" * size
    else:
        with pytest.raises(files.SigningError, match="^signature$"):
            files.read_signature(path)


@pytest.mark.parametrize("identity", ["", "-a", "a b", "x" * 255, "alice\n", "*"])
def test_invalid_identity(identity, key_line):
    with pytest.raises(files.SigningError, match="^identity$"):
        files.parse_signer(identity + " " + key_line(), identity)


def test_source_checks(tmp_path):
    source = tmp_path / "sample"
    source.write_bytes(b"data")
    link = tmp_path / "link"
    link.symlink_to(source)
    with pytest.raises(files.SigningError, match="^file$"):
        files.inspect_file(link, Event())
    stop = Event()
    stop.set()
    with pytest.raises(files.SigningError, match="^cancelled$"):
        files.inspect_file(source, stop)


@pytest.mark.parametrize(
    "outcome", ["device", "exists", "changed", "cancelled", "verify", "ok"]
)
def test_publish_only_verified_bytes(tmp_path, monkeypatch, key_line, outcome):
    source = tmp_path / "sample"
    source.write_bytes(b"data")
    stop = Event()
    doc = files.inspect_file(source, stop)
    key = files.agent.public_key(key_line(files.P384))
    monkeypatch.setattr(files, "_tool", lambda k: "ssh-keygen")
    monkeypatch.setattr(
        files,
        "available_keys",
        Mock(side_effect=[(1, [key]), (2 if outcome == "device" else 1, [key])]),
    )
    monkeypatch.setattr(files, "_stream", lambda *a, **kw: b"candidate")

    def verify(document, path, signer, cancel):
        assert document == doc and signer.key == key
        assert not doc.destination.exists()
        assert path.read_bytes() == b"candidate"
        if outcome == "exists":
            doc.destination.write_bytes(b"existing")
        if outcome == "changed":
            source.write_bytes(b"updated")
        if outcome == "cancelled":
            cancel.set()
        if outcome == "verify":
            raise files.SigningError("verify")

    monkeypatch.setattr(files, "verify", verify)

    def sign():
        files.sign(doc, "test", 1, key, stop)

    if outcome == "ok":
        sign()
        assert doc.destination.read_bytes() == b"candidate"
    else:
        with pytest.raises(files.SigningError, match=f"^{outcome}$"):
            sign()
        if outcome == "exists":
            assert doc.destination.read_bytes() == b"existing"
        else:
            assert not doc.destination.exists()
    assert not list(tmp_path.glob(".yubiui-*"))
