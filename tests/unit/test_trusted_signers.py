import json
from unittest.mock import Mock

import pytest
from PySide6.QtCore import QSettings

from yubiui.core.file_signing import SigningError, parse_signer
from yubiui.core.trusted_signers import TrustedSigners


@pytest.fixture
def directory():
    data = {}
    settings = Mock(spec=QSettings)
    settings.status.return_value = QSettings.Status.NoError
    settings.value.side_effect = data.get
    settings.setValue.side_effect = data.__setitem__
    return TrustedSigners(settings)


def test_round_trip(directory, key_line):
    first = parse_signer(key_line() + " omitted comment", "local")
    second = parse_signer(key_line(value=2), "local")
    assert directory.entries() == []
    for entry in (first, first, second):
        directory.update(entry)
    assert directory.entries() == [first, second]
    assert json.loads(directory.settings.value("file_signing/signers")) == [
        {"identity": "local", "key": item.key.line} for item in (first, second)
    ]
    directory.update(first, remove=True)
    assert directory.entries() == [second]
    with pytest.raises(SigningError, match="^directory$"):
        directory.update(first, remove=True)
    assert directory.entries() == [second]


def test_named_rotation_requires_removal(directory, key_line):
    a, b = [parse_signer("alice " + key_line(value=i), "alice") for i in (1, 2)]
    bob = parse_signer("bob " + key_line(), "bob")
    directory.update(a)
    directory.update(bob)
    directory.update(a)
    with pytest.raises(SigningError, match="^rotation$"):
        directory.update(b)
    assert directory.entries() == [a, bob]
    directory.update(a, remove=True)
    directory.update(b)
    assert directory.entries() == [bob, b]


def test_reject_corruption(directory, key_line):
    record = {"identity": "alice", "key": key_line()}
    for data in (
        {},
        None,
        [[]],
        [{}],
        [record, record],
        [record, dict(record, key=key_line(value=2))],
        [dict(record, identity=1)],
        [dict(record, key=42)],
        [dict(record, key=key_line() + " comment")],
        [dict(record, key="broken")],
    ):
        raw = json.dumps(data)
        directory.settings.setValue(directory.SETTING, raw)
        with pytest.raises(SigningError, match="^directory$"):
            directory.entries()
        assert directory.settings.value(directory.SETTING) == raw


@pytest.mark.parametrize("writing", [True, False])
def test_sync_failure(writing, key_line):
    settings = Mock(spec=QSettings)
    settings.value.return_value = "[]"
    settings.status.side_effect = ([QSettings.Status.NoError] if writing else []) + [
        QSettings.Status.AccessError
    ]
    with pytest.raises(SigningError, match="^directory$"):
        TrustedSigners(settings).update(parse_signer(key_line(), "local"))
    assert settings.sync.call_count == 1 + writing
    assert settings.setValue.call_count == int(writing)


def test_duplicate_local_record(directory, key_line):
    record = {"identity": "local", "key": key_line()}
    directory.settings.setValue(directory.SETTING, json.dumps([record, record]))
    with pytest.raises(SigningError, match="^directory$"):
        directory.entries()


@pytest.mark.parametrize("field", ["key", "identity"])
def test_invalid_types_rejected_before_parsing(directory, key_line, field, monkeypatch):
    record = {"identity": "local", "key": key_line()}
    record[field] = 42
    directory.settings.setValue(directory.SETTING, json.dumps([record]))
    parser = Mock()
    monkeypatch.setattr("yubiui.core.trusted_signers.parse_signer", parser)
    with pytest.raises(SigningError, match="^directory$"):
        directory.entries()
    parser.assert_not_called()
