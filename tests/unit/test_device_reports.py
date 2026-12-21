from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from yubiui.core import audit, diagnostics, recovery


def test_unavailable_apps_are_not_reported_healthy():
    device = Mock()
    device.open_connection.side_effect = OSError("offline")
    results = audit.security_audit(device)
    assert len(results) == 4
    assert all(
        item["level"] == "info" and item["detail"] == "offline" for item in results
    )


@pytest.mark.parametrize(
    ("key", "certificate", "expected"),
    [
        (True, True, "Anahtar + sertifika"),
        (True, False, "Yalnızca anahtar"),
        (False, True, "Yalnızca sertifika"),
        (False, False, "Boş"),
    ],
)
def test_slot_inventory(key, certificate, expected):
    piv = Mock()
    if not key:
        piv.get_slot_metadata.side_effect = recovery.ApduError(
            b"", recovery.SW.FILE_NOT_FOUND
        )
    if not certificate:
        piv.get_certificate.side_effect = recovery.ApduError(
            b"", recovery.SW.REFERENCE_DATA_NOT_FOUND
        )
    assert recovery._slot_state(piv, recovery.SLOT.SIGNATURE) == expected


@pytest.mark.parametrize("defaults", [True, False])
def test_audit_priorities(monkeypatch, defaults):
    def session(name):
        factory = MagicMock()
        monkeypatch.setattr(audit, name, factory)
        return factory.return_value.__enter__.return_value

    piv = session("PivSession")
    piv.get_pin_metadata.return_value = SimpleNamespace(
        default_value=defaults, attempts_remaining=1 if defaults else 3
    )
    piv.get_puk_metadata.return_value.default_value = defaults
    piv.get_management_key_metadata.return_value.default_value = defaults
    certs = []
    for days in (-1, 15, 60):
        cert = Mock()
        cert.not_valid_after_utc = datetime.now(timezone.utc) + timedelta(days=days)
        cert.subject.rfc4514_string.return_value = "demo"
        certs.append(cert)
    piv.get_certificate.side_effect = [*certs, OSError()]
    session("Ctap2Session").get_info.return_value = {
        "options": {"clientPin": not defaults, "rk": True, "alwaysUv": not defaults},
        "min_pin_length": 3 if defaults else 4,
    }
    session("ClientPin").get_pin_retries.return_value = (2, 8)
    session("OathSession").has_key = not defaults
    pgp = session("OpenPgpSession")
    pgp.get_pin_status.return_value = SimpleNamespace(
        attempts_user=1 if defaults else 3, attempts_admin=3
    )
    pgp.get_key_information.return_value = {ref: True for ref, _ in audit.OPENPGP_SLOTS}
    pgp.get_uif.return_value = audit.UIF.OFF if defaults else audit.UIF.ON
    checks = audit.security_audit(MagicMock())
    levels = [item["level"] for item in checks]
    assert levels == sorted(levels, key=["risk", "warning", "info", "good"].index)
    assert levels.count("risk") == (7 if defaults else 1)
    assert levels.count("warning") == 2
    assert not any("denetlenemedi" in item["title"] for item in checks)


def test_diagnostics_discards_raw_errors():
    device = Mock()
    device.name = "test device"
    device.open_connection.side_effect = OSError("private detail")
    report = diagnostics.device_diagnostics(device)
    assert report["device"]["management_error_type"] == "OSError"
    assert "private detail" not in str(report)
    assert len(report["security_checks"]) == 4
