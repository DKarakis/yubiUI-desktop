"""Diagnostic reports without identities, secrets, or device serial numbers."""

import platform
from datetime import datetime, timezone
from importlib.metadata import version

from yubikit.core.smartcard import SmartCardConnection
from yubikit.management import CAPABILITY, ManagementSession

from yubiui import __version__

from .audit import security_audit


def system_diagnostics() -> dict:
    return {
        "schema_version": 1,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "application": {
            "name": "yubiUI",
            "version": __version__,
            "python": platform.python_version(),
            "pyside6": version("PySide6"),
            "yubikit": version("yubikit"),
        },
        "system": {
            "os": platform.system(),
            "os_version": platform.mac_ver()[0],
            "architecture": platform.machine(),
        },
        "device": {"connected": False},
    }


def _capabilities(capabilities) -> dict:
    return {
        "value": int(capabilities),
        "names": [cap.name for cap in CAPABILITY if cap & capabilities],
    }


def device_diagnostics(device) -> dict:
    device_report = {"connected": True, "name": device.name}
    try:
        with device.open_connection(SmartCardConnection) as conn:
            with ManagementSession(conn) as mgmt:
                info = mgmt.read_device_info()
        device_report.update(
            {
                "firmware": info.version_name,
                "form_factor": info.form_factor.name,
                "fips": info.is_fips,
                "configuration_locked": info.is_locked,
                "supported_capabilities": {
                    transport.name: _capabilities(caps)
                    for transport, caps in info.supported_capabilities.items()
                },
                "enabled_capabilities": {
                    transport.name: _capabilities(caps)
                    for transport, caps in info.config.enabled_capabilities.items()
                },
            }
        )
    except Exception as exc:
        device_report["management_error_type"] = type(exc).__name__

    try:
        checks = security_audit(device)
        findings = [
            {
                "level": check["level"],
                "title": check["title"],
                "target": check["target"],
            }
            for check in checks
        ]
    except Exception as exc:
        findings = []
        device_report["audit_error_type"] = type(exc).__name__
    return {"device": device_report, "security_checks": findings}
