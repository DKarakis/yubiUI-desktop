"""Device helpers executed inside the worker thread."""

import hashlib
from collections.abc import Callable
from typing import Any, TypeVar

from PySide6.QtCore import QCoreApplication
from yubikit.device import list_all_devices

T = TypeVar("T")


def device_fingerprint(device) -> str:
    """Derive a non-reported device identity from the serial, not the reader path."""
    serial = getattr(getattr(device, "info", None), "serial", None)
    if serial is not None:
        return hashlib.sha256(
            f"yubiUI device serial:{serial}".encode("ascii")
        ).hexdigest()
    return f"path:{device.fingerprint}"


def with_first_device(fn: Callable[[Any], T]) -> T:
    """Find the first YubiKey and pass it to ``fn``.

    The device object lives only within this worker-thread call; yubikit objects
    cannot be moved between threads.
    """
    devices = list_all_devices()
    if not devices:
        raise RuntimeError(
            QCoreApplication.translate(
                "DeviceOperations", "YubiKey bulunamadı — cihaz çıkarılmış olabilir."
            )
        )
    return fn(devices[0])


def with_device(fingerprint: str, fn: Callable[[Any], T]) -> T:
    """Run an operation only on the YubiKey selected in the user interface.

    While work is queued, the device can be removed, replaced, or reordered.
    Matching fingerprints is especially important to prevent destructive
    operations from targeting the wrong physical device.
    """
    devices = list_all_devices()
    matches = [
        device for device in devices if device_fingerprint(device) == fingerprint
    ]
    if len(matches) > 1:
        raise RuntimeError(
            QCoreApplication.translate(
                "DeviceOperations",
                "Aynı bağlantı kimliğine sahip birden fazla YubiKey var; cihaz kimliği doğrulanamadığı için işlem iptal edildi.",
            )
        )
    if not matches:
        raise RuntimeError(
            QCoreApplication.translate(
                "DeviceOperations",
                "İşlemin başlatıldığı YubiKey artık bağlı değil; güvenlik için işlem iptal edildi.",
            )
        )
    return fn(matches[0])
