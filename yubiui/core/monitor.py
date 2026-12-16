"""YubiKey insertion and removal detection.

Periodic polling runs through the worker pool so it cannot overlap an active
device operation. The ``changed`` signal is emitted when the device fingerprint
changes.

IMPORTANT: yubikit device objects are PyO3 ``unsendable`` objects. They must be
used and dropped only on the thread that created them. The monitor therefore
returns plain ``ConnectedDevice`` data to the GUI, and pages re-enumerate the
device inside the worker thread for every operation.
"""

from collections import Counter
from dataclasses import dataclass

from PySide6.QtCore import QObject, QTimer, Signal
from yubikit.device import list_all_devices

from .ops import device_fingerprint
from .worker import run_task


@dataclass(frozen=True)
class ConnectedDevice:
    fingerprint: str
    name: str
    suffix: str = ""


def _poll_devices() -> tuple[ConnectedDevice, ...]:
    devices = list_all_devices()
    serials = [str(device.info.serial or "") for device in devices]
    # Reveal only as many trailing digits as needed to distinguish serials.
    width = 4
    while len({serial[-width:] for serial in serials}) < len(set(serials)):
        width += 1
    result = []
    for device, serial in zip(devices, serials):
        suffix = serial[-width:]
        result.append(ConnectedDevice(device_fingerprint(device), device.name, suffix))
    return tuple(result)


class DeviceMonitor(QObject):
    devices_changed = Signal()
    changed = Signal(object)  # ConnectedDevice | None

    def __init__(self, interval_ms: int = 1500, parent: QObject | None = None):
        super().__init__(parent)
        self.devices: tuple[ConnectedDevice, ...] = ()
        self._selectable: dict[str, ConnectedDevice] = {}
        self._device: ConnectedDevice | None = None
        self._polling = False
        self._timer = QTimer(self)
        self._timer.setInterval(interval_ms)
        self._timer.timeout.connect(self.poll)

    @property
    def device(self) -> ConnectedDevice | None:
        return self._device

    def start(self) -> None:
        self._timer.start()
        self.poll()

    def stop(self) -> None:
        self._timer.stop()

    def poll(self) -> None:
        if self._polling:
            return
        self._polling = True
        run_task(_poll_devices, self._on_result, self._on_error)

    def can_select(self, fingerprint: str) -> bool:
        return fingerprint in self._selectable

    def select(self, fingerprint: str) -> None:
        device = self._selectable.get(fingerprint)
        if device is not None and device != self._device:
            self._device = device
            self.changed.emit(device)

    def _on_result(self, devices: tuple[ConnectedDevice, ...]) -> None:
        self._polling = False
        # Keep rows in connection order even if enumeration order changes.
        order = {d.fingerprint: i for i, d in enumerate(self.devices)}
        devices = tuple(
            sorted(devices, key=lambda d: order.get(d.fingerprint, len(self.devices)))
        )
        if devices == self.devices:
            return
        previous = self._device.fingerprint if self._device else None
        self.devices = devices
        counts = Counter(d.fingerprint for d in devices)
        self._selectable = {
            d.fingerprint: d for d in devices if counts[d.fingerprint] == 1
        }
        selected = (
            previous
            if previous in self._selectable
            else next(iter(self._selectable), None)
        )
        self._device = self._selectable[selected] if selected is not None else None
        self.devices_changed.emit()
        if previous != selected:
            self.changed.emit(self._device)

    def _on_error(self, _message: str) -> None:
        self._polling = False
