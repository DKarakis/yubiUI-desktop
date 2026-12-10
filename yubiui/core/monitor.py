"""YubiKey takma/çıkarma algılama.

Periyodik yoklama worker havuzu üzerinden yapılır; böylece süren bir cihaz
işlemiyle çakışmaz. Cihaz kimliği (fingerprint) değiştiğinde ``changed``
sinyali yayılır.

ÖNEMLİ: yubikit'in cihaz nesneleri PyO3 ``unsendable``dır — yalnızca
oluşturuldukları thread'de kullanılabilir ve düşürülebilirler. Bu yüzden
monitör GUI'ye cihaz nesnesi yerine düz veri (ConnectedDevice) döndürür;
sayfalar her işlemde cihazı worker thread'de yeniden numaralandırır.
"""

from dataclasses import dataclass

from PySide6.QtCore import QObject, QTimer, Signal
from yubikit.device import list_all_devices

from .ops import device_fingerprint
from .worker import run_task


@dataclass(frozen=True)
class ConnectedDevice:
    fingerprint: str
    name: str


def _poll_device() -> ConnectedDevice | None:
    devices = list_all_devices()
    if not devices:
        return None
    device = devices[0]
    return ConnectedDevice(fingerprint=device_fingerprint(device), name=device.name)


class DeviceMonitor(QObject):
    changed = Signal(object)  # ConnectedDevice | None

    def __init__(self, interval_ms: int = 1500, parent: QObject | None = None):
        super().__init__(parent)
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
        run_task(_poll_device, self._on_result, self._on_error)

    def _on_result(self, device: ConnectedDevice | None) -> None:
        self._polling = False
        old = self._device.fingerprint if self._device else None
        new = device.fingerprint if device else None
        self._device = device
        if old != new:
            self.changed.emit(device)

    def _on_error(self, _message: str) -> None:
        self._polling = False
