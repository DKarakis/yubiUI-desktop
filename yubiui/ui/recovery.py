"""Read-only recovery planning wizard for two YubiKeys."""

from PySide6.QtCore import QCoreApplication, Qt
from PySide6.QtWidgets import (
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWizard,
    QWizardPage,
)

from ..core.ops import with_device
from ..core.recovery import read_recovery_profile, recovery_plan
from .widgets import error_box


class RecoveryDevicePage(QWizardPage):
    def __init__(self, wizard: "RecoveryWizard", role: str):
        super().__init__(wizard)
        self.recovery = wizard
        self.role = role
        source = role == "source"
        self.setTitle(
            QCoreApplication.translate("RecoveryDevicePage", "1. Günlük anahtarı tanı")
            if source
            else QCoreApplication.translate(
                "RecoveryDevicePage", "2. Yedek anahtarı tanı"
            )
        )
        self.setSubTitle(
            QCoreApplication.translate(
                "RecoveryDevicePage",
                "Günlük kullandığın YubiKey'i tak ve bilgilerini oku.",
            )
            if source
            else QCoreApplication.translate(
                "RecoveryDevicePage",
                "Günlük anahtarı çıkarıp yedek anahtarı tak. Aynı cihaz kabul edilmez.",
            )
        )
        layout = QVBoxLayout(self)
        explanation = QLabel(
            QCoreApplication.translate(
                "RecoveryDevicePage",
                "Bu sihirbaz cihazlara yazmaz; PIN, parola veya private key istemez. Bilgiler yalnızca bu pencere açıkken bellekte tutulur. Hesap adları ve seri numarası kurtarma planına eklenmez.",
            )
        )
        explanation.setWordWrap(True)
        explanation.setObjectName("pageSubtitle")
        layout.addWidget(explanation)
        self.current = QLabel()
        self.current.setTextFormat(Qt.TextFormat.PlainText)
        self.current.setWordWrap(True)
        layout.addWidget(self.current)
        self.profile = QLabel(
            QCoreApplication.translate(
                "RecoveryDevicePage", "Henüz cihaz bilgisi alınmadı."
            )
        )
        self.profile.setTextFormat(Qt.TextFormat.PlainText)
        self.profile.setWordWrap(True)
        layout.addWidget(self.profile)
        self.scan_button = QPushButton(
            QCoreApplication.translate("RecoveryDevicePage", "Cihaz bilgilerini oku")
        )
        self.scan_button.setObjectName("primary")
        self.scan_button.clicked.connect(lambda: self.recovery.capture(self.role))
        layout.addWidget(self.scan_button, 0, Qt.AlignmentFlag.AlignLeft)
        layout.addStretch(1)

    def set_current(self, device) -> None:
        self.current.setText(
            QCoreApplication.translate("RecoveryDevicePage", "Takılı: {0}").format(
                device.name
            )
            if device
            else QCoreApplication.translate("RecoveryDevicePage", "YubiKey bekleniyor…")
        )
        self.scan_button.setEnabled(device is not None and not self.recovery.busy)
        self.completeChanged.emit()

    def set_busy(self) -> None:
        self.scan_button.setEnabled(
            self.recovery.current is not None and not self.recovery.busy
        )
        self.completeChanged.emit()

    def set_profile(self, profile: dict | None) -> None:
        self.profile.setText(
            QCoreApplication.translate(
                "RecoveryDevicePage", "{0} · {1}\nBilgiler yalnızca bellekte."
            ).format(profile["name"], profile["firmware"])
            if profile
            else QCoreApplication.translate(
                "RecoveryDevicePage", "Henüz cihaz bilgisi alınmadı."
            )
        )
        self.completeChanged.emit()

    def isComplete(self) -> bool:
        if self.recovery.busy or self.role not in self.recovery.profiles:
            return False
        return self.role == "source" or self.recovery.has_two_devices()


class RecoverySummaryPage(QWizardPage):
    def __init__(self, wizard: "RecoveryWizard"):
        super().__init__(wizard)
        self.recovery = wizard
        self.setTitle(
            QCoreApplication.translate(
                "RecoverySummaryPage", "3. Karşılaştırma ve kurtarma planı"
            )
        )
        self.setSubTitle(
            QCoreApplication.translate(
                "RecoverySummaryPage",
                "Bu adımlar yol gösterir; sihirbaz cihazlara yazmaz.",
            )
        )
        layout = QVBoxLayout(self)
        self.text = QPlainTextEdit()
        self.text.setObjectName("recoveryPlan")
        self.text.setReadOnly(True)
        layout.addWidget(self.text)
        self.setFinalPage(True)

    def initializePage(self) -> None:
        if self.recovery.has_two_devices():
            plan = recovery_plan(
                self.recovery.profiles["source"], self.recovery.profiles["target"]
            )
            self.text.setPlainText(plan)


class RecoveryWizard(QWizard):
    def __init__(self, parent, monitor):
        super().__init__(parent)
        self.monitor = monitor
        self.current = monitor.device
        self.profiles: dict[str, dict] = {}
        self.busy = False
        self._busy_role: str | None = None
        self._busy_fingerprint: str | None = None
        self._closing = False
        self.setWindowTitle(
            QCoreApplication.translate("RecoveryWizard", "Kurtarma sihirbazı")
        )
        self.setWizardStyle(QWizard.WizardStyle.ClassicStyle)
        self.setOption(QWizard.WizardOption.NoCancelButtonOnLastPage, True)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.resize(760, 620)
        self.source_page = RecoveryDevicePage(self, "source")
        self.target_page = RecoveryDevicePage(self, "target")
        self.summary_page = RecoverySummaryPage(self)
        self._pages = {"source": self.source_page, "target": self.target_page}
        self.addPage(self.source_page)
        self.addPage(self.target_page)
        self.addPage(self.summary_page)
        self.setButtonText(
            QWizard.WizardButton.NextButton,
            QCoreApplication.translate("RecoveryWizard", "İleri"),
        )
        self.setButtonText(
            QWizard.WizardButton.BackButton,
            QCoreApplication.translate("RecoveryWizard", "Geri"),
        )
        self.setButtonText(
            QWizard.WizardButton.CancelButton,
            QCoreApplication.translate("RecoveryWizard", "Kapat"),
        )
        self.setButtonText(
            QWizard.WizardButton.FinishButton,
            QCoreApplication.translate("RecoveryWizard", "Kapat"),
        )
        self.monitor.changed.connect(self._device_changed)
        self.finished.connect(self._mark_closed)
        self.destroyed.connect(self._mark_closed)
        self._device_changed(self.current)

    def has_two_devices(self) -> bool:
        source = self.profiles.get("source")
        target = self.profiles.get("target")
        return bool(source and target and source["device_id"] != target["device_id"])

    def _device_changed(self, device) -> None:
        if self._closing:
            return
        self.current = device
        for page in self._pages.values():
            page.set_current(device)

    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        for page in self._pages.values():
            page.set_busy()
        self.button(QWizard.WizardButton.BackButton).setEnabled(not busy)

    def capture(self, role: str) -> None:
        if self.busy or self._closing or self.current is None:
            return
        self.profiles.pop(role, None)
        self._pages[role].set_profile(None)
        self._pages[role].profile.setText(
            QCoreApplication.translate("RecoveryWizard", "Cihaz okunuyor…")
        )
        self._busy_role = role
        self._busy_fingerprint = self.current.fingerprint
        expected = self._busy_fingerprint
        self._set_busy(True)

        def done(profile: dict) -> None:
            if self._closing:
                return
            self._set_busy(False)
            self._pages[role].set_profile(None)
            self._busy_role = None
            self._busy_fingerprint = None
            if self.current is None or self.current.fingerprint != expected:
                error_box(
                    self,
                    QCoreApplication.translate("RecoveryWizard", "Kurtarma sihirbazı"),
                    QCoreApplication.translate(
                        "RecoveryWizard", "Cihaz değişti; cihazı yeniden oku."
                    ),
                )
                return
            if profile.get("device_id") != expected:
                error_box(
                    self,
                    QCoreApplication.translate("RecoveryWizard", "Kurtarma sihirbazı"),
                    QCoreApplication.translate(
                        "RecoveryWizard", "Okunan cihaz değişti; yeniden dene."
                    ),
                )
                return
            if (
                role == "target"
                and self.profiles.get("source", {}).get("device_id") == expected
            ):
                error_box(
                    self,
                    QCoreApplication.translate("RecoveryWizard", "Kurtarma sihirbazı"),
                    QCoreApplication.translate(
                        "RecoveryWizard",
                        "Bu cihaz günlük anahtar olarak seçildi. Yedek YubiKey'i tak.",
                    ),
                )
                return
            self.profiles[role] = profile
            self._pages[role].set_profile(profile)

        def fail(message: str) -> None:
            if self._closing:
                return
            self._set_busy(False)
            self._pages[role].set_profile(None)
            self._busy_role = None
            self._busy_fingerprint = None
            if self.current is not None and self.current.fingerprint == expected:
                error_box(
                    self,
                    QCoreApplication.translate("RecoveryWizard", "Cihaz okunamadı"),
                    message,
                )

        from ..core import worker

        worker.run_task(
            lambda: with_device(expected, read_recovery_profile), done, fail
        )

    def _mark_closed(self, *_args) -> None:
        self._closing = True
        self.profiles.clear()
        self.current = None
        self._busy_role = None
        self._busy_fingerprint = None

    def closeEvent(self, event) -> None:
        self._mark_closed()
        super().closeEvent(event)
