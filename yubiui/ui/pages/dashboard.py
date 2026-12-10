"""Genel bakış sayfası: cihaz kimliği ve etkin uygulamalar."""

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
)
from yubikit.core.smartcard import SmartCardConnection
from yubikit.management import CAPABILITY, ManagementSession

from ..widgets import InfoGrid
from .base import BasePage

FORM_FACTOR_TR = {
    "USB_A_KEYCHAIN": "USB-A (anahtarlık)",
    "USB_A_NANO": "USB-A (nano)",
    "USB_C_KEYCHAIN": "USB-C (anahtarlık)",
    "USB_C_NANO": "USB-C (nano)",
    "USB_C_LIGHTNING": "USB-C + Lightning",
    "USB_A_BIO": "USB-A Bio",
    "USB_C_BIO": "USB-C Bio",
    "UNKNOWN": "Bilinmiyor",
}

CAPABILITY_TR = {
    CAPABILITY.OTP: "Yubico OTP",
    CAPABILITY.U2F: "FIDO U2F",
    CAPABILITY.FIDO2: "FIDO2",
    CAPABILITY.OATH: "OATH (TOTP/HOTP)",
    CAPABILITY.PIV: "PIV",
    CAPABILITY.OPENPGP: "OpenPGP",
    CAPABILITY.HSMAUTH: "YubiHSM Auth",
    CAPABILITY.FIDO_CCID: "FIDO (CCID)",
}


def _read_info(device):
    with device.open_connection(SmartCardConnection) as conn:
        with ManagementSession(conn) as mgmt:
            return device.name, mgmt.read_device_info()


class DashboardPage(BasePage):
    title = "Genel Bakış"
    subtitle = "Cihaz kimliği, firmware sürümü ve etkin uygulamalar"

    def build_ui(self, layout: QVBoxLayout) -> None:
        info_group = QGroupBox("Cihaz bilgileri")
        info_layout = QVBoxLayout(info_group)
        self.info = InfoGrid()
        self.name_v = self.info.add("Cihaz")
        self.serial_v = self.info.add("Seri numarası")
        self.fw_v = self.info.add("Firmware")
        self.form_v = self.info.add("Form faktörü")
        self.fips_v = self.info.add("FIPS")
        self.pin_complexity_v = self.info.add("PIN karmaşıklığı zorunlu")
        info_layout.addWidget(self.info)
        layout.addWidget(info_group)

        caps_group = QGroupBox("Etkin uygulamalar")
        caps_layout = QVBoxLayout(caps_group)
        self.caps_v = QLabel("—")
        self.caps_v.setTextFormat(Qt.TextFormat.PlainText)
        self.caps_v.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        self.caps_v.setWordWrap(True)
        caps_layout.addWidget(self.caps_v)
        layout.addWidget(caps_group)

        row = QHBoxLayout()
        refresh_btn = QPushButton("Yenile")
        refresh_btn.clicked.connect(self.refresh)
        row.addWidget(refresh_btn)
        recovery_btn = QPushButton("Kurtarma sihirbazı…")
        recovery_btn.setObjectName("recoveryWizardButton")
        recovery_btn.clicked.connect(lambda: self.window().show_recovery_wizard())
        row.addWidget(recovery_btn)
        row.addStretch(1)
        layout.addLayout(row)
        layout.addStretch(1)

    def refresh(self) -> None:
        self.run_op(_read_info, self._show)

    def _show(self, result) -> None:
        name, info = result
        self.name_v.setText(name)
        self.serial_v.setText(str(info.serial) if info.serial else "Bilinmiyor")
        self.fw_v.setText(info.version_name)
        self.form_v.setText(
            FORM_FACTOR_TR.get(info.form_factor.name, info.form_factor.name)
        )
        self.fips_v.setText("Evet" if info.is_fips else "Hayır")
        self.pin_complexity_v.setText("Evet" if info.pin_complexity else "Hayır")

        lines = []
        for transport, caps in info.supported_capabilities.items():
            names = [tr for cap, tr in CAPABILITY_TR.items() if cap in caps]
            lines.append(f"{transport.name}: {', '.join(names) if names else '—'}")
        self.caps_v.setText("\n".join(lines))
