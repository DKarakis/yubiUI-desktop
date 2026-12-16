"""Overview page: device identity and enabled applications."""

from PySide6.QtCore import QT_TRANSLATE_NOOP, QCoreApplication, Qt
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

FORM_FACTOR_LABELS = {
    "USB_A_KEYCHAIN": QT_TRANSLATE_NOOP("DashboardPage", "USB-A (anahtarlık)"),
    "USB_A_NANO": QT_TRANSLATE_NOOP("DashboardPage", "USB-A (nano)"),
    "USB_C_KEYCHAIN": QT_TRANSLATE_NOOP("DashboardPage", "USB-C (anahtarlık)"),
    "USB_C_NANO": QT_TRANSLATE_NOOP("DashboardPage", "USB-C (nano)"),
    "USB_C_LIGHTNING": "USB-C + Lightning",
    "USB_A_BIO": "USB-A Bio",
    "USB_C_BIO": "USB-C Bio",
    "UNKNOWN": QT_TRANSLATE_NOOP("DashboardPage", "Bilinmiyor"),
}

CAPABILITY_LABELS = {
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
    title = QT_TRANSLATE_NOOP("DashboardPage", "Genel Bakış")
    subtitle = QT_TRANSLATE_NOOP(
        "DashboardPage", "Cihaz kimliği, firmware sürümü ve etkin uygulamalar"
    )

    def build_ui(self, layout: QVBoxLayout) -> None:
        info_group = QGroupBox(
            QCoreApplication.translate("DashboardPage", "Cihaz bilgileri")
        )
        info_layout = QVBoxLayout(info_group)
        self.info = InfoGrid()
        self.name_v = self.info.add(
            QCoreApplication.translate("DashboardPage", "Cihaz")
        )
        self.serial_v = self.info.add(
            QCoreApplication.translate("DashboardPage", "Seri numarası")
        )
        self.fw_v = self.info.add("Firmware")
        self.form_v = self.info.add(
            QCoreApplication.translate("DashboardPage", "Form faktörü")
        )
        self.fips_v = self.info.add("FIPS")
        self.pin_complexity_v = self.info.add(
            QCoreApplication.translate("DashboardPage", "PIN karmaşıklığı zorunlu")
        )
        info_layout.addWidget(self.info)
        layout.addWidget(info_group)

        caps_group = QGroupBox(
            QCoreApplication.translate("DashboardPage", "Etkin uygulamalar")
        )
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
        refresh_btn = QPushButton(QCoreApplication.translate("DashboardPage", "Yenile"))
        refresh_btn.clicked.connect(self.refresh)
        row.addWidget(refresh_btn)
        self.alias_button = QPushButton(
            QCoreApplication.translate("DashboardPage", "Takma adı düzenle…")
        )
        self.alias_button.clicked.connect(lambda: self.window().edit_alias())
        row.addWidget(self.alias_button)
        recovery_btn = QPushButton(
            QCoreApplication.translate("DashboardPage", "Kurtarma sihirbazı…")
        )
        recovery_btn.setObjectName("recoveryWizardButton")
        recovery_btn.clicked.connect(lambda: self.window().show_recovery_wizard())
        row.addWidget(recovery_btn)
        row.addStretch(1)
        layout.addLayout(row)
        layout.addStretch(1)

    def reset_transient(self) -> None:
        for value in (
            self.name_v,
            self.serial_v,
            self.fw_v,
            self.form_v,
            self.fips_v,
            self.pin_complexity_v,
            self.caps_v,
        ):
            value.setText("—")

    def refresh(self) -> None:
        self.run_op(_read_info, self._show)

    def _show(self, result) -> None:
        name, info = result
        self.name_v.setText(name)
        self.serial_v.setText(
            str(info.serial)
            if info.serial
            else QCoreApplication.translate("DashboardPage", "Bilinmiyor")
        )
        self.fw_v.setText(info.version_name)
        form_factor = FORM_FACTOR_LABELS.get(
            info.form_factor.name, info.form_factor.name
        )
        self.form_v.setText(QCoreApplication.translate("DashboardPage", form_factor))
        self.fips_v.setText(
            QCoreApplication.translate("DashboardPage", "Evet")
            if info.is_fips
            else QCoreApplication.translate("DashboardPage", "Hayır")
        )
        self.pin_complexity_v.setText(
            QCoreApplication.translate("DashboardPage", "Evet")
            if info.pin_complexity
            else QCoreApplication.translate("DashboardPage", "Hayır")
        )

        lines = []
        for transport, caps in info.supported_capabilities.items():
            names = [tr for cap, tr in CAPABILITY_LABELS.items() if cap in caps]
            lines.append(f"{transport.name}: {', '.join(names) if names else '—'}")
        self.caps_v.setText("\n".join(lines))
