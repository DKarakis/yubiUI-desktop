"""Advanced device configuration: application transports and FIDO2 policies."""

from PySide6.QtCore import QT_TRANSLATE_NOOP, QCoreApplication
from PySide6.QtWidgets import (
    QCheckBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
)
from yubikit.core import TRANSPORT
from yubikit.core.fido import FidoConnection
from yubikit.core.otp import OtpConnection
from yubikit.core.smartcard import SmartCardConnection
from yubikit.ctap2 import (
    PERMISSION_AUTHENTICATOR_CONFIG,
    ClientPin,
    Config,
    Ctap2Session,
)
from yubikit.management import CAPABILITY, DeviceConfig, ManagementSession

from ..widgets import (
    InfoGrid,
    ask_secret,
    confirm,
    confirm_keyword,
    error_box,
    info_box,
    parse_hex_key,
)
from .base import BasePage

CAPABILITIES = [
    (CAPABILITY.OTP, "Yubico OTP"),
    (CAPABILITY.U2F, "FIDO U2F"),
    (CAPABILITY.FIDO2, "FIDO2"),
    (CAPABILITY.OATH, "OATH / Authenticator"),
    (CAPABILITY.PIV, "PIV"),
    (CAPABILITY.OPENPGP, "OpenPGP"),
    (CAPABILITY.HSMAUTH, "YubiHSM Auth"),
    (CAPABILITY.FIDO_CCID, "FIDO (CCID)"),
]
KNOWN_MASK = CAPABILITY(0)
for capability, _label in CAPABILITIES:
    KNOWN_MASK |= capability


def _with_management(device, fn):
    errors = []
    for connection_type in (SmartCardConnection, FidoConnection, OtpConnection):
        try:
            with device.open_connection(connection_type) as conn:
                with ManagementSession(conn) as mgmt:
                    return fn(mgmt)
        except Exception as exc:
            errors.append(str(exc))
    raise RuntimeError(
        QCoreApplication.translate("advanced", "Yönetim uygulamasına erişilemedi: ")
        + " · ".join(errors)
    )


def _read_state(device):
    def read(mgmt):
        info = mgmt.read_device_info()
        return {
            "locked": info.is_locked,
            "version": info.version_name,
            "supported": {
                transport.name: int(caps)
                for transport, caps in info.supported_capabilities.items()
            },
            "enabled": {
                transport.name: int(caps)
                for transport, caps in info.config.enabled_capabilities.items()
            },
        }

    management = _with_management(device, read)
    try:
        with device.open_connection(FidoConnection) as conn:
            with Ctap2Session(conn) as ctap:
                fido = ctap.get_info()
    except Exception as exc:
        fido = {"options": {}, "min_pin_length": 4, "unavailable": str(exc)}
    return management, fido


def _write_capabilities(
    device, enabled: dict[TRANSPORT, CAPABILITY], lock_code: bytes | None, reboot: bool
) -> None:
    def write(mgmt):
        mgmt.write_device_config(
            DeviceConfig(enabled_capabilities=enabled),
            reboot=reboot,
            cur_lock_code=lock_code,
        )

    _with_management(device, write)


def _write_fido_config(
    device, pin: str, toggle_uv: bool, min_length: int | None, force_change: bool
) -> None:
    with device.open_connection(FidoConnection) as conn:
        with Ctap2Session(conn) as ctap:
            with ClientPin(ctap) as client_pin:
                token = client_pin.get_pin_token(pin, PERMISSION_AUTHENTICATOR_CONFIG)
                protocol = client_pin.protocol
            with Config(ctap, protocol, token) as config:
                if toggle_uv:
                    config.toggle_always_uv()
                if min_length is not None:
                    config.set_min_pin_length(min_length, force_change_pin=force_change)


class AdvancedPage(BasePage):
    title = QT_TRANSLATE_NOOP("AdvancedPage", "Gelişmiş")
    subtitle = QT_TRANSLATE_NOOP(
        "AdvancedPage", "USB/NFC uygulamaları ve FIDO2 kullanıcı doğrulama politikaları"
    )

    def build_ui(self, layout: QVBoxLayout) -> None:
        self._management = None
        self._fido = None
        self._checkboxes: dict[tuple[TRANSPORT, CAPABILITY], QCheckBox] = {}

        info_group = QGroupBox(
            QCoreApplication.translate("AdvancedPage", "Cihaz yapılandırması")
        )
        info_layout = QVBoxLayout(info_group)
        self.info = InfoGrid()
        self.version_v = self.info.add("Firmware")
        self.lock_v = self.info.add(
            QCoreApplication.translate("AdvancedPage", "Yapılandırma kilidi")
        )
        info_layout.addWidget(self.info)
        layout.addWidget(info_group)

        self.transport_groups = {}
        for transport, label in [
            (
                TRANSPORT.USB,
                QCoreApplication.translate("AdvancedPage", "USB uygulamaları"),
            ),
            (
                TRANSPORT.NFC,
                QCoreApplication.translate("AdvancedPage", "NFC uygulamaları"),
            ),
        ]:
            group = QGroupBox(label)
            group_layout = QVBoxLayout(group)
            note = QLabel(
                QCoreApplication.translate(
                    "AdvancedPage",
                    "Desteklenmeyen uygulamalar gösterilmez. Ekranda olmayan yetenekler korunur.",
                )
            )
            note.setObjectName("pageSubtitle")
            note.setWordWrap(True)
            group_layout.addWidget(note)
            for capability, cap_label in CAPABILITIES:
                checkbox = QCheckBox(cap_label)
                self._checkboxes[(transport, capability)] = checkbox
                group_layout.addWidget(checkbox)
            self.transport_groups[transport] = group
            layout.addWidget(group)

        write_group = QGroupBox(
            QCoreApplication.translate("AdvancedPage", "Uygulama değişikliklerini yaz")
        )
        write_layout = QVBoxLayout(write_group)
        warning = QLabel(
            QCoreApplication.translate(
                "AdvancedPage",
                "USB değişikliği cihazı yeniden başlatır. Kullandığınız uygulamayı kapatırsanız ilgili yubiUI sayfaları da erişilemez olur. Her taşımada en az bir uygulama açık kalmalıdır.",
            )
        )
        warning.setWordWrap(True)
        write_layout.addWidget(warning)
        lock_row = QHBoxLayout()
        lock_row.addWidget(
            QLabel(
                QCoreApplication.translate(
                    "AdvancedPage", "Mevcut kilit kodu (32 hex, kilitliyse):"
                )
            )
        )
        self.lock_code = QLineEdit()
        self.lock_code.setEchoMode(QLineEdit.EchoMode.Password)
        lock_row.addWidget(self.lock_code)
        write_layout.addLayout(lock_row)
        apply_btn = QPushButton(
            QCoreApplication.translate(
                "AdvancedPage", "USB/NFC yapılandırmasını uygula…"
            )
        )
        apply_btn.setObjectName("danger")
        apply_btn.clicked.connect(self.apply_capabilities)
        write_layout.addWidget(apply_btn, 0)
        layout.addWidget(write_group)

        self.fido_group = QGroupBox(
            QCoreApplication.translate("AdvancedPage", "FIDO2 kullanıcı doğrulaması")
        )
        fido_layout = QVBoxLayout(self.fido_group)
        form = QFormLayout()
        self.always_uv = QCheckBox(
            QCoreApplication.translate(
                "AdvancedPage",
                "Her FIDO2 işleminde kullanıcı doğrulaması iste (Always UV)",
            )
        )
        form.addRow(self.always_uv)
        self.min_pin = QSpinBox()
        self.min_pin.setRange(4, 63)
        form.addRow(
            QCoreApplication.translate("AdvancedPage", "Minimum PIN uzunluğu:"),
            self.min_pin,
        )
        self.force_pin = QCheckBox(
            QCoreApplication.translate(
                "AdvancedPage",
                "Mevcut PIN yeni koşulu sağlamıyorsa değişikliği zorunlu kıl",
            )
        )
        form.addRow(self.force_pin)
        fido_layout.addLayout(form)
        fido_note = QLabel(
            QCoreApplication.translate(
                "AdvancedPage",
                "Always UV açıkken bazı eski istemciler çalışmayabilir. Minimum PIN uzunluğunu mevcut PIN'inizden yüksek ayarlamak için PIN değişikliğini zorunlu kılmanız gerekebilir.",
            )
        )
        fido_note.setObjectName("pageSubtitle")
        fido_note.setWordWrap(True)
        fido_layout.addWidget(fido_note)
        fido_btn = QPushButton(
            QCoreApplication.translate("AdvancedPage", "FIDO2 politikasını uygula…")
        )
        fido_btn.clicked.connect(self.apply_fido_policy)
        fido_layout.addWidget(fido_btn, 0)
        layout.addWidget(self.fido_group)
        layout.addStretch(1)

    def refresh(self) -> None:
        self._invalidate_state()
        self.run_op(_read_state, self._show)

    def reset_transient(self) -> None:
        self._invalidate_state()

    def _invalidate_state(self) -> None:
        self._management = None
        self._fido = None
        self.version_v.setText("—")
        self.lock_v.setText("—")
        for group in self.transport_groups.values():
            group.setVisible(False)
        self.fido_group.setEnabled(False)

    def _show(self, result) -> None:
        self._management, self._fido = result
        self.version_v.setText(self._management["version"])
        self.lock_v.setText(
            QCoreApplication.translate("AdvancedPage", "Kilitli")
            if self._management["locked"]
            else QCoreApplication.translate("AdvancedPage", "Kilitli değil")
        )
        for transport in (TRANSPORT.USB, TRANSPORT.NFC):
            supported = self._management["supported"].get(transport.name)
            enabled = self._management["enabled"].get(transport.name, 0)
            self.transport_groups[transport].setVisible(supported is not None)
            for capability, _label in CAPABILITIES:
                checkbox = self._checkboxes[(transport, capability)]
                checkbox.setVisible(supported is not None and capability & supported)
                checkbox.setChecked(bool(capability & enabled))
        options = self._fido.get("options", {})
        self.always_uv.setChecked(bool(options.get("alwaysUv", False)))
        self.min_pin.setValue(int(self._fido.get("min_pin_length", 4)))
        self.fido_group.setEnabled("unavailable" not in self._fido)

    def apply_capabilities(self) -> None:
        if self._management is None:
            error_box(
                self,
                QCoreApplication.translate("AdvancedPage", "Cihaz durumu yenilenmeli"),
                QCoreApplication.translate(
                    "AdvancedPage",
                    "Güncel cihaz yapılandırması okunmadan yazma işlemi yapılamaz. Sayfayı yenileyin.",
                ),
            )
            return
        enabled = {}
        for transport in (TRANSPORT.USB, TRANSPORT.NFC):
            if transport.name not in self._management["supported"]:
                continue
            caps = CAPABILITY(self._management["enabled"].get(transport.name, 0))
            for capability, _label in CAPABILITIES:
                checkbox = self._checkboxes[(transport, capability)]
                if not checkbox.isVisible():
                    continue
                if checkbox.isChecked():
                    caps |= capability
                else:
                    caps &= ~capability
            if not caps & KNOWN_MASK:
                error_box(
                    self,
                    QCoreApplication.translate("AdvancedPage", "Boş yapılandırma"),
                    QCoreApplication.translate(
                        "AdvancedPage", "{0} üzerinde en az bir uygulama açık kalmalı."
                    ).format(transport.name),
                )
                return
            enabled[transport] = caps
        original = {
            transport: CAPABILITY(self._management["enabled"].get(transport.name, 0))
            for transport in enabled
        }
        if enabled == original:
            info_box(
                self,
                QCoreApplication.translate("AdvancedPage", "Gelişmiş"),
                QCoreApplication.translate(
                    "AdvancedPage", "Uygulama yapılandırmasında değişiklik yok."
                ),
            )
            return
        lock_bytes = None
        lock_text = self.lock_code.text().strip()
        self.lock_code.clear()
        if self._management["locked"]:
            try:
                lock_bytes = parse_hex_key(
                    lock_text,
                    (16,),
                    QCoreApplication.translate(
                        "AdvancedPage", "Yapılandırma kilit kodu"
                    ),
                )
            except ValueError as exc:
                error_box(
                    self,
                    QCoreApplication.translate("AdvancedPage", "Kilit kodu gerekli"),
                    str(exc),
                )
                return
        usb_changed = enabled.get(TRANSPORT.USB) != original.get(TRANSPORT.USB)
        if not confirm_keyword(
            self,
            QCoreApplication.translate(
                "AdvancedPage", "Cihaz yapılandırmasını değiştir"
            ),
            QCoreApplication.translate(
                "AdvancedPage", "Seçili uygulamaların erişimi değişecek"
            )
            + (
                QCoreApplication.translate(
                    "AdvancedPage", " ve cihaz yeniden başlatılacak."
                )
                if usb_changed
                else "."
            ),
            QCoreApplication.translate("AdvancedPage", "UYGULA"),
        ):
            return

        def ok(_result) -> None:
            info_box(
                self,
                QCoreApplication.translate("AdvancedPage", "Gelişmiş"),
                QCoreApplication.translate(
                    "AdvancedPage",
                    "Cihaz yapılandırması yazıldı. Cihazın yeniden algılanmasını bekleyin.",
                ),
            )
            self.refresh()

        self.run_op(
            lambda d: _write_capabilities(d, enabled, lock_bytes, usb_changed),
            ok,
            history_action=QCoreApplication.translate(
                "AdvancedPage", "USB/NFC uygulamalarını yapılandır"
            ),
        )

    def apply_fido_policy(self) -> None:
        if self._fido is None:
            error_box(
                self,
                QCoreApplication.translate("AdvancedPage", "Cihaz durumu yenilenmeli"),
                QCoreApplication.translate(
                    "AdvancedPage",
                    "Güncel FIDO2 yapılandırması okunmadan yazma işlemi yapılamaz. Sayfayı yenileyin.",
                ),
            )
            return
        options = self._fido.get("options", {})
        if not options.get("clientPin"):
            error_box(
                self,
                QCoreApplication.translate("AdvancedPage", "FIDO2 PIN gerekli"),
                QCoreApplication.translate(
                    "AdvancedPage", "Önce FIDO2 sayfasından bir PIN ayarlayın."
                ),
            )
            return
        current_uv = bool(options.get("alwaysUv", False))
        toggle_uv = self.always_uv.isChecked() != current_uv
        current_min = int(self._fido.get("min_pin_length", 4))
        new_min = self.min_pin.value()
        min_changed = new_min != current_min
        if not toggle_uv and not min_changed:
            info_box(
                self,
                QCoreApplication.translate("AdvancedPage", "FIDO2"),
                QCoreApplication.translate(
                    "AdvancedPage", "Politikada değişiklik yok."
                ),
            )
            return
        if not confirm(
            self,
            QCoreApplication.translate("AdvancedPage", "FIDO2 politikasını değiştir"),
            QCoreApplication.translate(
                "AdvancedPage",
                "Bu ayarlar cihazdaki tüm FIDO2 istemcilerini etkiler. Devam edilsin mi?",
            ),
            danger=True,
        ):
            return
        pin = ask_secret(
            self,
            QCoreApplication.translate("AdvancedPage", "FIDO2 yapılandırması"),
            QCoreApplication.translate("AdvancedPage", "FIDO2 PIN:"),
            4,
            63,
        )
        if pin is None:
            return
        self.run_op(
            lambda d: _write_fido_config(
                d,
                pin,
                toggle_uv,
                new_min if min_changed else None,
                self.force_pin.isChecked(),
            ),
            history_action=QCoreApplication.translate(
                "AdvancedPage", "FIDO2 kullanıcı doğrulama politikasını değiştir"
            ),
        )
