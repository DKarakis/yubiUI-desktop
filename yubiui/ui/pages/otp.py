"""OTP sayfası: Yubico OTP slotlarının yapılandırılması."""

import secrets

from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
)
from yubikit.core.otp import OtpConnection
from yubikit.yubiotp import (
    SLOT,
    HmacSha1SlotConfiguration,
    HotpSlotConfiguration,
    StaticPasswordSlotConfiguration,
    YubiOtpSession,
    YubiOtpSlotConfiguration,
)

from ...core.clipboard import copy_sensitive
from ..widgets import (
    InfoGrid,
    ask_new_secret,
    ask_secret,
    confirm,
    error_box,
    info_box,
    password_to_scan_codes,
    to_modhex,
)
from .base import BasePage

SLOT_CHOICES = [(SLOT.ONE, "Slot 1"), (SLOT.TWO, "Slot 2")]

CONFIG_TYPES = [
    "Yubico OTP (rastgele üret)",
    "Statik şifre",
    "HMAC-SHA1 challenge-response",
    "HOTP",
]


class OtpBackupDialog(QDialog):
    def __init__(self, parent, public_id: str, private_id: str, aes_key: str):
        super().__init__(parent)
        self.setWindowTitle("Yubico OTP yedeği")
        self.resize(600, 360)
        layout = QVBoxLayout(self)
        warning = QLabel(
            "Bu üç değer doğrulama sunucusuna kayıt ve kurtarma için gereklidir. "
            "Cihaza yazdıktan sonra özel kimlik ve AES anahtarı geri okunamaz."
        )
        warning.setWordWrap(True)
        layout.addWidget(warning)
        self.backup_text = (
            f"Genel kimlik (modhex): {public_id}\n"
            f"Özel kimlik (hex): {private_id}\n"
            f"AES anahtarı (hex): {aes_key}"
        )
        text = QPlainTextEdit()
        text.setReadOnly(True)
        text.setPlainText(self.backup_text)
        layout.addWidget(text)
        copy_btn = QPushButton("Yedek bilgilerini parola yöneticisine kopyala")
        layout.addWidget(copy_btn, 0)
        self.copy_status = QLabel("")
        self.copy_status.setObjectName("pageSubtitle")
        layout.addWidget(self.copy_status)
        self.saved = QCheckBox("Bu bilgileri güvenli bir yere kaydettim.")
        layout.addWidget(self.saved)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        self.write_button = buttons.button(QDialogButtonBox.StandardButton.Ok)
        self.write_button.setText("Cihaza yaz")
        self.write_button.setEnabled(False)
        self.saved.toggled.connect(self.write_button.setEnabled)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        copy_btn.clicked.connect(self._copy_backup)

    def _copy_backup(self) -> None:
        delay = copy_sensitive(self.backup_text, clear_after=60)
        self.copy_status.setText(
            f"Yedek kopyalandı; {delay} saniye sonra pano temizlenecek."
        )


def _read_state(device):
    with device.open_connection(OtpConnection) as conn:
        with YubiOtpSession(conn) as otp:
            state = otp.get_config_state()
            slots = []
            for slot, _label in SLOT_CHOICES:
                configured = state.is_configured(slot)
                touch = False
                if configured:
                    try:
                        touch = state.is_touch_triggered(slot)
                    except Exception:  # noqa: BLE001 - eski firmware desteklemez
                        pass
                slots.append((configured, touch))
            return str(state.version), slots


class OtpPage(BasePage):
    title = "OTP"
    subtitle = "Yubico OTP slotları: dokunmatik yanıt, statik şifre, challenge-response"

    def __init__(self, parent=None):
        super().__init__(parent)
        self._configured: list[bool] | None = None

    def build_ui(self, layout: QVBoxLayout) -> None:
        status_group = QGroupBox("Durum")
        status_layout = QVBoxLayout(status_group)
        self.info = InfoGrid()
        self.version_v = self.info.add("Yubico OTP sürümü")
        self.slot1_v = self.info.add("Slot 1")
        self.slot2_v = self.info.add("Slot 2")
        status_layout.addWidget(self.info)
        layout.addWidget(status_group)

        ops_group = QGroupBox("İşlemler")
        ops_layout = QVBoxLayout(ops_group)
        row = QHBoxLayout()
        for text, handler, danger in [
            ("Yenile", self.refresh, False),
            ("Slot yapılandır…", self.configure_slot, False),
            ("Slot sil…", self.delete_slot, True),
            ("Slotları takas et", self.swap_slots, False),
        ]:
            btn = QPushButton(text)
            if danger:
                btn.setObjectName("danger")
            btn.clicked.connect(handler)
            row.addWidget(btn)
        row.addStretch(1)
        ops_layout.addLayout(row)
        layout.addWidget(ops_group)
        layout.addStretch(1)

    def refresh(self) -> None:
        self._invalidate_state()
        self.run_op(_read_state, self._show)

    def reset_transient(self) -> None:
        self._invalidate_state()

    def _invalidate_state(self) -> None:
        self._configured = None
        self.version_v.setText("—")
        self.slot1_v.setText("—")
        self.slot2_v.setText("—")

    def _ready(self) -> bool:
        if self._configured is not None:
            return True
        error_box(
            self,
            "Cihaz durumu yenilenmeli",
            "Güncel slot durumu okunmadan yazma işlemi yapılamaz. Sayfayı yenileyin.",
        )
        return False

    def _show(self, result) -> None:
        version, slots = result
        self.version_v.setText(version)
        self._configured = [configured for configured, _touch in slots]
        for label, (configured, touch) in zip(
            (self.slot1_v, self.slot2_v), slots
        ):
            if configured:
                label.setText(
                    "Yapılandırılmış" + (" (dokunarak tetiklenir)" if touch else "")
                )
            else:
                label.setText("Boş")

    # -- yardımcılar --

    def _choose_slot(self, title: str):
        labels = [label for _slot, label in SLOT_CHOICES]
        choice, ok = QInputDialog.getItem(self, title, "Slot:", labels, 0, False)
        if not ok:
            return None
        index = labels.index(choice)
        return SLOT_CHOICES[index][0], index

    def _program(self, slot_enum, slot_index, config, done_message: str) -> None:
        if not self._ready():
            return
        if self._configured[slot_index] and not confirm(
            self,
            "Üzerine yaz",
            f"Slot {slot_index + 1} zaten yapılandırılmış. "
            "Mevcut yapılandırma silinip üzerine yazılsın mı?",
            danger=True,
        ):
            return

        def op(device) -> None:
            with device.open_connection(OtpConnection) as conn:
                with YubiOtpSession(conn) as otp:
                    otp.put_configuration(slot_enum, config)

        def ok(_result) -> None:
            info_box(self, "OTP", done_message)
            self.refresh()

        self.run_op(
            op, ok, history_action=f"OTP slot {slot_index + 1} yapılandır"
        )

    # -- işlemler --

    def configure_slot(self) -> None:
        if not self._ready():
            return
        chosen = self._choose_slot("Slot yapılandır")
        if chosen is None:
            return
        slot_enum, slot_index = chosen
        config_type, ok = QInputDialog.getItem(
            self, "Yapılandırma tipi", "Tip:", CONFIG_TYPES, 0, False
        )
        if not ok:
            return

        if config_type == CONFIG_TYPES[0]:
            fixed = secrets.token_bytes(6)
            private_id = secrets.token_bytes(6)
            aes_key = secrets.token_bytes(16)
            dialog = OtpBackupDialog(
                self, to_modhex(fixed), private_id.hex(), aes_key.hex()
            )
            if dialog.exec() != QDialog.DialogCode.Accepted:
                return
            config = YubiOtpSlotConfiguration(fixed, private_id, aes_key)
            self._program(
                slot_enum,
                slot_index,
                config,
                "Yubico OTP yapılandırıldı.\n\n"
                f"Genel kimlik (modhex): {to_modhex(fixed)}\n"
                "Özel kimlik ve AES anahtarı cihazdan geri okunamaz.",
            )
        elif config_type == CONFIG_TYPES[1]:
            password = ask_new_secret(
                self, "Statik şifre", "Şifre:", min_len=1, max_len=38
            )
            if password is None:
                return
            try:
                scan_codes = password_to_scan_codes(password)
            except ValueError as exc:
                error_box(self, "Geçersiz şifre", str(exc))
                return
            self._program(
                slot_enum,
                slot_index,
                StaticPasswordSlotConfiguration(scan_codes),
                "Statik şifre yapılandırıldı.",
            )
        elif config_type == CONFIG_TYPES[2]:
            key = self._ask_hmac_key("HMAC-SHA1 anahtarı")
            if key is None:
                return
            self._program(
                slot_enum,
                slot_index,
                HmacSha1SlotConfiguration(key),
                "HMAC-SHA1 challenge-response yapılandırıldı.\n\n"
                f"Anahtar (hex): {key.hex()}\n"
                "Bu anahtarı güvenli yerde saklayın; cihazdan geri okunamaz.",
            )
        else:
            key = self._ask_hmac_key("HOTP anahtarı")
            if key is None:
                return
            self._program(
                slot_enum,
                slot_index,
                HotpSlotConfiguration(key),
                "HOTP yapılandırıldı.\n\n"
                f"Anahtar (hex): {key.hex()}\n"
                "Bu anahtarı güvenli yerde saklayın; cihazdan geri okunamaz.",
            )

    def _ask_hmac_key(self, title: str) -> bytes | None:
        value, ok = QInputDialog.getText(
            self,
            title,
            "20 baytlık anahtar (40 hex karakter).\nBoş bırakılırsa rastgele üretilir:",
            QLineEdit.EchoMode.Password,
        )
        if not ok:
            return None
        value = value.strip().replace(" ", "")
        if not value:
            return secrets.token_bytes(20)
        try:
            key = bytes.fromhex(value)
        except ValueError:
            error_box(self, title, "Geçerli bir hex dizisi girin.")
            return None
        if len(key) != 20:
            error_box(self, title, f"Anahtar 20 bayt olmalı ({len(key)} bayt verildi).")
            return None
        return key

    def delete_slot(self) -> None:
        if not self._ready():
            return
        chosen = self._choose_slot("Slot sil")
        if chosen is None:
            return
        slot_enum, slot_index = chosen
        if not confirm(
            self,
            "Slot sil",
            f"Slot {slot_index + 1} yapılandırması silinsin mi?",
            danger=True,
        ):
            return

        def op(device) -> None:
            with device.open_connection(OtpConnection) as conn:
                with YubiOtpSession(conn) as otp:
                    otp.delete_slot(slot_enum)

        self.run_op(op, history_action=f"OTP slot {slot_index + 1} sil")

    def swap_slots(self) -> None:
        if not self._ready():
            return
        if not confirm(
            self, "Slotları takas et", "Slot 1 ve Slot 2 yapılandırmaları takas edilsin mi?"
        ):
            return

        def op(device) -> None:
            with device.open_connection(OtpConnection) as conn:
                with YubiOtpSession(conn) as otp:
                    otp.swap_slots()

        self.run_op(op, history_action="OTP slotlarını takas et")
