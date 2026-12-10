"""PIV sayfası: PIN/PUK yönetimi, sertifika, anahtar ve SSH anahtarı işlemleri."""

import secrets
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QGuiApplication
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)
from yubikit.core.smartcard import SW, ApduError, SmartCardConnection
from yubikit.piv import (
    DEFAULT_MANAGEMENT_KEY,
    KEY_TYPE,
    MANAGEMENT_KEY_TYPE,
    PIN_POLICY,
    SLOT,
    TOUCH_POLICY,
    PivSession,
    generate_csr,
    generate_self_signed_certificate,
)

from ...core.clipboard import clear_sensitive, copy_sensitive
from ..widgets import (
    InfoGrid,
    ask_new_secret,
    ask_secret,
    confirm,
    confirm_keyword,
    error_box,
    info_box,
    parse_hex_key,
)
from .base import BasePage

SLOTS = [
    (SLOT.AUTHENTICATION, "9A — Kimlik Doğrulama"),
    (SLOT.SIGNATURE, "9C — İmza"),
    (SLOT.KEY_MANAGEMENT, "9D — Anahtar Yönetimi"),
    (SLOT.CARD_AUTH, "9E — Kart Kimliği"),
]

KEY_TYPES = [KEY_TYPE.ECCP256, KEY_TYPE.ECCP384, KEY_TYPE.ED25519,
             KEY_TYPE.RSA2048, KEY_TYPE.RSA3072]

SSH_KEY_TYPES = [KEY_TYPE.ED25519, KEY_TYPE.ECCP256, KEY_TYPE.RSA2048]


def _open_piv(device):
    conn = device.open_connection(SmartCardConnection)
    return conn, PivSession(conn)


def _read_state(device):
    conn, piv = _open_piv(device)
    with conn, piv:
        pin = piv.get_pin_metadata()
        puk = piv.get_puk_metadata()
        mgmt = piv.get_management_key_metadata()
        certs = []
        now = datetime.now(timezone.utc)
        for slot, label in SLOTS:
            try:
                cert = piv.get_certificate(slot)
                expires = cert.not_valid_after_utc
                certs.append(
                    (
                        label,
                        cert.subject.rfc4514_string(),
                        expires.strftime("%Y-%m-%d"),
                        (expires - now).days,
                    )
                )
            except Exception:  # noqa: BLE001 - boş slot dosya bulunamadı hatası verir
                certs.append((label, None, None, None))
        return pin, puk, mgmt, certs


def _authenticated_op(device, mgmt_key: bytes, fn):
    conn, piv = _open_piv(device)
    with conn, piv:
        piv.authenticate(mgmt_key)
        return fn(piv)


def _slot_is_empty(piv: PivSession, slot: SLOT) -> bool:
    for method_name in ("get_slot_metadata", "get_certificate"):
        try:
            getattr(piv, method_name)(slot)
        except ApduError as exc:
            if exc.sw not in (SW.FILE_NOT_FOUND, SW.REFERENCE_DATA_NOT_FOUND):
                raise RuntimeError(
                    "Slot durumu doğrulanamadı; anahtar üretilmedi."
                ) from exc
        except Exception as exc:
            raise RuntimeError(
                "Slot durumu doğrulanamadı; anahtar üretilmedi."
            ) from exc
        else:
            return False
    return True


def _delete_slot(piv: PivSession, slot: SLOT, label: str) -> None:
    removed = []
    failures = []
    for name, delete in (
        ("sertifika", piv.delete_certificate),
        ("anahtar", piv.delete_key),
    ):
        try:
            delete(slot)
            removed.append(name)
        except ApduError as exc:
            if exc.sw not in (SW.FILE_NOT_FOUND, SW.REFERENCE_DATA_NOT_FOUND):
                failures.append(f"{name} silinemedi: {exc}")
        except Exception as exc:
            failures.append(f"{name} silinemedi: {exc}")
    if failures:
        detail = "; ".join(failures)
        if removed:
            detail += f". Yalnızca {', '.join(removed)} silindi."
        raise RuntimeError(f"{label} slotu tam temizlenemedi: {detail}")
    if not removed:
        raise RuntimeError(f"{label} slotunda silinecek öğe yok.")


def to_openssh(public_key, comment: str = "") -> str:
    line = public_key.public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
    return f"{line} {comment}".strip()


def show_public_key_dialog(parent: QWidget, openssh_line: str, suggested_name: str) -> None:
    dialog = QDialog(parent)
    dialog.setWindowTitle("SSH public key")
    dialog.resize(620, 240)
    layout = QVBoxLayout(dialog)

    text = QPlainTextEdit()
    text.setReadOnly(True)
    text.setPlainText(openssh_line)
    layout.addWidget(text)

    hint = QLabel(
        "Bu satırı sunucudaki ~/.ssh/authorized_keys dosyasına ekleyin. "
        "Özel anahtar cihazda kalır; SSH bağlantısında kart PIN'i istenir."
    )
    hint.setObjectName("pageSubtitle")
    hint.setWordWrap(True)
    layout.addWidget(hint)

    row = QHBoxLayout()
    copy_btn = QPushButton("Panoya kopyala")
    save_btn = QPushButton("Dosyaya kaydet…")
    close_btn = QPushButton("Kapat")
    row.addWidget(copy_btn)
    row.addWidget(save_btn)
    row.addStretch(1)
    row.addWidget(close_btn)
    layout.addLayout(row)

    def copy() -> None:
        QGuiApplication.clipboard().setText(openssh_line)
        copy_btn.setText("Kopyalandı ✓")

    def save() -> None:
        path, _ = QFileDialog.getSaveFileName(
            dialog,
            "Public key kaydet",
            suggested_name,
            "Public key (*.pub);;Tüm dosyalar (*)",
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(openssh_line + "\n")
        except OSError as exc:
            error_box(dialog, "Kaydedilemedi", str(exc))
            return
        info_box(dialog, "SSH", f"Public key kaydedildi: {path}")

    copy_btn.clicked.connect(copy)
    save_btn.clicked.connect(save)
    close_btn.clicked.connect(dialog.accept)
    dialog.exec()


class GenerateKeyDialog(QDialog):
    def __init__(self, parent: QWidget):
        super().__init__(parent)
        self.setWindowTitle("Anahtar üret ve sertifika oluştur")
        layout = QVBoxLayout(self)
        form = QFormLayout()

        self.slot = QComboBox()
        for slot, label in SLOTS:
            self.slot.addItem(label, slot)
        form.addRow("Slot:", self.slot)

        self.key_type = QComboBox()
        for kt in KEY_TYPES:
            self.key_type.addItem(kt.name, kt)
        form.addRow("Anahtar tipi:", self.key_type)

        self.pin_policy = QComboBox()
        for pp in (PIN_POLICY.DEFAULT, PIN_POLICY.ONCE, PIN_POLICY.ALWAYS):
            self.pin_policy.addItem(pp.name, pp)
        form.addRow("PIN politikası:", self.pin_policy)

        self.touch_policy = QComboBox()
        for tp in (TOUCH_POLICY.DEFAULT, TOUCH_POLICY.ALWAYS, TOUCH_POLICY.NEVER):
            self.touch_policy.addItem(tp.name, tp)
        form.addRow("Dokunma politikası:", self.touch_policy)

        self.cn = QLineEdit()
        self.cn.setPlaceholderText("örn. derda@example.com")
        form.addRow("Sertifika CN:", self.cn)

        self.days = QSpinBox()
        self.days.setRange(1, 36500)
        self.days.setValue(1095)
        form.addRow("Geçerlilik (gün):", self.days)

        layout.addLayout(form)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def values(self):
        return {
            "slot": self.slot.currentData(),
            "key_type": self.key_type.currentData(),
            "pin_policy": self.pin_policy.currentData(),
            "touch_policy": self.touch_policy.currentData(),
            "cn": self.cn.text().strip(),
            "days": self.days.value(),
        }


class SshKeyDialog(QDialog):
    def __init__(self, parent: QWidget):
        super().__init__(parent)
        self.setWindowTitle("SSH anahtarı oluştur")
        layout = QVBoxLayout(self)
        form = QFormLayout()

        self.slot = QComboBox()
        for slot, label in SLOTS:
            self.slot.addItem(label, slot)
        form.addRow("Slot:", self.slot)

        self.key_type = QComboBox()
        for kt in SSH_KEY_TYPES:
            self.key_type.addItem(kt.name, kt)
        form.addRow("Anahtar tipi:", self.key_type)

        self.pin_policy = QComboBox()
        for pp in (PIN_POLICY.DEFAULT, PIN_POLICY.ONCE, PIN_POLICY.ALWAYS):
            self.pin_policy.addItem(pp.name, pp)
        form.addRow("PIN politikası:", self.pin_policy)

        self.touch_policy = QComboBox()
        for tp in (TOUCH_POLICY.DEFAULT, TOUCH_POLICY.ALWAYS, TOUCH_POLICY.NEVER):
            self.touch_policy.addItem(tp.name, tp)
        form.addRow("Dokunma politikası:", self.touch_policy)

        self.comment = QLineEdit("yubikey-ssh")
        form.addRow("Yorum (comment):", self.comment)

        self.days = QSpinBox()
        self.days.setRange(1, 36500)
        self.days.setValue(3650)
        form.addRow("Sertifika geçerliliği (gün):", self.days)

        layout.addLayout(form)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def values(self):
        return {
            "slot": self.slot.currentData(),
            "key_type": self.key_type.currentData(),
            "pin_policy": self.pin_policy.currentData(),
            "touch_policy": self.touch_policy.currentData(),
            "comment": self.comment.text().strip(),
            "days": self.days.value(),
        }


class ManagementKeyDialog(QDialog):
    def __init__(self, parent: QWidget):
        super().__init__(parent)
        self.setWindowTitle("PIV yönetim anahtarını değiştir")
        layout = QVBoxLayout(self)
        warning = QLabel(
            "Yeni anahtarı güvenli bir parola yöneticisinde saklayın. Kaybederseniz "
            "PIV anahtar ve sertifika yönetimi için uygulamayı sıfırlamanız gerekir."
        )
        warning.setWordWrap(True)
        layout.addWidget(warning)
        form = QFormLayout()
        self.key = QLineEdit()
        self.key.setEchoMode(QLineEdit.EchoMode.Password)
        self.repeat = QLineEdit()
        self.repeat.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("Yeni AES-256 anahtarı (hex):", self.key)
        form.addRow("Tekrar:", self.repeat)
        layout.addLayout(form)
        generate = QPushButton("Güvenli rastgele anahtar üret")
        generate.clicked.connect(self._generate)
        layout.addWidget(generate, 0, Qt.AlignmentFlag.AlignLeft)
        copy_button = QPushButton("Parola yöneticisine kopyala")
        copy_button.clicked.connect(self._copy_key)
        layout.addWidget(copy_button, 0, Qt.AlignmentFlag.AlignLeft)
        self.show_key = QCheckBox("Anahtarı göster")
        self.show_key.toggled.connect(self._toggle_visibility)
        layout.addWidget(self.show_key)
        self.copy_status = QLabel("")
        self.copy_status.setObjectName("pageSubtitle")
        self.copy_status.setWordWrap(True)
        layout.addWidget(self.copy_status)
        self.touch = QCheckBox("Yönetim işlemlerinde dokunma iste")
        layout.addWidget(self.touch)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self._copied_key = ""
        self._generate()

    def _toggle_visibility(self, visible: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if visible else QLineEdit.EchoMode.Password
        self.key.setEchoMode(mode)
        self.repeat.setEchoMode(mode)

    def _copy_key(self) -> None:
        self._copied_key = self.key.text()
        delay = copy_sensitive(self._copied_key, clear_after=60)
        self.copy_status.setText(
            f"Anahtar kopyalandı; {delay} saniye sonra pano temizlenecek. "
            "Şimdi parola yöneticisine yapıştırın."
        )

    def _generate(self) -> None:
        if self._copied_key:
            clear_sensitive(self._copied_key)
            self._copied_key = ""
            self.copy_status.clear()
        value = secrets.token_bytes(32).hex()
        self.key.setText(value)
        self.repeat.setText(value)


def show_certificate_details(parent: QWidget, label: str, cert, metadata) -> None:
    extensions = "\n".join(
        f"{extension.oid.dotted_string} · kritik={extension.critical}\n{extension.value}"
        for extension in cert.extensions
    ) or "Uzantı yok"
    details = (
        f"Slot: {label}\n"
        f"Konu: {cert.subject.rfc4514_string()}\n"
        f"Yayıncı: {cert.issuer.rfc4514_string()}\n"
        f"Seri: {cert.serial_number:X}\n"
        f"Geçerlilik: {cert.not_valid_before_utc.isoformat()} — {cert.not_valid_after_utc.isoformat()}\n"
        f"SHA-256: {cert.fingerprint(hashes.SHA256()).hex().upper()}\n"
        f"Public key: {type(cert.public_key()).__name__}\n"
        f"Anahtar tipi: {metadata.key_type.name}\n"
        f"PIN politikası: {metadata.pin_policy.name}\n"
        f"Dokunma politikası: {metadata.touch_policy.name}\n"
        f"Zincir: PIV slotunda yalnızca bu sertifika saklanıyor.\n\n"
        f"Uzantılar:\n{extensions}"
    )
    dialog = QDialog(parent)
    dialog.setWindowTitle("Sertifika ayrıntıları")
    dialog.resize(720, 540)
    layout = QVBoxLayout(dialog)
    text = QPlainTextEdit(details)
    text.setReadOnly(True)
    layout.addWidget(text)
    buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
    buttons.rejected.connect(dialog.reject)
    layout.addWidget(buttons)
    dialog.exec()


class PivPage(BasePage):
    title = "PIV"
    subtitle = "PIN/PUK, sertifika yaşam döngüsü, CSR ve donanım anahtarları"

    def build_ui(self, layout: QVBoxLayout) -> None:
        self._certificates_ready = False
        status_group = QGroupBox("Durum")
        status_layout = QVBoxLayout(status_group)
        self.info = InfoGrid()
        self.pin_v = self.info.add("PIN deneme hakkı")
        self.puk_v = self.info.add("PUK deneme hakkı")
        self.mgmt_v = self.info.add("Yönetim anahtarı")
        status_layout.addWidget(self.info)
        layout.addWidget(status_group)

        cert_group = QGroupBox("Sertifikalar")
        cert_layout = QVBoxLayout(cert_group)
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["Slot", "Sertifika konusu", "Bitiş"])
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(2, 120)
        header.setDefaultAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        )
        self.table.verticalHeader().setDefaultSectionSize(30)
        self.table.setMinimumHeight(170)
        self.table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        cert_layout.addWidget(self.table)

        cert_button_rows = [
            [
                ("Anahtar üret…", self.generate_key, False),
                ("İçe aktar…", self.import_certificate, False),
                ("Dışa aktar…", self.export_certificate, False),
                ("Ayrıntılar…", self.certificate_details, False),
            ],
            [
                ("CSR oluştur…", self.create_csr, False),
                ("Public key export…", self.export_public_key, False),
                ("Slot sil (anahtar + sertifika)…", self.clear_slot, True),
            ],
        ]
        for entries in cert_button_rows:
            cert_btns = QHBoxLayout()
            for text, handler, danger in entries:
                btn = QPushButton(text)
                if danger:
                    btn.setObjectName("danger")
                btn.clicked.connect(handler)
                cert_btns.addWidget(btn)
            cert_btns.addStretch(1)
            cert_layout.addLayout(cert_btns)
        layout.addWidget(cert_group)

        ssh_group = QGroupBox("SSH")
        ssh_layout = QVBoxLayout(ssh_group)
        ssh_hint = QLabel(
            "Anahtar cihaz üzerinde üretilir ve cihazdan ayrılmaz. SSH, PKCS#11 "
            "modülü (ykcs11, yubico-piv-agent veya OpenSC) üzerinden cihazı kullanır."
        )
        ssh_hint.setObjectName("pageSubtitle")
        ssh_hint.setWordWrap(True)
        ssh_layout.addWidget(ssh_hint)
        ssh_btns = QHBoxLayout()
        gen_ssh_btn = QPushButton("SSH anahtarı oluştur…")
        gen_ssh_btn.clicked.connect(self.generate_ssh_key)
        ssh_btns.addWidget(gen_ssh_btn)
        show_ssh_btn = QPushButton("Public key göster (seçili slot)…")
        show_ssh_btn.clicked.connect(self.show_ssh_pubkey)
        ssh_btns.addWidget(show_ssh_btn)
        ssh_btns.addStretch(1)
        ssh_layout.addLayout(ssh_btns)
        layout.addWidget(ssh_group)

        mgmt_group = QGroupBox("PIN ve yönetim")
        mgmt_layout = QVBoxLayout(mgmt_group)
        mgmt_row = QHBoxLayout()
        mgmt_row.addWidget(QLabel("Yönetim anahtarı (hex, opsiyonel):"))
        self.mgmt_edit = QLineEdit()
        self.mgmt_edit.setPlaceholderText("Boş = varsayılan anahtar")
        self.mgmt_edit.setEchoMode(QLineEdit.EchoMode.Password)
        mgmt_row.addWidget(self.mgmt_edit)
        mgmt_layout.addLayout(mgmt_row)

        pin_btns = QHBoxLayout()
        for text, handler, danger in [
            ("Yenile", self.refresh, False),
            ("PIN değiştir…", self.change_pin, False),
            ("PUK değiştir…", self.change_puk, False),
            ("PIN kilidini aç…", self.unblock_pin, False),
            ("Yönetim anahtarını değiştir…", self.change_management_key, False),
            ("PIV sıfırla…", self.reset_piv, True),
        ]:
            btn = QPushButton(text)
            if danger:
                btn.setObjectName("danger")
            btn.clicked.connect(handler)
            pin_btns.addWidget(btn)
        pin_btns.addStretch(1)
        mgmt_layout.addLayout(pin_btns)
        layout.addWidget(mgmt_group)
        layout.addStretch(1)

    # -- durum --

    def refresh(self) -> None:
        self._invalidate_certificates()
        self.run_op(_read_state, self._show)

    def reset_transient(self) -> None:
        self._invalidate_certificates()
        self.pin_v.setText("—")
        self.puk_v.setText("—")
        self.mgmt_v.setText("—")
        self.mgmt_edit.clear()

    def _invalidate_certificates(self) -> None:
        self._certificates_ready = False
        self.table.setRowCount(0)

    def _show(self, result) -> None:
        pin, puk, mgmt, certs = result
        pin_text = f"{pin.attempts_remaining} / {pin.total_attempts}"
        if pin.default_value:
            pin_text += "  (varsayılan PIN — değiştirin!)"
        self.pin_v.setText(pin_text)
        puk_text = f"{puk.attempts_remaining} / {puk.total_attempts}"
        if puk.default_value:
            puk_text += "  (varsayılan PUK — değiştirin!)"
        self.puk_v.setText(puk_text)
        mgmt_text = mgmt.key_type.name
        mgmt_text += (
            " — VARSAYILAN (değiştirmeniz önerilir)"
            if mgmt.default_value
            else " — özel anahtar"
        )
        self.mgmt_v.setText(mgmt_text)

        self.table.setRowCount(len(certs))
        for row, (label, subject, expires, days_left) in enumerate(certs):
            self.table.setItem(row, 0, QTableWidgetItem(label))
            self.table.setItem(row, 1, QTableWidgetItem(subject or "—"))
            expiry_item = QTableWidgetItem(expires or "—")
            if days_left is not None:
                expiry_item.setText(f"{expires} · {days_left} gün")
                if days_left < 0:
                    expiry_item.setForeground(QColor("#cf222e"))
                    expiry_item.setToolTip("Sertifikanın süresi dolmuş")
                elif days_left <= 30:
                    expiry_item.setForeground(QColor("#bc8a00"))
                    expiry_item.setToolTip("Sertifika yakında sona erecek")
            self.table.setItem(row, 2, expiry_item)
        self._certificates_ready = True

    # -- yardımcılar --

    def _mgmt_key(self) -> bytes | None:
        """Girilen yönetim anahtarını döndürür; hatalıysa None döner."""
        text = self.mgmt_edit.text().strip()
        self.mgmt_edit.clear()
        if not text:
            return DEFAULT_MANAGEMENT_KEY
        try:
            return parse_hex_key(text, (16, 24, 32), "Yönetim anahtarı")
        except ValueError as exc:
            error_box(self, "Geçersiz anahtar", str(exc))
            return None

    def _selected_slot(self) -> tuple[SLOT, str] | None:
        row = self.table.currentRow()
        if row < 0:
            error_box(self, "Seçim yok", "Önce tablodan bir slot seçin.")
            return None
        return SLOTS[row]

    def _done(self, message: str):
        def handler(_result) -> None:
            info_box(self, "PIV", message)
            self.refresh()

        return handler

    # -- PIN işlemleri --

    def change_pin(self) -> None:
        old = ask_secret(self, "PIN değiştir", "Mevcut PIN:", 6, 8)
        if old is None:
            return
        new = ask_new_secret(self, "PIN değiştir", "Yeni PIN (6-8 hane):", 6, 8)
        if new is None:
            return

        def op(device) -> None:
            conn, piv = _open_piv(device)
            with conn, piv:
                piv.change_pin(old, new)

        self.run_op(
            op, self._done("PIN güncellendi."), history_action="PIV PIN değiştir"
        )

    def change_puk(self) -> None:
        old = ask_secret(self, "PUK değiştir", "Mevcut PUK:", 6, 8)
        if old is None:
            return
        new = ask_new_secret(self, "PUK değiştir", "Yeni PUK (6-8 hane):", 6, 8)
        if new is None:
            return

        def op(device) -> None:
            conn, piv = _open_piv(device)
            with conn, piv:
                piv.change_puk(old, new)

        self.run_op(
            op, self._done("PUK güncellendi."), history_action="PIV PUK değiştir"
        )

    def unblock_pin(self) -> None:
        puk = ask_secret(self, "PIN kilidini aç", "PUK:", 6, 8)
        if puk is None:
            return
        new = ask_new_secret(self, "PIN kilidini aç", "Yeni PIN (6-8 hane):", 6, 8)
        if new is None:
            return

        def op(device) -> None:
            conn, piv = _open_piv(device)
            with conn, piv:
                piv.unblock_pin(puk, new)

        self.run_op(
            op,
            self._done("PIN kilidi açıldı ve güncellendi."),
            history_action="PIV PIN kilidini aç",
        )

    # -- anahtar/sertifika işlemleri --

    def _generate_and_certify(self, device, mgmt_key, values, cn: str):
        """Slot doluysa hata verir; boşsa anahtar üretir, self-signed sertifika
        yükler ve public key'i döndürür."""

        def work(piv: PivSession):
            occupied = not _slot_is_empty(piv, values["slot"])
            if occupied:
                raise RuntimeError(
                    "Seçilen slot dolu. Önce tablodan seçip "
                    "'Slot sil (anahtar + sertifika)…' ile temizleyin."
                )
            public_key = piv.generate_key(
                values["slot"],
                values["key_type"],
                values["pin_policy"],
                values["touch_policy"],
            )
            try:
                now = datetime.now(timezone.utc)
                subject = x509.Name(
                    [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
                ).rfc4514_string()
                cert = generate_self_signed_certificate(
                    piv,
                    values["slot"],
                    public_key,
                    subject,
                    now - timedelta(days=1),
                    now + timedelta(days=values["days"]),
                )
                piv.put_certificate(values["slot"], cert, compress=True)
            except Exception as exc:
                try:
                    _delete_slot(piv, values["slot"], values["slot"].name)
                except Exception as cleanup_error:
                    raise RuntimeError(
                        "PIV işlemi tamamlanamadı; otomatik temizlik de başarısız "
                        "oldu. Slot, bu işlemde üretilen anahtar/sertifika "
                        f"artıklarını içerebilir. Slotu kontrol edin: {cleanup_error}"
                    ) from cleanup_error
                raise RuntimeError(
                    "PIV sertifikası oluşturulamadı veya yüklenemedi; bu işlemde "
                    "üretilen anahtar ve varsa sertifika temizlendi."
                ) from exc
            return public_key

        return _authenticated_op(device, mgmt_key, work)

    def generate_key(self) -> None:
        mgmt_key = self._mgmt_key()
        if mgmt_key is None:
            return
        dialog = GenerateKeyDialog(self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        values = dialog.values()
        if not values["cn"]:
            error_box(self, "Eksik bilgi", "Sertifika için bir CN girin.")
            return

        self.run_op(
            lambda d: self._generate_and_certify(d, mgmt_key, values, values["cn"]),
            self._done("Anahtar üretildi ve sertifika yüklendi."),
            history_action=f"PIV {values['slot'].name} anahtarı ve sertifikası üret",
        )

    def generate_ssh_key(self) -> None:
        mgmt_key = self._mgmt_key()
        if mgmt_key is None:
            return
        dialog = SshKeyDialog(self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        values = dialog.values()
        if not values["comment"]:
            error_box(self, "Eksik bilgi", "Public key için bir yorum (comment) girin.")
            return
        if "\n" in values["comment"] or "\r" in values["comment"]:
            error_box(self, "Geçersiz yorum", "SSH yorumu satır sonu içeremez.")
            return

        def ok(public_key) -> None:
            self.refresh()
            try:
                line = to_openssh(public_key, values["comment"])
            except (ValueError, TypeError) as exc:
                error_box(
                    self,
                    "SSH",
                    f"Anahtar üretildi ancak OpenSSH formatına çevrilemedi: {exc}",
                )
                return
            show_public_key_dialog(self, line, "yubikey-ssh.pub")

        self.run_op(
            lambda d: self._generate_and_certify(d, mgmt_key, values, values["comment"]),
            ok,
            history_action=f"PIV {values['slot'].name} SSH anahtarı üret",
        )

    def show_ssh_pubkey(self) -> None:
        slot = self._selected_slot()
        if slot is None:
            return
        slot_enum, label = slot

        def op(device):
            conn, piv = _open_piv(device)
            with conn, piv:
                try:
                    metadata = piv.get_slot_metadata(slot_enum)
                except Exception:  # noqa: BLE001 - boş slot hata verir
                    raise RuntimeError(f"{label} slotunda anahtar yok.") from None
                public_key = getattr(metadata, "public_key", None)
                if public_key is None:
                    raise RuntimeError(f"{label} slotundan public key okunamadı.")
                return public_key

        def ok(public_key) -> None:
            try:
                line = to_openssh(public_key, "yubikey-ssh")
            except (ValueError, TypeError) as exc:
                error_box(
                    self,
                    "SSH",
                    f"Bu anahtar tipi OpenSSH formatına çevrilemedi: {exc}",
                )
                return
            show_public_key_dialog(self, line, "yubikey-ssh.pub")

        self.run_op(op, ok)

    def certificate_details(self) -> None:
        selected = self._selected_slot()
        if selected is None:
            return
        slot, label = selected

        def op(device):
            conn, piv = _open_piv(device)
            with conn, piv:
                return piv.get_certificate(slot), piv.get_slot_metadata(slot)

        self.run_op(op, lambda result: show_certificate_details(self, label, *result))

    def create_csr(self) -> None:
        selected = self._selected_slot()
        if selected is None:
            return
        slot, label = selected
        common_name, ok = QInputDialog.getText(self, "CSR oluştur", "Common Name (CN):")
        common_name = common_name.strip()
        if not ok or not common_name:
            return
        pin = ask_secret(self, "CSR imzalama", "PIV PIN:", 6, 8)
        if pin is None:
            return

        def op(device):
            conn, piv = _open_piv(device)
            with conn, piv:
                metadata = piv.get_slot_metadata(slot)
                piv.verify_pin(pin)
                subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
                return generate_csr(piv, slot, metadata.public_key, subject.rfc4514_string())

        def save(csr) -> None:
            path, _ = QFileDialog.getSaveFileName(
                self, "CSR kaydet", "yubikey-request.pem", "PEM (*.pem)"
            )
            if not path:
                return
            try:
                with open(path, "wb") as fh:
                    fh.write(csr.public_bytes(Encoding.PEM))
            except OSError as exc:
                error_box(self, "CSR kaydedilemedi", str(exc))
                return
            info_box(self, "PIV", f"{label} için CSR kaydedildi:\n{path}")

        self.run_op(op, save, history_action=f"PIV {slot.name} CSR oluştur")

    def export_public_key(self) -> None:
        selected = self._selected_slot()
        if selected is None:
            return
        slot, label = selected

        def op(device):
            conn, piv = _open_piv(device)
            with conn, piv:
                return piv.get_slot_metadata(slot).public_key

        def save(public_key) -> None:
            path, _ = QFileDialog.getSaveFileName(
                self, "Public key kaydet", "yubikey-public.pem", "PEM (*.pem)"
            )
            if not path:
                return
            try:
                data = public_key.public_bytes(
                    Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
                )
                with open(path, "wb") as fh:
                    fh.write(data)
            except (OSError, ValueError) as exc:
                error_box(self, "Public key kaydedilemedi", str(exc))
                return
            info_box(self, "PIV", f"{label} public key'i kaydedildi:\n{path}")

        self.run_op(op, save)

    def change_management_key(self) -> None:
        current_key = self._mgmt_key()
        if current_key is None:
            return
        dialog = ManagementKeyDialog(self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        if dialog.key.text() != dialog.repeat.text():
            error_box(self, "Anahtarlar eşleşmiyor", "Yeni yönetim anahtarını iki kez aynı girin.")
            return
        try:
            new_key = parse_hex_key(dialog.key.text(), (32,), "Yeni yönetim anahtarı")
        except ValueError as exc:
            error_box(self, "Geçersiz anahtar", str(exc))
            return
        if not confirm(
            self,
            "Yönetim anahtarını değiştir",
            "Yeni anahtarı güvenli bir yere kaydettiğinizi onaylıyor musunuz?",
            danger=True,
        ):
            return

        def work(piv: PivSession) -> None:
            piv.set_management_key(
                MANAGEMENT_KEY_TYPE.AES256, new_key, require_touch=dialog.touch.isChecked()
            )

        self.run_op(
            lambda d: _authenticated_op(d, current_key, work),
            self._done("Yönetim anahtarı değiştirildi. Yeni anahtarı güvenli saklayın."),
            history_action="PIV yönetim anahtarını değiştir",
        )

    def import_certificate(self) -> None:
        mgmt_key = self._mgmt_key()
        if mgmt_key is None:
            return
        slot = self._selected_slot()
        if slot is None:
            return
        slot_enum, label = slot
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Sertifika seç",
            "",
            "Sertifika (*.pem *.crt *.cer *.der);;Tüm dosyalar (*)",
        )
        if not path:
            return
        try:
            with open(path, "rb") as fh:
                data = fh.read(1024 * 1024 + 1)
            if len(data) > 1024 * 1024:
                raise ValueError("Sertifika dosyası 1 MiB sınırını aşıyor.")
            try:
                cert = x509.load_pem_x509_certificate(data)
            except ValueError:
                cert = x509.load_der_x509_certificate(data)
        except (ValueError, OSError) as exc:
            error_box(self, "Sertifika okunamadı", str(exc))
            return

        def op(device) -> None:
            def put_matching_certificate(piv: PivSession) -> None:
                try:
                    metadata = piv.get_slot_metadata(slot_enum)
                    slot_public_key = metadata.public_key
                except Exception as exc:  # noqa: BLE001 - boş/desteksiz slot
                    raise RuntimeError(
                        f"{label} slotunda sertifikayla eşleştirilecek bir anahtar yok."
                    ) from exc

                encoding = Encoding.DER
                public_format = PublicFormat.SubjectPublicKeyInfo
                slot_key_bytes = slot_public_key.public_bytes(encoding, public_format)
                cert_key_bytes = cert.public_key().public_bytes(encoding, public_format)
                if slot_key_bytes != cert_key_bytes:
                    raise RuntimeError(
                        "Sertifikanın public key'i seçilen donanım "
                        "anahtarıyla eşleşmiyor."
                    )
                piv.put_certificate(slot_enum, cert, compress=True)

            _authenticated_op(device, mgmt_key, put_matching_certificate)

        self.run_op(
            op,
            self._done(f"Sertifika {label} slotuna yüklendi."),
            history_action=f"PIV {slot_enum.name} sertifikası içe aktar",
        )

    def export_certificate(self) -> None:
        slot = self._selected_slot()
        if slot is None:
            return
        slot_enum, label = slot

        def op(device):
            conn, piv = _open_piv(device)
            with conn, piv:
                return piv.get_certificate(slot_enum)

        def save(cert) -> None:
            path, _ = QFileDialog.getSaveFileName(
                self, "Sertifikayı kaydet", "sertifika.pem", "PEM (*.pem)"
            )
            if not path:
                return
            try:
                with open(path, "wb") as fh:
                    fh.write(cert.public_bytes(Encoding.PEM))
            except OSError as exc:
                error_box(self, "Kaydedilemedi", str(exc))
                return
            info_box(self, "PIV", f"Sertifika kaydedildi: {path}")

        def fail_safe(device):
            try:
                return op(device)
            except Exception:  # noqa: BLE001
                raise RuntimeError(f"{label} slotunda sertifika yok.") from None

        self.run_op(fail_safe, save)

    def clear_slot(self) -> None:
        if not self._certificates_ready:
            error_box(
                self,
                "Cihaz durumu yenilenmeli",
                "Güncel slot listesi okunmadan silme işlemi yapılamaz. Sayfayı yenileyin.",
            )
            return
        mgmt_key = self._mgmt_key()
        if mgmt_key is None:
            return
        slot = self._selected_slot()
        if slot is None:
            return
        slot_enum, label = slot
        if not confirm(
            self,
            "Slot temizle",
            f"{label} slotundaki sertifika VE anahtar silinsin mi? "
            "Bu işlem geri alınamaz.",
            danger=True,
        ):
            return

        def work(piv: PivSession) -> None:
            _delete_slot(piv, slot_enum, label)

        self.run_op(
            lambda d: _authenticated_op(d, mgmt_key, work),
            self._done("Slot temizlendi (sertifika + anahtar)."),
            history_action=f"PIV {slot_enum.name} slotunu temizle",
        )

    def reset_piv(self) -> None:
        if not confirm_keyword(
            self,
            "PIV sıfırlama",
            "TÜM PIV verileri (anahtarlar, sertifikalar, PIN/PUK) silinecek "
            "ve varsayılanlara dönülecek. Bu işlem geri alınamaz.",
            "SIFIRLA",
        ):
            return

        def op(device) -> None:
            conn, piv = _open_piv(device)
            with conn, piv:
                piv.reset()

        self.run_op(
            op,
            self._done("PIV uygulaması sıfırlandı."),
            history_action="PIV uygulamasını sıfırla",
        )
