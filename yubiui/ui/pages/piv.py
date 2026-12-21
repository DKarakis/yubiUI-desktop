"""PIV page: PIN/PUK management, certificates, keys, and SSH operations."""

import secrets
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID
from PySide6.QtCore import QT_TRANSLATE_NOOP, QCoreApplication, Qt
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
from ...core.touch import touch_phase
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
    (SLOT.AUTHENTICATION, QT_TRANSLATE_NOOP("PivPage", "9A — Kimlik Doğrulama")),
    (SLOT.SIGNATURE, QT_TRANSLATE_NOOP("PivPage", "9C — İmza")),
    (SLOT.KEY_MANAGEMENT, QT_TRANSLATE_NOOP("PivPage", "9D — Anahtar Yönetimi")),
    (SLOT.CARD_AUTH, QT_TRANSLATE_NOOP("PivPage", "9E — Kart Kimliği")),
]

KEY_TYPES = [
    KEY_TYPE.ECCP256,
    KEY_TYPE.ECCP384,
    KEY_TYPE.ED25519,
    KEY_TYPE.RSA2048,
    KEY_TYPE.RSA3072,
]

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
            label = QCoreApplication.translate("PivPage", label)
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
            except Exception:  # noqa: BLE001 - empty slots report file-not-found
                certs.append((label, None, None, None))
        return pin, puk, mgmt, certs


def _authenticated_op(device, mgmt_key: bytes, fn):
    conn, piv = _open_piv(device)
    with conn, piv:
        with touch_phase("piv"):
            piv.authenticate(mgmt_key)
        return fn(piv)


def _slot_is_empty(piv: PivSession, slot: SLOT) -> bool:
    for method_name in ("get_slot_metadata", "get_certificate"):
        try:
            getattr(piv, method_name)(slot)
        except ApduError as exc:
            if exc.sw not in (SW.FILE_NOT_FOUND, SW.REFERENCE_DATA_NOT_FOUND):
                raise RuntimeError(
                    QCoreApplication.translate(
                        "piv", "Slot durumu doğrulanamadı; anahtar üretilmedi."
                    )
                ) from exc
        except Exception as exc:
            raise RuntimeError(
                QCoreApplication.translate(
                    "piv", "Slot durumu doğrulanamadı; anahtar üretilmedi."
                )
            ) from exc
        else:
            return False
    return True


def _delete_slot(piv: PivSession, slot: SLOT, label: str) -> None:
    removed = []
    failures = []
    for name, delete in (
        (QCoreApplication.translate("piv", "sertifika"), piv.delete_certificate),
        (QCoreApplication.translate("piv", "anahtar"), piv.delete_key),
    ):
        try:
            delete(slot)
            removed.append(name)
        except ApduError as exc:
            if exc.sw not in (SW.FILE_NOT_FOUND, SW.REFERENCE_DATA_NOT_FOUND):
                failures.append(
                    QCoreApplication.translate("piv", "{0} silinemedi: {1}").format(
                        name, exc
                    )
                )
        except Exception as exc:
            failures.append(
                QCoreApplication.translate("piv", "{0} silinemedi: {1}").format(
                    name, exc
                )
            )
    if failures:
        detail = "; ".join(failures)
        if removed:
            detail += QCoreApplication.translate(
                "piv", ". Yalnızca {0} silindi."
            ).format(", ".join(removed))
        raise RuntimeError(
            QCoreApplication.translate(
                "piv", "{0} slotu tam temizlenemedi: {1}"
            ).format(label, detail)
        )
    if not removed:
        raise RuntimeError(
            QCoreApplication.translate("piv", "{0} slotunda silinecek öğe yok.").format(
                label
            )
        )


def to_openssh(public_key, comment: str = "") -> str:
    line = public_key.public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).decode()
    return f"{line} {comment}".strip()


def show_public_key_dialog(
    parent: QWidget, openssh_line: str, suggested_name: str
) -> None:
    dialog = QDialog(parent)
    dialog.setWindowTitle(QCoreApplication.translate("piv", "SSH public key"))
    dialog.resize(620, 240)
    layout = QVBoxLayout(dialog)

    text = QPlainTextEdit()
    text.setReadOnly(True)
    text.setPlainText(openssh_line)
    layout.addWidget(text)

    hint = QLabel(
        QCoreApplication.translate(
            "piv",
            "Parmak izini doğruladıktan sonra bu satırı sunucudaki ~/.ssh/authorized_keys dosyasına ekleyin.",
        )
    )
    hint.setObjectName("pageSubtitle")
    hint.setWordWrap(True)
    layout.addWidget(hint)

    row = QHBoxLayout()
    copy_btn = QPushButton(QCoreApplication.translate("piv", "Panoya kopyala"))
    save_btn = QPushButton(QCoreApplication.translate("piv", "Dosyaya kaydet…"))
    close_btn = QPushButton(QCoreApplication.translate("piv", "Kapat"))
    row.addWidget(copy_btn)
    row.addWidget(save_btn)
    row.addStretch(1)
    row.addWidget(close_btn)
    layout.addLayout(row)

    def copy() -> None:
        QGuiApplication.clipboard().setText(openssh_line)
        copy_btn.setText(QCoreApplication.translate("piv", "Kopyalandı ✓"))

    def save() -> None:
        path, _ = QFileDialog.getSaveFileName(
            dialog,
            QCoreApplication.translate("piv", "Public key kaydet"),
            suggested_name,
            QCoreApplication.translate("piv", "Public key (*.pub);;Tüm dosyalar (*)"),
        )
        if not path or not dialog.isVisible():
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(openssh_line + "\n")
        except OSError as exc:
            error_box(
                dialog, QCoreApplication.translate("piv", "Kaydedilemedi"), str(exc)
            )
            return
        info_box(
            dialog,
            QCoreApplication.translate("piv", "SSH"),
            QCoreApplication.translate("piv", "Public key kaydedildi: {0}").format(
                path
            ),
        )

    copy_btn.clicked.connect(copy)
    save_btn.clicked.connect(save)
    close_btn.clicked.connect(dialog.accept)
    dialog.exec()
    dialog.deleteLater()


class GenerateKeyDialog(QDialog):
    def __init__(self, parent: QWidget):
        super().__init__(parent)
        self.setWindowTitle(
            QCoreApplication.translate(
                "GenerateKeyDialog", "Anahtar üret ve sertifika oluştur"
            )
        )
        layout = QVBoxLayout(self)
        form = QFormLayout()

        self.slot = QComboBox()
        for slot, label in SLOTS:
            self.slot.addItem(QCoreApplication.translate("PivPage", label), slot)
        form.addRow(QCoreApplication.translate("GenerateKeyDialog", "Slot:"), self.slot)

        self.key_type = QComboBox()
        for kt in KEY_TYPES:
            self.key_type.addItem(kt.name, kt)
        form.addRow(
            QCoreApplication.translate("GenerateKeyDialog", "Anahtar tipi:"),
            self.key_type,
        )

        self.pin_policy = QComboBox()
        for pp in (PIN_POLICY.DEFAULT, PIN_POLICY.ONCE, PIN_POLICY.ALWAYS):
            self.pin_policy.addItem(pp.name, pp)
        form.addRow(
            QCoreApplication.translate("GenerateKeyDialog", "PIN politikası:"),
            self.pin_policy,
        )

        self.touch_policy = QComboBox()
        for tp in (TOUCH_POLICY.DEFAULT, TOUCH_POLICY.ALWAYS, TOUCH_POLICY.NEVER):
            self.touch_policy.addItem(tp.name, tp)
        form.addRow(
            QCoreApplication.translate("GenerateKeyDialog", "Dokunma politikası:"),
            self.touch_policy,
        )

        self.cn = QLineEdit()
        self.cn.setPlaceholderText(
            QCoreApplication.translate("GenerateKeyDialog", "örn. derda@example.com")
        )
        form.addRow(
            QCoreApplication.translate("GenerateKeyDialog", "Sertifika CN:"), self.cn
        )

        self.days = QSpinBox()
        self.days.setRange(1, 36500)
        self.days.setValue(1095)
        form.addRow(
            QCoreApplication.translate("GenerateKeyDialog", "Geçerlilik (gün):"),
            self.days,
        )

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
        self.setWindowTitle(
            QCoreApplication.translate("SshKeyDialog", "SSH anahtarı oluştur")
        )
        layout = QVBoxLayout(self)
        form = QFormLayout()

        self.slot = QComboBox()
        for slot, label in SLOTS:
            self.slot.addItem(QCoreApplication.translate("PivPage", label), slot)
        form.addRow(QCoreApplication.translate("SshKeyDialog", "Slot:"), self.slot)

        self.key_type = QComboBox()
        for kt in SSH_KEY_TYPES:
            self.key_type.addItem(kt.name, kt)
        form.addRow(
            QCoreApplication.translate("SshKeyDialog", "Anahtar tipi:"), self.key_type
        )

        self.pin_policy = QComboBox()
        for pp in (PIN_POLICY.DEFAULT, PIN_POLICY.ONCE, PIN_POLICY.ALWAYS):
            self.pin_policy.addItem(pp.name, pp)
        form.addRow(
            QCoreApplication.translate("SshKeyDialog", "PIN politikası:"),
            self.pin_policy,
        )

        self.touch_policy = QComboBox()
        for tp in (TOUCH_POLICY.DEFAULT, TOUCH_POLICY.ALWAYS, TOUCH_POLICY.NEVER):
            self.touch_policy.addItem(tp.name, tp)
        form.addRow(
            QCoreApplication.translate("SshKeyDialog", "Dokunma politikası:"),
            self.touch_policy,
        )

        self.comment = QLineEdit("yubikey-ssh")
        form.addRow(
            QCoreApplication.translate("SshKeyDialog", "Yorum (comment):"), self.comment
        )

        self.days = QSpinBox()
        self.days.setRange(1, 36500)
        self.days.setValue(3650)
        form.addRow(
            QCoreApplication.translate("SshKeyDialog", "Sertifika geçerliliği (gün):"),
            self.days,
        )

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
        self.setWindowTitle(
            QCoreApplication.translate(
                "ManagementKeyDialog", "PIV yönetim anahtarını değiştir"
            )
        )
        layout = QVBoxLayout(self)
        warning = QLabel(
            QCoreApplication.translate(
                "ManagementKeyDialog",
                "Yeni anahtarı güvenli bir parola yöneticisinde saklayın. Kaybederseniz PIV anahtar ve sertifika yönetimi için uygulamayı sıfırlamanız gerekir.",
            )
        )
        warning.setWordWrap(True)
        layout.addWidget(warning)
        form = QFormLayout()
        self.key = QLineEdit()
        self.key.setEchoMode(QLineEdit.EchoMode.Password)
        self.repeat = QLineEdit()
        self.repeat.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow(
            QCoreApplication.translate(
                "ManagementKeyDialog", "Yeni AES-256 anahtarı (hex):"
            ),
            self.key,
        )
        form.addRow(
            QCoreApplication.translate("ManagementKeyDialog", "Tekrar:"), self.repeat
        )
        layout.addLayout(form)
        generate = QPushButton(
            QCoreApplication.translate(
                "ManagementKeyDialog", "Güvenli rastgele anahtar üret"
            )
        )
        generate.clicked.connect(self._generate)
        layout.addWidget(generate, 0, Qt.AlignmentFlag.AlignLeft)
        copy_button = QPushButton(
            QCoreApplication.translate(
                "ManagementKeyDialog", "Parola yöneticisine kopyala"
            )
        )
        copy_button.clicked.connect(self._copy_key)
        layout.addWidget(copy_button, 0, Qt.AlignmentFlag.AlignLeft)
        self.show_key = QCheckBox(
            QCoreApplication.translate("ManagementKeyDialog", "Anahtarı göster")
        )
        self.show_key.toggled.connect(self._toggle_visibility)
        layout.addWidget(self.show_key)
        self.copy_status = QLabel("")
        self.copy_status.setObjectName("pageSubtitle")
        self.copy_status.setWordWrap(True)
        layout.addWidget(self.copy_status)
        self.touch = QCheckBox(
            QCoreApplication.translate(
                "ManagementKeyDialog", "Yönetim işlemlerinde dokunma iste"
            )
        )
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
            QCoreApplication.translate(
                "ManagementKeyDialog",
                "Anahtar kopyalandı; {0} saniye sonra pano temizlenecek. Şimdi parola yöneticisine yapıştırın.",
            ).format(delay)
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
        QCoreApplication.translate("piv", "{0} · kritik={1}\n{2}").format(
            extension.oid.dotted_string, extension.critical, extension.value
        )
        for extension in cert.extensions
    ) or QCoreApplication.translate("piv", "Uzantı yok")
    details = QCoreApplication.translate(
        "piv",
        "Slot: {0}\nKonu: {1}\nYayıncı: {2}\nSeri: {3:X}\nGeçerlilik: {4} — {5}\nSHA-256: {6}\nPublic key: {7}\nAnahtar tipi: {8}\nPIN politikası: {9}\nDokunma politikası: {10}\nZincir: PIV slotunda yalnızca bu sertifika saklanıyor.\n\nUzantılar:\n{11}",
    ).format(
        label,
        cert.subject.rfc4514_string(),
        cert.issuer.rfc4514_string(),
        cert.serial_number,
        cert.not_valid_before_utc.isoformat(),
        cert.not_valid_after_utc.isoformat(),
        cert.fingerprint(hashes.SHA256()).hex().upper(),
        type(cert.public_key()).__name__,
        metadata.key_type.name,
        metadata.pin_policy.name,
        metadata.touch_policy.name,
        extensions,
    )
    dialog = QDialog(parent)
    dialog.setWindowTitle(QCoreApplication.translate("piv", "Sertifika ayrıntıları"))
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
    title = QT_TRANSLATE_NOOP("PivPage", "PIV")
    subtitle = QT_TRANSLATE_NOOP(
        "PivPage", "PIN/PUK, sertifika yaşam döngüsü, CSR ve donanım anahtarları"
    )

    def build_ui(self, layout: QVBoxLayout) -> None:
        self._certificates_ready = False
        status_group = QGroupBox(QCoreApplication.translate("PivPage", "Durum"))
        status_layout = QVBoxLayout(status_group)
        self.info = InfoGrid()
        self.pin_v = self.info.add(
            QCoreApplication.translate("PivPage", "PIN deneme hakkı")
        )
        self.puk_v = self.info.add(
            QCoreApplication.translate("PivPage", "PUK deneme hakkı")
        )
        self.mgmt_v = self.info.add(
            QCoreApplication.translate("PivPage", "Yönetim anahtarı")
        )
        status_layout.addWidget(self.info)
        layout.addWidget(status_group)

        cert_group = QGroupBox(QCoreApplication.translate("PivPage", "Sertifikalar"))
        cert_layout = QVBoxLayout(cert_group)
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(
            [
                QCoreApplication.translate("PivPage", "Slot"),
                QCoreApplication.translate("PivPage", "Sertifika konusu"),
                QCoreApplication.translate("PivPage", "Bitiş"),
            ]
        )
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
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        cert_layout.addWidget(self.table)

        cert_button_rows = [
            [
                (
                    QCoreApplication.translate("PivPage", "Anahtar üret…"),
                    self.generate_key,
                    False,
                ),
                (
                    QCoreApplication.translate("PivPage", "İçe aktar…"),
                    self.import_certificate,
                    False,
                ),
                (
                    QCoreApplication.translate("PivPage", "Dışa aktar…"),
                    self.export_certificate,
                    False,
                ),
                (
                    QCoreApplication.translate("PivPage", "Ayrıntılar…"),
                    self.certificate_details,
                    False,
                ),
            ],
            [
                (
                    QCoreApplication.translate("PivPage", "CSR oluştur…"),
                    self.create_csr,
                    False,
                ),
                (
                    QCoreApplication.translate("PivPage", "Public key export…"),
                    self.export_public_key,
                    False,
                ),
                (
                    QCoreApplication.translate(
                        "PivPage", "Slot sil (anahtar + sertifika)…"
                    ),
                    self.clear_slot,
                    True,
                ),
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

        ssh_group = QGroupBox(QCoreApplication.translate("PivPage", "SSH"))
        ssh_layout = QVBoxLayout(ssh_group)
        ssh_hint = QLabel(
            QCoreApplication.translate(
                "PivPage",
                "Anahtar cihaz üzerinde üretilir ve cihazdan ayrılmaz. SSH, PKCS#11 modülü (ykcs11, yubico-piv-agent veya OpenSC) üzerinden cihazı kullanır.",
            )
        )
        ssh_hint.setObjectName("pageSubtitle")
        ssh_hint.setWordWrap(True)
        ssh_layout.addWidget(ssh_hint)
        ssh_btns = QHBoxLayout()
        gen_ssh_btn = QPushButton(
            QCoreApplication.translate("PivPage", "SSH anahtarı oluştur…")
        )
        gen_ssh_btn.clicked.connect(self.generate_ssh_key)
        ssh_btns.addWidget(gen_ssh_btn)
        show_ssh_btn = QPushButton(
            QCoreApplication.translate("PivPage", "Public key göster (seçili slot)…")
        )
        show_ssh_btn.clicked.connect(self.show_ssh_pubkey)
        ssh_btns.addWidget(show_ssh_btn)
        ssh_btns.addStretch(1)
        ssh_layout.addLayout(ssh_btns)
        layout.addWidget(ssh_group)

        mgmt_group = QGroupBox(QCoreApplication.translate("PivPage", "PIN ve yönetim"))
        mgmt_layout = QVBoxLayout(mgmt_group)
        mgmt_row = QHBoxLayout()
        mgmt_row.addWidget(
            QLabel(
                QCoreApplication.translate(
                    "PivPage", "Yönetim anahtarı (hex, opsiyonel):"
                )
            )
        )
        self.mgmt_edit = QLineEdit()
        self.mgmt_edit.setPlaceholderText(
            QCoreApplication.translate("PivPage", "Boş = varsayılan anahtar")
        )
        self.mgmt_edit.setEchoMode(QLineEdit.EchoMode.Password)
        mgmt_row.addWidget(self.mgmt_edit)
        mgmt_layout.addLayout(mgmt_row)

        pin_btns = QHBoxLayout()
        for text, handler, danger in [
            (QCoreApplication.translate("PivPage", "Yenile"), self.refresh, False),
            (
                QCoreApplication.translate("PivPage", "PIN değiştir…"),
                self.change_pin,
                False,
            ),
            (
                QCoreApplication.translate("PivPage", "PUK değiştir…"),
                self.change_puk,
                False,
            ),
            (
                QCoreApplication.translate("PivPage", "PIN kilidini aç…"),
                self.unblock_pin,
                False,
            ),
            (
                QCoreApplication.translate("PivPage", "Yönetim anahtarını değiştir…"),
                self.change_management_key,
                False,
            ),
            (
                QCoreApplication.translate("PivPage", "PIV sıfırla…"),
                self.reset_piv,
                True,
            ),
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
            pin_text += QCoreApplication.translate(
                "PivPage", "  (varsayılan PIN — değiştirin!)"
            )
        self.pin_v.setText(pin_text)
        puk_text = f"{puk.attempts_remaining} / {puk.total_attempts}"
        if puk.default_value:
            puk_text += QCoreApplication.translate(
                "PivPage", "  (varsayılan PUK — değiştirin!)"
            )
        self.puk_v.setText(puk_text)
        mgmt_text = mgmt.key_type.name
        mgmt_text += (
            QCoreApplication.translate(
                "PivPage", " — VARSAYILAN (değiştirmeniz önerilir)"
            )
            if mgmt.default_value
            else QCoreApplication.translate("PivPage", " — özel anahtar")
        )
        self.mgmt_v.setText(mgmt_text)

        self.table.setRowCount(len(certs))
        for row, (label, subject, expires, days_left) in enumerate(certs):
            self.table.setItem(row, 0, QTableWidgetItem(label))
            self.table.setItem(row, 1, QTableWidgetItem(subject or "—"))
            expiry_item = QTableWidgetItem(expires or "—")
            if days_left is not None:
                expiry_item.setText(
                    QCoreApplication.translate("PivPage", "{0} · {1} gün").format(
                        expires, days_left
                    )
                )
                if days_left < 0:
                    expiry_item.setForeground(QColor("#cf222e"))
                    expiry_item.setToolTip(
                        QCoreApplication.translate(
                            "PivPage", "Sertifikanın süresi dolmuş"
                        )
                    )
                elif days_left <= 30:
                    expiry_item.setForeground(QColor("#bc8a00"))
                    expiry_item.setToolTip(
                        QCoreApplication.translate(
                            "PivPage", "Sertifika yakında sona erecek"
                        )
                    )
            self.table.setItem(row, 2, expiry_item)
        self._certificates_ready = True

    # -- Helpers --

    def _mgmt_key(self) -> bytes | None:
        """Return the entered management key, or None if it is invalid."""
        text = self.mgmt_edit.text().strip()
        self.mgmt_edit.clear()
        if not text:
            return DEFAULT_MANAGEMENT_KEY
        try:
            return parse_hex_key(
                text,
                (16, 24, 32),
                QCoreApplication.translate("PivPage", "Yönetim anahtarı"),
            )
        except ValueError as exc:
            error_box(
                self,
                QCoreApplication.translate("PivPage", "Geçersiz anahtar"),
                str(exc),
            )
            return None

    def _selected_slot(self) -> tuple[SLOT, str] | None:
        row = self.table.currentRow()
        if row < 0:
            error_box(
                self,
                QCoreApplication.translate("PivPage", "Seçim yok"),
                QCoreApplication.translate("PivPage", "Önce tablodan bir slot seçin."),
            )
            return None
        slot, label = SLOTS[row]
        return slot, QCoreApplication.translate("PivPage", label)

    def _done(self, message: str):
        def handler(_result) -> None:
            info_box(self, QCoreApplication.translate("PivPage", "PIV"), message)
            self.refresh()

        return handler

    # -- PIN operations --

    def change_pin(self) -> None:
        old = ask_secret(
            self,
            QCoreApplication.translate("PivPage", "PIN değiştir"),
            QCoreApplication.translate("PivPage", "Mevcut PIN:"),
            6,
            8,
        )
        if old is None:
            return
        new = ask_new_secret(
            self,
            QCoreApplication.translate("PivPage", "PIN değiştir"),
            QCoreApplication.translate("PivPage", "Yeni PIN (6-8 hane):"),
            6,
            8,
        )
        if new is None:
            return

        def op(device) -> None:
            conn, piv = _open_piv(device)
            with conn, piv:
                piv.change_pin(old, new)

        self.run_op(
            op,
            self._done(QCoreApplication.translate("PivPage", "PIN güncellendi.")),
            history_action=QCoreApplication.translate("PivPage", "PIV PIN değiştir"),
        )

    def change_puk(self) -> None:
        old = ask_secret(
            self,
            QCoreApplication.translate("PivPage", "PUK değiştir"),
            QCoreApplication.translate("PivPage", "Mevcut PUK:"),
            6,
            8,
        )
        if old is None:
            return
        new = ask_new_secret(
            self,
            QCoreApplication.translate("PivPage", "PUK değiştir"),
            QCoreApplication.translate("PivPage", "Yeni PUK (6-8 hane):"),
            6,
            8,
        )
        if new is None:
            return

        def op(device) -> None:
            conn, piv = _open_piv(device)
            with conn, piv:
                piv.change_puk(old, new)

        self.run_op(
            op,
            self._done(QCoreApplication.translate("PivPage", "PUK güncellendi.")),
            history_action=QCoreApplication.translate("PivPage", "PIV PUK değiştir"),
        )

    def unblock_pin(self) -> None:
        puk = ask_secret(
            self,
            QCoreApplication.translate("PivPage", "PIN kilidini aç"),
            QCoreApplication.translate("PivPage", "PUK:"),
            6,
            8,
        )
        if puk is None:
            return
        new = ask_new_secret(
            self,
            QCoreApplication.translate("PivPage", "PIN kilidini aç"),
            QCoreApplication.translate("PivPage", "Yeni PIN (6-8 hane):"),
            6,
            8,
        )
        if new is None:
            return

        def op(device) -> None:
            conn, piv = _open_piv(device)
            with conn, piv:
                piv.unblock_pin(puk, new)

        self.run_op(
            op,
            self._done(
                QCoreApplication.translate(
                    "PivPage", "PIN kilidi açıldı ve güncellendi."
                )
            ),
            history_action=QCoreApplication.translate("PivPage", "PIV PIN kilidini aç"),
        )

    # -- Key and certificate operations --

    def _generate_and_certify(self, device, mgmt_key, values, cn: str):
        """Fail if the slot is occupied; otherwise generate and certify a key.

        Return the public key after installing the self-signed certificate.
        """

        def work(piv: PivSession):
            occupied = not _slot_is_empty(piv, values["slot"])
            if occupied:
                raise RuntimeError(
                    QCoreApplication.translate(
                        "PivPage",
                        "Seçilen slot dolu. Önce tablodan seçip 'Slot sil (anahtar + sertifika)…' ile temizleyin.",
                    )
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
                with touch_phase(
                    "piv",
                    values["touch_policy"]
                    in (TOUCH_POLICY.ALWAYS, TOUCH_POLICY.CACHED),
                ):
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
                        QCoreApplication.translate(
                            "PivPage",
                            "PIV işlemi tamamlanamadı; otomatik temizlik de başarısız oldu. Slot, bu işlemde üretilen anahtar/sertifika artıklarını içerebilir. Slotu kontrol edin: {0}",
                        ).format(cleanup_error)
                    ) from cleanup_error
                raise RuntimeError(
                    QCoreApplication.translate(
                        "PivPage",
                        "PIV sertifikası oluşturulamadı veya yüklenemedi; bu işlemde üretilen anahtar ve varsa sertifika temizlendi.",
                    )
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
            error_box(
                self,
                QCoreApplication.translate("PivPage", "Eksik bilgi"),
                QCoreApplication.translate("PivPage", "Sertifika için bir CN girin."),
            )
            return

        self.run_op(
            lambda d: self._generate_and_certify(d, mgmt_key, values, values["cn"]),
            self._done(
                QCoreApplication.translate(
                    "PivPage", "Anahtar üretildi ve sertifika yüklendi."
                )
            ),
            history_action=QCoreApplication.translate(
                "PivPage", "PIV {0} anahtarı ve sertifikası üret"
            ).format(values["slot"].name),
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
            error_box(
                self,
                QCoreApplication.translate("PivPage", "Eksik bilgi"),
                QCoreApplication.translate(
                    "PivPage", "Public key için bir yorum (comment) girin."
                ),
            )
            return
        if "\n" in values["comment"] or "\r" in values["comment"]:
            error_box(
                self,
                QCoreApplication.translate("PivPage", "Geçersiz yorum"),
                QCoreApplication.translate(
                    "PivPage", "SSH yorumu satır sonu içeremez."
                ),
            )
            return

        def ok(public_key) -> None:
            self.refresh()
            try:
                line = to_openssh(public_key, values["comment"])
            except (ValueError, TypeError) as exc:
                error_box(
                    self,
                    QCoreApplication.translate("PivPage", "SSH"),
                    QCoreApplication.translate(
                        "PivPage",
                        "Anahtar üretildi ancak OpenSSH formatına çevrilemedi: {0}",
                    ).format(exc),
                )
                return
            show_public_key_dialog(self, line, "yubikey-ssh.pub")

        self.run_op(
            lambda d: self._generate_and_certify(
                d, mgmt_key, values, values["comment"]
            ),
            ok,
            history_action=QCoreApplication.translate(
                "PivPage", "PIV {0} SSH anahtarı üret"
            ).format(values["slot"].name),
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
                except Exception:  # noqa: BLE001 - empty slots raise an error
                    raise RuntimeError(
                        QCoreApplication.translate(
                            "PivPage", "{0} slotunda anahtar yok."
                        ).format(label)
                    ) from None
                public_key = getattr(metadata, "public_key", None)
                if public_key is None:
                    raise RuntimeError(
                        QCoreApplication.translate(
                            "PivPage", "{0} slotundan public key okunamadı."
                        ).format(label)
                    )
                return public_key

        def ok(public_key) -> None:
            try:
                line = to_openssh(public_key, "yubikey-ssh")
            except (ValueError, TypeError) as exc:
                error_box(
                    self,
                    QCoreApplication.translate("PivPage", "SSH"),
                    QCoreApplication.translate(
                        "PivPage", "Bu anahtar tipi OpenSSH formatına çevrilemedi: {0}"
                    ).format(exc),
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
        common_name, ok = QInputDialog.getText(
            self,
            QCoreApplication.translate("PivPage", "CSR oluştur"),
            QCoreApplication.translate("PivPage", "Common Name (CN):"),
        )
        common_name = common_name.strip()
        if not ok or not common_name:
            return
        pin = ask_secret(
            self,
            QCoreApplication.translate("PivPage", "CSR imzalama"),
            QCoreApplication.translate("PivPage", "PIV PIN:"),
            6,
            8,
        )
        if pin is None:
            return

        def op(device):
            conn, piv = _open_piv(device)
            with conn, piv:
                metadata = piv.get_slot_metadata(slot)
                piv.verify_pin(pin)
                subject = x509.Name(
                    [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
                )
                with touch_phase(
                    "piv",
                    metadata.touch_policy in (TOUCH_POLICY.ALWAYS, TOUCH_POLICY.CACHED),
                ):
                    return generate_csr(
                        piv, slot, metadata.public_key, subject.rfc4514_string()
                    )

        def save(csr) -> None:
            path, _ = QFileDialog.getSaveFileName(
                self,
                QCoreApplication.translate("PivPage", "CSR kaydet"),
                "yubikey-request.pem",
                QCoreApplication.translate("PivPage", "PEM (*.pem)"),
            )
            if not path:
                return
            try:
                with open(path, "wb") as fh:
                    fh.write(csr.public_bytes(Encoding.PEM))
            except OSError as exc:
                error_box(
                    self,
                    QCoreApplication.translate("PivPage", "CSR kaydedilemedi"),
                    str(exc),
                )
                return
            info_box(
                self,
                QCoreApplication.translate("PivPage", "PIV"),
                QCoreApplication.translate(
                    "PivPage", "{0} için CSR kaydedildi:\n{1}"
                ).format(label, path),
            )

        self.run_op(
            op,
            save,
            history_action=QCoreApplication.translate(
                "PivPage", "PIV {0} CSR oluştur"
            ).format(slot.name),
        )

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
                self,
                QCoreApplication.translate("PivPage", "Public key kaydet"),
                "yubikey-public.pem",
                QCoreApplication.translate("PivPage", "PEM (*.pem)"),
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
                error_box(
                    self,
                    QCoreApplication.translate("PivPage", "Public key kaydedilemedi"),
                    str(exc),
                )
                return
            info_box(
                self,
                QCoreApplication.translate("PivPage", "PIV"),
                QCoreApplication.translate(
                    "PivPage", "{0} public key'i kaydedildi:\n{1}"
                ).format(label, path),
            )

        self.run_op(op, save)

    def change_management_key(self) -> None:
        current_key = self._mgmt_key()
        if current_key is None:
            return
        dialog = ManagementKeyDialog(self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        if dialog.key.text() != dialog.repeat.text():
            error_box(
                self,
                QCoreApplication.translate("PivPage", "Anahtarlar eşleşmiyor"),
                QCoreApplication.translate(
                    "PivPage", "Yeni yönetim anahtarını iki kez aynı girin."
                ),
            )
            return
        try:
            new_key = parse_hex_key(
                dialog.key.text(),
                (32,),
                QCoreApplication.translate("PivPage", "Yeni yönetim anahtarı"),
            )
        except ValueError as exc:
            error_box(
                self,
                QCoreApplication.translate("PivPage", "Geçersiz anahtar"),
                str(exc),
            )
            return
        if not confirm(
            self,
            QCoreApplication.translate("PivPage", "Yönetim anahtarını değiştir"),
            QCoreApplication.translate(
                "PivPage",
                "Yeni anahtarı güvenli bir yere kaydettiğinizi onaylıyor musunuz?",
            ),
            danger=True,
        ):
            return

        def work(piv: PivSession) -> None:
            piv.set_management_key(
                MANAGEMENT_KEY_TYPE.AES256,
                new_key,
                require_touch=dialog.touch.isChecked(),
            )

        self.run_op(
            lambda d: _authenticated_op(d, current_key, work),
            self._done(
                QCoreApplication.translate(
                    "PivPage",
                    "Yönetim anahtarı değiştirildi. Yeni anahtarı güvenli saklayın.",
                )
            ),
            history_action=QCoreApplication.translate(
                "PivPage", "PIV yönetim anahtarını değiştir"
            ),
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
            QCoreApplication.translate("PivPage", "Sertifika seç"),
            "",
            QCoreApplication.translate(
                "PivPage", "Sertifika (*.pem *.crt *.cer *.der);;Tüm dosyalar (*)"
            ),
        )
        if not path:
            return
        try:
            with open(path, "rb") as fh:
                data = fh.read(1024 * 1024 + 1)
            if len(data) > 1024 * 1024:
                raise ValueError(
                    QCoreApplication.translate(
                        "PivPage", "Sertifika dosyası 1 MiB sınırını aşıyor."
                    )
                )
            try:
                cert = x509.load_pem_x509_certificate(data)
            except ValueError:
                cert = x509.load_der_x509_certificate(data)
        except (ValueError, OSError) as exc:
            error_box(
                self,
                QCoreApplication.translate("PivPage", "Sertifika okunamadı"),
                str(exc),
            )
            return

        def op(device) -> None:
            def put_matching_certificate(piv: PivSession) -> None:
                try:
                    metadata = piv.get_slot_metadata(slot_enum)
                    slot_public_key = metadata.public_key
                except Exception as exc:  # noqa: BLE001 - empty/unsupported slot
                    raise RuntimeError(
                        QCoreApplication.translate(
                            "PivPage",
                            "{0} slotunda sertifikayla eşleştirilecek bir anahtar yok.",
                        ).format(label)
                    ) from exc

                encoding = Encoding.DER
                public_format = PublicFormat.SubjectPublicKeyInfo
                slot_key_bytes = slot_public_key.public_bytes(encoding, public_format)
                cert_key_bytes = cert.public_key().public_bytes(encoding, public_format)
                if slot_key_bytes != cert_key_bytes:
                    raise RuntimeError(
                        QCoreApplication.translate(
                            "PivPage",
                            "Sertifikanın public key'i seçilen donanım anahtarıyla eşleşmiyor.",
                        )
                    )
                piv.put_certificate(slot_enum, cert, compress=True)

            _authenticated_op(device, mgmt_key, put_matching_certificate)

        self.run_op(
            op,
            self._done(
                QCoreApplication.translate(
                    "PivPage", "Sertifika {0} slotuna yüklendi."
                ).format(label)
            ),
            history_action=QCoreApplication.translate(
                "PivPage", "PIV {0} sertifikası içe aktar"
            ).format(slot_enum.name),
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
                self,
                QCoreApplication.translate("PivPage", "Sertifikayı kaydet"),
                "sertifika.pem",
                QCoreApplication.translate("PivPage", "PEM (*.pem)"),
            )
            if not path:
                return
            try:
                with open(path, "wb") as fh:
                    fh.write(cert.public_bytes(Encoding.PEM))
            except OSError as exc:
                error_box(
                    self,
                    QCoreApplication.translate("PivPage", "Kaydedilemedi"),
                    str(exc),
                )
                return
            info_box(
                self,
                QCoreApplication.translate("PivPage", "PIV"),
                QCoreApplication.translate(
                    "PivPage", "Sertifika kaydedildi: {0}"
                ).format(path),
            )

        def fail_safe(device):
            try:
                return op(device)
            except Exception:  # noqa: BLE001
                raise RuntimeError(
                    QCoreApplication.translate(
                        "PivPage", "{0} slotunda sertifika yok."
                    ).format(label)
                ) from None

        self.run_op(fail_safe, save)

    def clear_slot(self) -> None:
        if not self._certificates_ready:
            error_box(
                self,
                QCoreApplication.translate("PivPage", "Cihaz durumu yenilenmeli"),
                QCoreApplication.translate(
                    "PivPage",
                    "Güncel slot listesi okunmadan silme işlemi yapılamaz. Sayfayı yenileyin.",
                ),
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
            QCoreApplication.translate("PivPage", "Slot temizle"),
            QCoreApplication.translate(
                "PivPage",
                "{0} slotundaki sertifika VE anahtar silinsin mi? Bu işlem geri alınamaz.",
            ).format(label),
            danger=True,
        ):
            return

        def work(piv: PivSession) -> None:
            _delete_slot(piv, slot_enum, label)

        self.run_op(
            lambda d: _authenticated_op(d, mgmt_key, work),
            self._done(
                QCoreApplication.translate(
                    "PivPage", "Slot temizlendi (sertifika + anahtar)."
                )
            ),
            history_action=QCoreApplication.translate(
                "PivPage", "PIV {0} slotunu temizle"
            ).format(slot_enum.name),
        )

    def reset_piv(self) -> None:
        if not confirm_keyword(
            self,
            QCoreApplication.translate("PivPage", "PIV sıfırlama"),
            QCoreApplication.translate(
                "PivPage",
                "TÜM PIV verileri (anahtarlar, sertifikalar, PIN/PUK) silinecek ve varsayılanlara dönülecek. Bu işlem geri alınamaz.",
            ),
            QCoreApplication.translate("PivPage", "SIFIRLA"),
        ):
            return

        def op(device) -> None:
            conn, piv = _open_piv(device)
            with conn, piv:
                piv.reset()

        self.run_op(
            op,
            self._done(
                QCoreApplication.translate("PivPage", "PIV uygulaması sıfırlandı.")
            ),
            history_action=QCoreApplication.translate(
                "PivPage", "PIV uygulamasını sıfırla"
            ),
        )
