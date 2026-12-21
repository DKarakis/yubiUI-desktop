"""OATH page: TOTP/HOTP accounts, codes, and access passwords."""

import base64
import hashlib
import time

import zxingcpp
from PySide6.QtCore import (
    QT_TRANSLATE_NOOP,
    QCoreApplication,
    QSettings,
    Qt,
    QTimer,
    Signal,
)
from PySide6.QtGui import QFontDatabase, QImage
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
from yubikit.core.smartcard import SmartCardConnection
from yubikit.oath import (
    DEFAULT_DIGITS,
    DEFAULT_PERIOD,
    HASH_ALGORITHM,
    OATH_TYPE,
    Credential,
    CredentialData,
    OathSession,
)

from ...core.clipboard import copy_one_time_code
from ...core.touch import touch_phase
from ..widgets import ask_new_secret, ask_secret, confirm, error_box, info_box
from .base import BasePage


def decode_otpauth_qr(path: str) -> str:
    image = QImage(path)
    if image.isNull():
        raise ValueError(QCoreApplication.translate("oath", "Görsel açılamadı."))
    gray = image.convertToFormat(QImage.Format.Format_Grayscale8)
    width, height = gray.width(), gray.height()
    stride = gray.bytesPerLine()
    raw = bytes(gray.constBits())
    packed = b"".join(raw[y * stride : y * stride + width] for y in range(height))
    barcode = zxingcpp.read_barcode(
        memoryview(packed).cast("B", shape=(height, width)),
        formats=zxingcpp.BarcodeFormat.QRCode,
    )
    if barcode is None or not barcode.text.startswith("otpauth://"):
        raise ValueError(
            QCoreApplication.translate(
                "oath", "Görselde geçerli bir otpauth:// QR kodu bulunamadı."
            )
        )
    return barcode.text


def _snapshot(oath: OathSession) -> dict:
    state = {
        "device_id": oath.device_id,
        "has_key": oath.has_key,
        "locked": oath.locked,
        "credentials": [],
    }
    if oath.locked:
        return state
    codes = oath.calculate_all()
    credentials = []
    for credential in sorted(codes):
        code = codes[credential]
        credentials.append(
            {
                "id": credential.id,
                "issuer": credential.issuer or "",
                "name": credential.name,
                "type": credential.oath_type.name,
                "period": credential.period,
                "touch": bool(credential.touch_required),
                "code": code.value if code else "",
                "valid_to": code.valid_to if code else 0,
            }
        )
    state["credentials"] = credentials
    return state


def _read_state(device, access_key: bytes | None = None) -> dict:
    with device.open_connection(SmartCardConnection) as conn:
        with OathSession(conn) as oath:
            if oath.locked and access_key is not None:
                oath.validate(access_key)
            return _snapshot(oath)


def _unlock(device, password: str):
    with device.open_connection(SmartCardConnection) as conn:
        with OathSession(conn) as oath:
            key = oath.derive_key(password)
            oath.validate(key)
            return key, _snapshot(oath)


def _authorized(device, access_key: bytes | None, fn):
    with device.open_connection(SmartCardConnection) as conn:
        with OathSession(conn) as oath:
            if oath.locked:
                if access_key is None:
                    raise RuntimeError(
                        QCoreApplication.translate(
                            "oath", "Önce OATH erişim parolasıyla kilidi açın."
                        )
                    )
                oath.validate(access_key)
            return fn(oath)


def _parse_base32(text: str) -> bytes:
    cleaned = "".join(text.split()).replace("-", "").upper()
    if not cleaned:
        raise ValueError(
            QCoreApplication.translate("oath", "Base32 secret boş olamaz.")
        )
    try:
        return base64.b32decode(cleaned + "=" * (-len(cleaned) % 8), casefold=True)
    except Exception:
        raise ValueError(
            QCoreApplication.translate("oath", "Secret geçerli Base32 biçiminde değil.")
        ) from None


class AddCredentialDialog(QDialog):
    def __init__(self, parent: QWidget):
        super().__init__(parent)
        self.setWindowTitle(
            QCoreApplication.translate("AddCredentialDialog", "OATH hesabı ekle")
        )
        self.resize(560, 540)
        layout = QVBoxLayout(self)

        uri_group = QGroupBox(
            QCoreApplication.translate(
                "AddCredentialDialog", "QR kod veya otpauth:// URI"
            )
        )
        uri_layout = QVBoxLayout(uri_group)
        self.uri = QPlainTextEdit()
        self.uri.setPlaceholderText(
            QCoreApplication.translate(
                "AddCredentialDialog", "otpauth://totp/Example:user?secret=..."
            )
        )
        self.uri.setMaximumHeight(76)
        uri_layout.addWidget(self.uri)
        qr_btn = QPushButton(
            QCoreApplication.translate("AddCredentialDialog", "QR görseli seç…")
        )
        qr_btn.clicked.connect(self._select_qr)
        uri_layout.addWidget(qr_btn, 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(uri_group)

        manual_group = QGroupBox(
            QCoreApplication.translate("AddCredentialDialog", "Veya elle gir")
        )
        form = QFormLayout(manual_group)
        self.issuer = QLineEdit()
        form.addRow(
            QCoreApplication.translate("AddCredentialDialog", "Sağlayıcı:"), self.issuer
        )
        self.name = QLineEdit()
        self.name.setPlaceholderText(
            QCoreApplication.translate(
                "AddCredentialDialog", "örn. kullanici@example.com"
            )
        )
        form.addRow(
            QCoreApplication.translate("AddCredentialDialog", "Hesap adı:"), self.name
        )
        self.secret = QLineEdit()
        self.secret.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow(
            QCoreApplication.translate("AddCredentialDialog", "Base32 secret:"),
            self.secret,
        )
        self.oath_type = QComboBox()
        self.oath_type.addItems(["TOTP", "HOTP"])
        form.addRow(
            QCoreApplication.translate("AddCredentialDialog", "Tip:"), self.oath_type
        )
        self.algorithm = QComboBox()
        self.algorithm.addItems(["SHA1", "SHA256", "SHA512"])
        form.addRow(
            QCoreApplication.translate("AddCredentialDialog", "Algoritma:"),
            self.algorithm,
        )
        self.digits = QSpinBox()
        self.digits.setRange(6, 8)
        self.digits.setValue(DEFAULT_DIGITS)
        form.addRow(
            QCoreApplication.translate("AddCredentialDialog", "Hane:"), self.digits
        )
        self.period = QSpinBox()
        self.period.setRange(1, 300)
        self.period.setValue(DEFAULT_PERIOD)
        form.addRow(
            QCoreApplication.translate("AddCredentialDialog", "TOTP periyodu (sn):"),
            self.period,
        )
        self.counter = QSpinBox()
        self.counter.setRange(0, 2_147_483_647)
        form.addRow(
            QCoreApplication.translate("AddCredentialDialog", "HOTP sayacı:"),
            self.counter,
        )
        layout.addWidget(manual_group)

        self.touch = QCheckBox(
            QCoreApplication.translate(
                "AddCredentialDialog",
                "Her kod üretiminde YubiKey'e dokunmayı zorunlu kıl",
            )
        )
        layout.addWidget(self.touch)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _select_qr(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self,
            QCoreApplication.translate("AddCredentialDialog", "QR görseli seç"),
            "",
            QCoreApplication.translate(
                "AddCredentialDialog", "Görseller (*.png *.jpg *.jpeg *.bmp *.webp)"
            ),
        )
        if not path:
            return
        try:
            self.uri.setPlainText(decode_otpauth_qr(path))
        except ValueError as exc:
            error_box(
                self,
                QCoreApplication.translate("AddCredentialDialog", "QR okunamadı"),
                str(exc),
            )

    def values(self):
        uri = self.uri.toPlainText().strip()
        try:
            if uri:
                data = CredentialData.parse_uri(uri)
            else:
                if not self.name.text().strip():
                    raise ValueError(
                        QCoreApplication.translate(
                            "AddCredentialDialog", "Hesap adı boş olamaz."
                        )
                    )
                data = CredentialData(
                    name=self.name.text().strip(),
                    issuer=self.issuer.text().strip() or None,
                    oath_type=OATH_TYPE[self.oath_type.currentText()],
                    hash_algorithm=HASH_ALGORITHM[self.algorithm.currentText()],
                    secret=_parse_base32(self.secret.text()),
                    digits=self.digits.value(),
                    period=self.period.value(),
                    counter=self.counter.value(),
                )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(
                QCoreApplication.translate(
                    "AddCredentialDialog", "OATH bilgileri okunamadı: {0}"
                ).format(exc)
            ) from None
        return data, self.touch.isChecked()


class RenameDialog(QDialog):
    def __init__(self, parent: QWidget, issuer: str, name: str):
        super().__init__(parent)
        self.setWindowTitle(
            QCoreApplication.translate("RenameDialog", "OATH hesabını yeniden adlandır")
        )
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.issuer = QLineEdit(issuer)
        self.name = QLineEdit(name)
        form.addRow(
            QCoreApplication.translate("RenameDialog", "Sağlayıcı:"), self.issuer
        )
        form.addRow(QCoreApplication.translate("RenameDialog", "Hesap adı:"), self.name)
        layout.addLayout(form)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


class OathPage(BasePage):
    title = QT_TRANSLATE_NOOP("OathPage", "Authenticator")
    subtitle = QT_TRANSLATE_NOOP(
        "OathPage", "YubiKey üzerindeki TOTP/HOTP hesapları ve tek kullanımlık kodlar"
    )
    stateChanged = Signal()
    codeCopied = Signal()

    def build_ui(self, layout: QVBoxLayout) -> None:
        self._access_key: bytes | None = None
        self._device_id = ""
        self._locked = False
        self._credentials: list[dict] = []
        self._settings = QSettings("yubiUI", "yubiUI")
        self._favorites = set(self._settings.value("oath/favorites", [], type=list))

        status_group = QGroupBox(QCoreApplication.translate("OathPage", "OATH erişimi"))
        status_layout = QHBoxLayout(status_group)
        self.status = QLabel("—")
        self.status.setWordWrap(True)
        status_layout.addWidget(self.status, 1)
        unlock_btn = QPushButton(QCoreApplication.translate("OathPage", "Kilidi aç…"))
        unlock_btn.clicked.connect(self.unlock)
        status_layout.addWidget(unlock_btn)
        password_btn = QPushButton(
            QCoreApplication.translate("OathPage", "Parola ayarla / değiştir…")
        )
        password_btn.clicked.connect(self.set_password)
        status_layout.addWidget(password_btn)
        remove_password_btn = QPushButton(
            QCoreApplication.translate("OathPage", "Parolayı kaldır…")
        )
        remove_password_btn.clicked.connect(self.remove_password)
        status_layout.addWidget(remove_password_btn)
        layout.addWidget(status_group)

        accounts_group = QGroupBox(QCoreApplication.translate("OathPage", "Hesaplar"))
        accounts_layout = QVBoxLayout(accounts_group)
        self.search = QLineEdit()
        self.search.setPlaceholderText(
            QCoreApplication.translate("OathPage", "Sağlayıcı veya hesap ara…")
        )
        self.search.textChanged.connect(self._filter_rows)
        accounts_layout.addWidget(self.search)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            [
                QCoreApplication.translate("OathPage", "Hesap"),
                QCoreApplication.translate("OathPage", "Tip"),
                QCoreApplication.translate("OathPage", "Kod"),
                QCoreApplication.translate("OathPage", "Süre"),
                QCoreApplication.translate("OathPage", "Dokunma"),
            ]
        )
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for col in range(1, 5):
            header.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(32)
        self.table.setMinimumHeight(230)
        self.table.doubleClicked.connect(lambda _index: self.calculate_selected())
        accounts_layout.addWidget(self.table)

        rows = [
            [
                (
                    QCoreApplication.translate("OathPage", "Hesap ekle…"),
                    self.add_credential,
                ),
                (
                    QCoreApplication.translate("OathPage", "Yeniden adlandır…"),
                    self.rename_credential,
                ),
                (
                    QCoreApplication.translate("OathPage", "Sil…"),
                    self.delete_credential,
                ),
            ],
            [
                (
                    QCoreApplication.translate("OathPage", "Kod üret"),
                    self.calculate_selected,
                ),
                (
                    QCoreApplication.translate("OathPage", "Kodu kopyala"),
                    self.copy_code,
                ),
                (
                    QCoreApplication.translate("OathPage", "Favori / favoriden çıkar"),
                    self.toggle_favorite,
                ),
                (QCoreApplication.translate("OathPage", "Yenile"), self.refresh),
            ],
        ]
        for entries in rows:
            row = QHBoxLayout()
            for text, handler in entries:
                btn = QPushButton(text)
                if text == QCoreApplication.translate("OathPage", "Kod üret"):
                    self.calculate_btn = btn
                if text in (
                    QCoreApplication.translate("OathPage", "Hesap ekle…"),
                    QCoreApplication.translate("OathPage", "Kod üret"),
                ):
                    btn.setObjectName("primary")
                if text == QCoreApplication.translate("OathPage", "Sil…"):
                    btn.setObjectName("danger")
                btn.clicked.connect(handler)
                row.addWidget(btn)
            row.addStretch(1)
            accounts_layout.addLayout(row)
        layout.addWidget(accounts_group, 1)

        self._timer = QTimer(self)
        self._timer.setInterval(1000)
        self._timer.timeout.connect(self._tick)
        self._timer.start()

    def reset_transient(self) -> None:
        self._access_key = None
        self._device_id = ""
        self._locked = False
        self._credentials = []
        self.table.setRowCount(0)
        self.status.setText("—")
        self.stateChanged.emit()

    def refresh(self) -> None:
        self.run_op(lambda d: _read_state(d, self._access_key), self._show)

    def _show(self, state: dict) -> None:
        self._device_id = state["device_id"]
        self._locked = state["locked"]
        self._credentials = state["credentials"]
        if state["locked"]:
            self.status.setText(
                QCoreApplication.translate(
                    "OathPage", "OATH erişim parolası ayarlı; hesaplar kilitli."
                )
            )
        elif state["has_key"]:
            self.status.setText(
                QCoreApplication.translate(
                    "OathPage",
                    "Bu oturumda kilit açık. Parola yalnızca bellekte tutulur ve cihaz çıkınca unutulur.",
                )
            )
        else:
            self.status.setText(
                QCoreApplication.translate(
                    "OathPage", "Erişim parolası yok; hesaplar okunabilir."
                )
            )
        self._fill_table()
        self.stateChanged.emit()

    def _credential_id(self, credential: dict) -> str:
        return hashlib.sha256(credential["id"]).hexdigest()

    def quick_credentials(self) -> list[dict]:
        return sorted(
            (c for c in self._credentials if c["type"] == "TOTP"),
            key=lambda c: (
                self._credential_id(c) not in self._favorites,
                (c["issuer"] or c["name"]).lower(),
                c["name"].lower(),
            ),
        )

    def _fill_table(self) -> None:
        credentials = sorted(
            self._credentials,
            key=lambda c: (
                self._credential_id(c) not in self._favorites,
                (c["issuer"] or c["name"]).lower(),
                c["name"].lower(),
            ),
        )
        self.table.setRowCount(len(credentials))
        for row, credential in enumerate(credentials):
            favorite = (
                "★ " if self._credential_id(credential) in self._favorites else ""
            )
            label = credential["name"]
            if credential["issuer"]:
                label = f"{credential['issuer']} · {label}"
            values = [
                favorite + label,
                credential["type"],
                credential["code"] or "—",
                "—",
                QCoreApplication.translate("OathPage", "Gerekli")
                if credential["touch"]
                else "—",
            ]
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                if col == 2 and credential["code"]:
                    font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
                    font.setBold(True)
                    font.setPointSize(font.pointSize() + 1)
                    item.setFont(font)
                if col == 0:
                    item.setData(Qt.ItemDataRole.UserRole, credential)
                self.table.setItem(row, col, item)
        self._filter_rows()
        self._tick()

    def _filter_rows(self) -> None:
        needle = self.search.text().strip().lower()
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            self.table.setRowHidden(
                row, bool(needle) and needle not in item.text().lower()
            )

    def _tick(self) -> None:
        now = int(time.time())
        refresh_due = False
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            if item is None:
                continue
            credential = item.data(Qt.ItemDataRole.UserRole)
            valid_to = credential["valid_to"]
            if valid_to:
                remaining = max(0, valid_to - now)
                self.table.item(row, 3).setText(
                    QCoreApplication.translate("OathPage", "{0} sn").format(remaining)
                )
                if remaining == 0:
                    self.table.item(row, 2).setText("—")
                    credential["valid_to"] = 0
                    credential["code"] = ""
                    refresh_due = True
        if refresh_due and self.isVisible() and self.is_connected and not self.is_busy:
            self.refresh()

    def _selected(self) -> dict | None:
        row = self.table.currentRow()
        if row < 0:
            error_box(
                self,
                QCoreApplication.translate("OathPage", "Seçim yok"),
                QCoreApplication.translate("OathPage", "Önce bir OATH hesabı seçin."),
            )
            return None
        return self.table.item(row, 0).data(Qt.ItemDataRole.UserRole)

    def unlock(self) -> None:
        password = ask_secret(
            self,
            QCoreApplication.translate("OathPage", "OATH kilidini aç"),
            QCoreApplication.translate("OathPage", "OATH erişim parolası:"),
        )
        if password is None:
            return

        def ok(result) -> None:
            self._access_key, state = result
            self._show(state)

        self.run_op(lambda d: _unlock(d, password), ok)

    def set_password(self) -> None:
        new = ask_new_secret(
            self,
            QCoreApplication.translate("OathPage", "OATH parolası"),
            QCoreApplication.translate("OathPage", "Yeni erişim parolası:"),
            1,
            127,
        )
        if new is None:
            return

        def op(device):
            def work(oath):
                if oath.has_key and self._access_key is None:
                    raise RuntimeError(
                        QCoreApplication.translate(
                            "OathPage", "Önce mevcut parolayla OATH kilidini açın."
                        )
                    )
                key = oath.derive_key(new)
                oath.set_key(key)
                return key

            return _authorized(device, self._access_key, work)

        def ok(key) -> None:
            self._access_key = key
            info_box(
                self,
                QCoreApplication.translate("OathPage", "OATH"),
                QCoreApplication.translate("OathPage", "Erişim parolası güncellendi."),
            )
            self.refresh()

        self.run_op(
            op,
            ok,
            history_action=QCoreApplication.translate(
                "OathPage", "OATH erişim parolasını değiştir"
            ),
        )

    def remove_password(self) -> None:
        if not confirm(
            self,
            QCoreApplication.translate("OathPage", "OATH parolasını kaldır"),
            QCoreApplication.translate(
                "OathPage", "Hesapların parola koruması kaldırılsın mı?"
            ),
        ):
            return

        def op(device):
            return _authorized(device, self._access_key, lambda oath: oath.unset_key())

        def ok(_result) -> None:
            self._access_key = None
            info_box(
                self,
                QCoreApplication.translate("OathPage", "OATH"),
                QCoreApplication.translate("OathPage", "Erişim parolası kaldırıldı."),
            )
            self.refresh()

        self.run_op(
            op,
            ok,
            history_action=QCoreApplication.translate(
                "OathPage", "OATH erişim parolasını kaldır"
            ),
        )

    def add_credential(self) -> None:
        dialog = AddCredentialDialog(self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        try:
            data, touch = dialog.values()
        except ValueError as exc:
            error_box(
                self,
                QCoreApplication.translate("OathPage", "Geçersiz OATH bilgisi"),
                str(exc),
            )
            return

        def op(device):
            return _authorized(
                device,
                self._access_key,
                lambda oath: oath.put_credential(data, touch_required=touch),
            )

        self.run_op(
            op,
            history_action=QCoreApplication.translate("OathPage", "OATH hesabı ekle"),
        )

    def rename_credential(self) -> None:
        credential = self._selected()
        if credential is None:
            return
        dialog = RenameDialog(self, credential["issuer"], credential["name"])
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        name = dialog.name.text().strip()
        if not name:
            error_box(
                self,
                QCoreApplication.translate("OathPage", "Eksik bilgi"),
                QCoreApplication.translate("OathPage", "Hesap adı boş olamaz."),
            )
            return

        def op(device):
            return _authorized(
                device,
                self._access_key,
                lambda oath: oath.rename_credential(
                    credential["id"], name, dialog.issuer.text().strip() or None
                ),
            )

        self.run_op(
            op,
            history_action=QCoreApplication.translate(
                "OathPage", "OATH hesabını yeniden adlandır"
            ),
        )

    def delete_credential(self) -> None:
        credential = self._selected()
        if credential is None:
            return
        if not confirm(
            self,
            QCoreApplication.translate("OathPage", "OATH hesabını sil"),
            QCoreApplication.translate(
                "OathPage", "{0} hesabı cihazdan silinsin mi? Bu işlem geri alınamaz."
            ).format(credential["name"]),
            danger=True,
        ):
            return

        def op(device):
            return _authorized(
                device,
                self._access_key,
                lambda oath: oath.delete_credential(credential["id"]),
            )

        self.run_op(
            op, history_action=QCoreApplication.translate("OathPage", "OATH hesabı sil")
        )

    def calculate_selected(self) -> None:
        credential = self._selected()
        if credential is not None:
            self._calculate(credential)

    def quick_totp(self, credential: dict) -> None:
        if credential["code"] and credential["valid_to"] > int(time.time()):
            self._copy_credential(credential)
        else:
            self._calculate(credential, copy_after=True)

    def _calculate(self, credential: dict, copy_after: bool = False) -> None:
        hardware_credential = Credential(
            device_id=self._device_id,
            id=credential["id"],
            issuer=credential["issuer"] or None,
            name=credential["name"],
            oath_type=OATH_TYPE[credential["type"]],
            period=credential["period"],
            touch_required=credential["touch"],
        )

        def calculate(oath):
            with touch_phase("oath", hardware_credential.touch_required):
                return oath.calculate_code(hardware_credential)

        def op(device):
            return _authorized(device, self._access_key, calculate)

        def ok(code) -> None:
            current_credential = None
            for row in range(self.table.rowCount()):
                current = self.table.item(row, 0).data(Qt.ItemDataRole.UserRole)
                if current["id"] == credential["id"]:
                    current["code"] = code.value
                    current["valid_to"] = code.valid_to
                    code_item = self.table.item(row, 2)
                    code_item.setText(code.value)
                    font = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
                    font.setBold(True)
                    font.setPointSize(font.pointSize() + 1)
                    code_item.setFont(font)
                    self.table.setCurrentCell(row, 0)
                    current_credential = current
                    break
            self.status.setText(QCoreApplication.translate("OathPage", "Kod üretildi."))
            self._tick()
            self.stateChanged.emit()
            if copy_after and current_credential is not None:
                self._copy_credential(current_credential)

        if self.is_connected and not self.is_busy:
            touch = credential["touch"]
            self.status.setText(
                QCoreApplication.translate(
                    "OathPage", "YubiKey'e dokunun; kod üretiliyor."
                )
                if touch
                else QCoreApplication.translate("OathPage", "Kod üretiliyor…")
            )
            self.calculate_btn.setText(
                QCoreApplication.translate("OathPage", "Dokunun…")
                if touch
                else QCoreApplication.translate("OathPage", "Üretiliyor…")
            )
            self.run_op(
                op,
                ok,
                wait_cursor=False,
                on_finish=self._calculate_finished,
                on_error=self._calculate_failed,
            )

    def _calculate_finished(self) -> None:
        self.calculate_btn.setText(QCoreApplication.translate("OathPage", "Kod üret"))

    def _calculate_failed(self, _message: str) -> None:
        self.status.setText(QCoreApplication.translate("OathPage", "Kod üretilemedi."))

    def copy_code(self) -> None:
        credential = self._selected()
        if credential is None:
            return
        if not credential["code"] or (
            credential["type"] == "TOTP" and credential["valid_to"] <= int(time.time())
        ):
            error_box(
                self,
                QCoreApplication.translate("OathPage", "Kod yok"),
                QCoreApplication.translate(
                    "OathPage", "Önce 'Kod üret' ile geçerli bir kod üretin."
                ),
            )
            return
        self._copy_credential(credential)

    def _copy_credential(self, credential: dict) -> None:
        delay = copy_one_time_code(credential["code"], credential["valid_to"])
        self.status.setText(
            QCoreApplication.translate(
                "OathPage",
                "{0} için kod panoya kopyalandı; {1} saniye sonra pano temizlenecek.",
            ).format(credential["name"], delay)
        )
        self.codeCopied.emit()

    def toggle_favorite(self) -> None:
        credential = self._selected()
        if credential is None:
            return
        favorite_id = self._credential_id(credential)
        if favorite_id in self._favorites:
            self._favorites.remove(favorite_id)
        else:
            self._favorites.add(favorite_id)
        self._settings.setValue("oath/favorites", sorted(self._favorites))
        self._fill_table()
