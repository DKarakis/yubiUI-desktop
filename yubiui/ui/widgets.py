"""Ortak UI yardımcıları: diyaloglar, bilgi ızgarası, klavye tarama kodları."""

from __future__ import annotations

import sys

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QGridLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QVBoxLayout,
    QWidget,
)

MODHEX_ALPHABET = "cbdefghijklnrtuv"


def to_modhex(data: bytes) -> str:
    return "".join(
        MODHEX_ALPHABET[b >> 4] + MODHEX_ALPHABET[b & 0xF] for b in data
    )


INPUT_MONITORING_SETTINGS_URL = (
    "x-apple.systempreferences:com.apple.preference.security?Privacy_ListenEvent"
)


def _is_hid_permission_error(message: str) -> bool:
    lowered = message.lower()
    return any(
        marker in lowered for marker in ("hidapi", "hid_open_path", "iohiddevice")
    ) and ("not permitted" in lowered or "0xe00002e2" in lowered)


def _macos_permission_dialog(parent: QWidget, message: str) -> QMessageBox:
    dialog = QMessageBox(
        QMessageBox.Icon.Warning,
        "macOS cihaz izni gerekli",
        "macOS, yubiUI'nin YubiKey USB HID (OTP/FIDO) erişimini engelledi.",
        parent=parent,
    )
    dialog.setInformativeText(
        "Bu özellikleri kullanmak için Sistem Ayarları → Gizlilik ve Güvenlik → "
        "Girdi İzleme bölümünde yubiUI'ye izin verin. Ardından uygulamayı ⌘Q ile "
        "tamamen kapatıp yeniden açın.\n\n"
        "yubiUI genel bir klavye dinleyicisi kullanmaz. İzin vermezseniz Authenticator "
        "ve PIV gibi akıllı kart özelliklerini kullanmaya devam edebilirsiniz."
    )
    dialog.setDetailedText(message)
    settings_button = dialog.addButton(
        "Sistem Ayarları'nı aç", QMessageBox.ButtonRole.ActionRole
    )
    settings_button.clicked.connect(
        lambda: QDesktopServices.openUrl(QUrl(INPUT_MONITORING_SETTINGS_URL))
    )
    dialog.addButton(QMessageBox.StandardButton.Close)
    dialog.button(QMessageBox.StandardButton.Close).setText("Kapat")
    dialog.setDefaultButton(QMessageBox.StandardButton.Close)
    return dialog


def error_box(parent: QWidget, title: str, message: str) -> None:
    if sys.platform == "darwin" and _is_hid_permission_error(message):
        _macos_permission_dialog(parent, message).exec()
        return
    QMessageBox.critical(parent, title, message)


def info_box(parent: QWidget, title: str, message: str) -> None:
    QMessageBox.information(parent, title, message)


def confirm(parent: QWidget, title: str, text: str, danger: bool = False) -> bool:
    icon = QMessageBox.Icon.Warning if danger else QMessageBox.Icon.Question
    box = QMessageBox(
        icon,
        title,
        text,
        QMessageBox.StandardButton.Ok | QMessageBox.StandardButton.Cancel,
        parent,
    )
    box.setDefaultButton(QMessageBox.StandardButton.Cancel)
    if danger:
        box.button(QMessageBox.StandardButton.Ok).setText("Evet, devam et")
    return box.exec() == QMessageBox.DialogCode.Accepted


def confirm_keyword(parent: QWidget, title: str, text: str, keyword: str) -> bool:
    value, ok = QInputDialog.getText(
        parent, title, f'{text}\n\nOnaylamak için "{keyword}" yazın:'
    )
    return ok and value == keyword


def ask_secret(
    parent: QWidget, title: str, label: str, min_len: int = 1, max_len: int = 64
) -> str | None:
    while True:
        value, ok = QInputDialog.getText(
            parent, title, label, QLineEdit.EchoMode.Password
        )
        if not ok:
            return None
        if min_len <= len(value) <= max_len:
            return value
        error_box(parent, title, f"Uzunluk {min_len}-{max_len} karakter olmalı.")


def ask_new_secret(
    parent: QWidget, title: str, label: str, min_len: int = 4, max_len: int = 64
) -> str | None:
    dialog = QDialog(parent)
    dialog.setWindowTitle(title)
    layout = QVBoxLayout(dialog)
    form = QFormLayout()
    new_edit = QLineEdit()
    new_edit.setEchoMode(QLineEdit.EchoMode.Password)
    repeat_edit = QLineEdit()
    repeat_edit.setEchoMode(QLineEdit.EchoMode.Password)
    form.addRow(label, new_edit)
    form.addRow("Tekrar:", repeat_edit)
    layout.addLayout(form)
    buttons = QDialogButtonBox(
        QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
    )
    buttons.accepted.connect(dialog.accept)
    buttons.rejected.connect(dialog.reject)
    layout.addWidget(buttons)

    while True:
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return None
        value = new_edit.text()
        if not min_len <= len(value) <= max_len:
            error_box(dialog, title, f"Uzunluk {min_len}-{max_len} karakter olmalı.")
            continue
        if value != repeat_edit.text():
            error_box(dialog, title, "Girilen değerler eşleşmiyor.")
            continue
        return value


def parse_hex_key(
    text: str, allowed_lengths: tuple[int, ...] = (16, 24, 32), what: str = "Anahtar"
) -> bytes:
    cleaned = text.strip().replace(" ", "").replace(":", "")
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError:
        raise ValueError(f"{what}: geçerli bir hex dizisi değil.") from None
    if len(raw) not in allowed_lengths:
        sizes = ", ".join(str(n) for n in allowed_lengths)
        raise ValueError(f"{what}: {sizes} bayt olmalı ({len(raw)} bayt verildi).")
    return raw


class InfoGrid(QWidget):
    """Etiket/değer çiftlerini alt alta dizmenin basit yolu."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._grid = QGridLayout(self)
        self._grid.setContentsMargins(0, 0, 0, 0)
        self._grid.setHorizontalSpacing(24)
        self._grid.setVerticalSpacing(10)
        self._grid.setColumnStretch(1, 1)
        self._row = 0

    def add(self, label: str, value: str = "—") -> QLabel:
        key = QLabel(label)
        key.setProperty("class", "infoKey")
        val = QLabel(value)
        val.setTextFormat(Qt.TextFormat.PlainText)
        val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        val.setWordWrap(True)
        self._grid.addWidget(key, self._row, 0, Qt.AlignmentFlag.AlignTop)
        self._grid.addWidget(val, self._row, 1)
        self._row += 1
        return val


_SCAN_BASE = {
    **{chr(ord("a") + i): 0x04 + i for i in range(26)},
    **{str(d): 0x1D + d for d in range(1, 10)},
    "0": 0x27,
    " ": 0x2C,
    "-": 0x2D,
    "=": 0x2E,
    "[": 0x2F,
    "]": 0x30,
    "\\": 0x31,
    ";": 0x33,
    "'": 0x34,
    "`": 0x35,
    ",": 0x36,
    ".": 0x37,
    "/": 0x38,
}
_SHIFTED = {
    "!": "1", "@": "2", "#": "3", "$": "4", "%": "5",
    "^": "6", "&": "7", "*": "8", "(": "9", ")": "0",
    "_": "-", "+": "=", "{": "[", "}": "]", "|": "\\",
    ":": ";", '"': "'", "~": "`", "<": ",", ">": ".", "?": "/",
}


def password_to_scan_codes(password: str) -> bytes:
    """Statik şifreyi US klavye düzeninde HID tarama kodlarına çevirir.

    Baytın 7. biti Shift tuşunu gösterir (YubiKey yapılandırma biçimi).
    """
    codes = bytearray()
    for ch in password:
        if "A" <= ch <= "Z":
            codes.append(0x80 | _SCAN_BASE[ch.lower()])
        elif ch in _SHIFTED:
            codes.append(0x80 | _SCAN_BASE[_SHIFTED[ch]])
        elif ch in _SCAN_BASE:
            codes.append(_SCAN_BASE[ch])
        else:
            raise ValueError(
                f"Desteklenmeyen karakter: {ch!r} "
                "(yalnızca US klavye düzenindeki karakterler)"
            )
    if len(codes) > 38:
        raise ValueError("Statik şifre en fazla 38 karakter olabilir.")
    return bytes(codes)
