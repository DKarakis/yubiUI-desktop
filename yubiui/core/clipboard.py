"""Tek kullanımlık kodlar ve diğer secret'lar için süreli pano temizliği."""

import time

from PySide6.QtCore import QTimer
from PySide6.QtGui import QGuiApplication


_pending: dict[str, int] = {}


def clear_sensitive(text: str) -> None:
    clipboard = QGuiApplication.clipboard()
    if clipboard.text() == text:
        clipboard.clear()
    count = _pending.get(text, 0)
    if count > 1:
        _pending[text] = count - 1
    else:
        _pending.pop(text, None)


def clear_pending() -> None:
    clipboard = QGuiApplication.clipboard()
    for text in list(_pending):
        if clipboard.text() == text:
            clipboard.clear()
    _pending.clear()


def copy_sensitive(text: str, clear_after: int = 30) -> int:
    clipboard = QGuiApplication.clipboard()
    clipboard.setText(text)
    _pending[text] = _pending.get(text, 0) + 1
    delay = max(1, int(clear_after))
    QTimer.singleShot(delay * 1000, lambda: clear_sensitive(text))
    return delay


def copy_one_time_code(code: str, valid_to: int = 0) -> int:
    delay = max(1, valid_to - int(time.time())) if valid_to else 30
    return copy_sensitive(code, delay)
