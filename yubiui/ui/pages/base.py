"""Tüm sayfaların tabanı: cihaz durumu, yer tutucu ve işlem çalıştırma."""

from collections.abc import Callable
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QLabel,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)
from yubikit.device import YubiKeyDevice

from ...core.history import HistoryStore
from ...core.monitor import ConnectedDevice
from ...core.ops import with_device
from ...core.worker import run_task
from ..widgets import error_box


class BasePage(QWidget):
    title = ""
    subtitle = ""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self._connected: ConnectedDevice | None = None
        self._busy = False
        self.history: HistoryStore | None = None
        root = QVBoxLayout(self)
        root.setContentsMargins(22, 20, 22, 18)
        root.setSpacing(12)

        header = QLabel(self.title)
        header.setObjectName("pageTitle")
        root.addWidget(header)
        if self.subtitle:
            subtitle = QLabel(self.subtitle)
            subtitle.setObjectName("pageSubtitle")
            subtitle.setWordWrap(True)
            root.addWidget(subtitle)

        self.stack = QStackedWidget()
        root.addWidget(self.stack, 1)

        self.placeholder = QLabel(
            "YubiKey takılı değil.\nCihazı bağladığınızda bu sayfa otomatik yenilenir."
        )
        self.placeholder.setObjectName("placeholder")
        self.placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.stack.addWidget(self.placeholder)

        self.content = QWidget()
        self.content.setObjectName("pageContent")
        self.content.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.content_layout = QVBoxLayout(self.content)
        self.build_ui(self.content_layout)

        # QStackedWidget sayfayı minimum yüksekliğin altına sıkıştırabilir;
        # kaydırma alanı, yer yetmediğinde çakışma yerine kaydırma çubuğu sağlar.
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        self.scroll.viewport().setAutoFillBackground(False)
        self.scroll.setWidget(self.content)
        self.stack.addWidget(self.scroll)
        self.stack.setCurrentWidget(self.placeholder)

    def build_ui(self, layout: QVBoxLayout) -> None:
        raise NotImplementedError

    @property
    def is_connected(self) -> bool:
        return self._connected is not None

    @property
    def is_busy(self) -> bool:
        return self._busy

    def set_device(self, device: ConnectedDevice | None) -> None:
        old_fp = self._connected.fingerprint if self._connected else None
        new_fp = device.fingerprint if device else None
        self._connected = device
        if device is None or old_fp != new_fp:
            self.reset_transient()
        if device is None:
            self.stack.setCurrentWidget(self.placeholder)
        else:
            self.stack.setCurrentWidget(self.scroll)
            if self.isVisible():
                self.refresh()

    def reset_transient(self) -> None:
        """Cihaz çıkarıldığında/değiştiğinde PIN doğrulamasıyla görüntülenen
        geçici verileri temizler. Alt sınıflar gerektiğinde doldurur."""

    def refresh(self) -> None:
        """Sayfa içeriğini cihazdan yeniden okur. Alt sınıflar doldurur."""

    def run_op(
        self,
        fn: Callable[[YubiKeyDevice], Any],
        on_result: Callable[[Any], None] | None = None,
        history_action: str | None = None,
        wait_cursor: bool = True,
        on_finish: Callable[[], None] | None = None,
        on_error: Callable[[str], None] | None = None,
    ) -> None:
        """fn(device)'i worker thread'de çalıştırır; işlem sürerken butonlar
        kilitlenir (içerik okunabilir kalır).

        Cihaz nesnesi worker thread'de taze olarak numaralandırılır ve yine
        orada düşürülür. on_result verilmezse başarıda sayfa yenilenir;
        hatalar kullanıcıya hata kutusu olarak gösterilir.
        """
        if self._connected is None or self._busy:
            return
        self._busy = True
        expected_fingerprint = self._connected.fingerprint
        buttons = self.content.findChildren(QPushButton)
        button_states = [(button, button.isEnabled()) for button in buttons]
        for button in buttons:
            button.setEnabled(False)
        if wait_cursor:
            QGuiApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)

        def finish() -> None:
            self._busy = False
            try:
                for button, enabled in button_states:
                    button.setEnabled(enabled)
            finally:
                if wait_cursor:
                    QGuiApplication.restoreOverrideCursor()
                if on_finish is not None:
                    on_finish()

        def ok(result: Any) -> None:
            finish()
            current_fingerprint = (
                self._connected.fingerprint if self._connected is not None else None
            )
            if current_fingerprint != expected_fingerprint:
                if current_fingerprint is not None:
                    self.refresh()
                return
            if history_action is not None and self.history is not None:
                self.history.record(self.title, history_action, True)
            if on_result is not None:
                on_result(result)
            else:
                self.refresh()

        def fail(message: str) -> None:
            finish()
            current_fingerprint = (
                self._connected.fingerprint if self._connected is not None else None
            )
            if current_fingerprint != expected_fingerprint:
                if current_fingerprint is not None:
                    self.refresh()
                return
            if (
                history_action is not None
                and self.history is not None
            ):
                self.history.record(self.title, history_action, False)
            if on_error is not None:
                on_error(message)
            error_box(self, "İşlem başarısız", message)

        run_task(lambda: with_device(expected_fingerprint, fn), ok, fail)
