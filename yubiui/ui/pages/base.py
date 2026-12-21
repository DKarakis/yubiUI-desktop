"""Base page: device state, placeholders, and operation execution."""

from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QCoreApplication, Qt, Signal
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
from ..touch import TouchFeedback
from ..widgets import error_box, info_box


class BasePage(QWidget):
    operation_state_changed = Signal()
    title = ""
    subtitle = ""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        context = type(self).__name__
        self.title = QCoreApplication.translate(context, self.title)
        self.subtitle = QCoreApplication.translate(context, self.subtitle)
        self._connected: ConnectedDevice | None = None
        self._busy = False
        self.touch_feedback = TouchFeedback(self)
        self.tracked_operation_pending = False
        self._device_generation = 0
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
            QCoreApplication.translate(
                "BasePage",
                "YubiKey takılı değil.\nCihazı bağladığınızda bu sayfa otomatik yenilenir.",
            )
        )
        self.disconnected_text = self.placeholder.text()
        self.placeholder.setWordWrap(True)
        self.placeholder.setObjectName("placeholder")
        self.placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.stack.addWidget(self.placeholder)

        self.content = QWidget()
        self.content.setObjectName("pageContent")
        self.content.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.content_layout = QVBoxLayout(self.content)
        self.build_ui(self.content_layout)

        # QStackedWidget can compress a page below its minimum height;
        # use a scroll area to prevent overlap when space is limited.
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
        if old_fp != new_fp:
            self._device_generation += 1
            self.touch_feedback.stop()
        if device is None or old_fp != new_fp:
            self.reset_transient()
        if device is None:
            self.stack.setCurrentWidget(self.placeholder)
        else:
            self.stack.setCurrentWidget(self.scroll)
            if self.isVisible():
                self.refresh()

    def reset_transient(self) -> None:
        """Clear transient PIN-protected data after device removal or change.

        Subclasses override this when they hold sensitive transient state.
        """

    def refresh(self) -> None:
        """Reload page content from the device; implemented by subclasses."""

    def run_op(
        self,
        fn: Callable[[YubiKeyDevice], Any],
        on_result: Callable[[Any], None] | None = None,
        history_action: str | None = None,
        wait_cursor: bool = True,
        on_finish: Callable[[], None] | None = None,
        on_error: Callable[[str], None] | None = None,
    ) -> None:
        """Run ``fn(device)`` on the worker and disable buttons while busy.

        The device is freshly enumerated and dropped inside the worker thread.
        Without ``on_result``, success refreshes the page. Errors are shown in
        an error dialog; page content remains readable during the operation.
        """
        if self._connected is None or self._busy:
            return
        self._busy = True
        expected_fingerprint = self._connected.fingerprint
        generation = self._device_generation
        if history_action is not None:
            self.tracked_operation_pending = True
            self.operation_state_changed.emit()
        buttons = self.content.findChildren(QPushButton)
        button_states = [(button, button.isEnabled()) for button in buttons]
        for button in buttons:
            button.setEnabled(False)
        if wait_cursor:
            QGuiApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)

        def finish(succeeded: bool) -> bool:
            """Record completion even if the device changed, but discard stale page data."""
            self.touch_feedback.stop()
            self._busy = False
            if history_action is not None:
                self.tracked_operation_pending = False
                self.operation_state_changed.emit()
            try:
                for button, enabled in button_states:
                    button.setEnabled(enabled)
            finally:
                if wait_cursor:
                    QGuiApplication.restoreOverrideCursor()
                if on_finish is not None:
                    on_finish()

            if history_action is not None and self.history is not None:
                self.history.record(self.title, history_action, succeeded)
            if generation == self._device_generation:
                return True
            if self._connected is not None:
                self.refresh()
            if history_action is not None:
                if succeeded:
                    info_box(
                        self,
                        self.title,
                        QCoreApplication.translate(
                            "BasePage",
                            "Önceki cihazda başlatılan işlem tamamlandı.\n{0}",
                        ).format(history_action),
                    )
                else:
                    error_box(
                        self,
                        self.title,
                        QCoreApplication.translate(
                            "BasePage",
                            "Önceki cihazda başlatılan işlem başarısız oldu.\n{0}",
                        ).format(history_action),
                    )
            return False

        def ok(result: Any) -> None:
            if not finish(True):
                return
            if on_result is not None:
                on_result(result)
            else:
                self.refresh()

        def fail(message: str) -> None:
            if not finish(False):
                return
            if on_error is not None:
                on_error(message)
            error_box(
                self, QCoreApplication.translate("BasePage", "İşlem başarısız"), message
            )

        run_task(
            self.touch_feedback.watch(lambda: with_device(expected_fingerprint, fn)),
            ok,
            fail,
        )
