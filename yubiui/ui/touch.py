"""Non-activating in-app guidance for a single device operation."""

from math import cos, tau

from PySide6.QtCore import (
    QObject,
    QPointF,
    QRectF,
    Qt,
    QTimer,
    QVariantAnimation,
    Signal,
    Slot,
)
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QApplication, QLabel, QPushButton, QVBoxLayout, QWidget
from shiboken6 import isValid

from ..core.touch import observe_touch
from .theme import current_theme


class TouchIllustration(QWidget):
    """A physical key with a pulsing contact, drawn at native resolution."""

    def __init__(self, parent):
        super().__init__(parent)
        self.setFixedSize(240, 114)
        self.pulse = QVariantAnimation(self)
        self.pulse.setStartValue(0.0)
        self.pulse.setEndValue(1.0)
        self.pulse.setDuration(1650)
        self.pulse.setLoopCount(-1)
        self.pulse.valueChanged.connect(lambda _: self.update())

    def showEvent(self, event):
        super().showEvent(event)
        self.pulse.start()

    def hideEvent(self, event):
        self.pulse.stop()
        super().hideEvent(event)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.translate(120, 57)
        p.rotate(-12)
        p.setBrush(QColor("#a7b1bf"))
        p.drawRoundedRect(QRectF(-81, -15, 43, 30), 6, 6)
        p.setBrush(QColor("#dce3eb"))
        p.drawRoundedRect(QRectF(-79, -12, 39, 9), 3, 3)
        p.setBrush(QColor("#303944"))
        p.drawRoundedRect(QRectF(-48, -25, 126, 52), 16, 16)
        p.setBrush(QColor("#151b24"))
        p.drawRoundedRect(QRectF(-47, -24, 124, 48), 15, 15)
        p.setBrush(QColor(current_theme().card))
        p.drawEllipse(QPointF(57, 0), 7, 7)
        contact = QPointF(5, 0)
        t = self.pulse.currentValue()
        p.setBrush(Qt.BrushStyle.NoBrush)
        for phase in (t, (t + 0.5) % 1):
            color = QColor(current_theme().accent)
            color.setAlphaF(0.72 * (1 - phase))
            p.setPen(QPen(color, 2.6))
            radius = 19 + phase * 31
            p.drawEllipse(contact, radius, radius)
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#efb649"))
        p.drawEllipse(contact, 16, 16)
        p.setBrush(QColor("#161d25"))
        p.drawEllipse(contact, 12, 12)
        p.setBrush(QColor("#b5fb81"))
        p.setOpacity(0.55 + 0.45 * (1 - cos(t * tau)) / 2)
        p.drawEllipse(contact, 7, 7)
        p.end()


class TouchPopup(QWidget):
    def __init__(self, host, operation, progress=""):
        super().__init__(
            host,
            Qt.WindowType.Tool
            | Qt.WindowType.FramelessWindowHint
            | Qt.WindowType.WindowDoesNotAcceptFocus,
        )
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        # A menu-bar code request can originate while another app is active.
        if operation == "oath":
            self.setAttribute(Qt.WidgetAttribute.WA_MacAlwaysShowToolWindow)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setAttribute(Qt.WidgetAttribute.WA_QuitOnClose, False)
        self.setFixedWidth(370)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(26, 20, 26, 18)
        layout.setSpacing(7)
        self.art = TouchIllustration(self)
        self.context = QLabel(
            {
                "agent": self.tr("Dosya imzalama"),
                "oath": self.tr("Tek kullanımlık kod"),
                "fido": self.tr("FIDO2 SSH anahtarı"),
                "reset": self.tr("FIDO2 sıfırlama"),
                "piv": self.tr("PIV işlemi"),
            }[operation]
            + progress
        )
        self.context.setObjectName("pageSubtitle")
        self.title = QLabel(
            self.tr("Işık yanınca dokunun")
            if operation != "oath"
            else self.tr("YubiKey’e dokunun")
        )
        self.title.setStyleSheet("font-size: 22px; font-weight: 700;")
        self.setWindowTitle(self.title.text())
        self.detail = QLabel(
            self.tr(
                "PIN istenirse agent penceresine girin. Işık yanıp söndüğünde altın renkli alana kısa dokunun."
            )
            if operation == "agent"
            else self.tr(
                "Işık yanıp söndüğünde anahtarın altın renkli alanına kısa dokunun."
            )
        )
        self.detail.setFixedWidth(306)
        self.detail.setWordWrap(True)
        self.detail.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.dismiss = QPushButton(self.tr("Gizle"))
        self.dismiss.clicked.connect(self.hide)
        self.dismiss.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        for widget in (self.context, self.art, self.title, self.detail, self.dismiss):
            layout.addWidget(widget, 0, Qt.AlignmentFlag.AlignHCenter)
        self.setAccessibleName(self.context.text() + " · " + self.title.text())
        self.setAccessibleDescription(self.detail.text())
        self.ensurePolished()
        self.detail.setMinimumHeight(
            self.detail.heightForWidth(self.detail.width()) + 4
        )
        self.adjustSize()
        screen = host.screen().availableGeometry()
        center = (
            host.frameGeometry().center()
            if host.isVisible() and not host.isMinimized()
            else screen.center()
        )
        self.move(
            max(
                screen.left(),
                min(center.x() - self.width() // 2, screen.right() - self.width()),
            ),
            max(
                screen.top(),
                min(center.y() - self.height() // 2, screen.bottom() - self.height()),
            ),
        )

    def paintEvent(self, event):
        theme = current_theme()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(QPen(QColor(theme.border), 1))
        p.setBrush(QColor(theme.card))
        p.drawRoundedRect(QRectF(self.rect()).adjusted(1, 1, -1, -1), 18, 18)
        p.end()


class TouchFeedback(QObject):
    changed = Signal(int, str)

    def __init__(self, owner):
        super().__init__(owner)
        self.generation = 0
        self.popup = None
        self.delay = QTimer(self)
        self.delay.setSingleShot(True)
        self.delay.timeout.connect(self._show)
        self.changed.connect(self._phase, Qt.ConnectionType.QueuedConnection)

    def watch(self, work, progress=""):
        self.stop()
        self.progress = progress
        generation = self.generation

        def notify(operation):
            # A window can be destroyed while a device call unwinds.
            try:
                self.changed.emit(generation, operation)
            except RuntimeError:
                pass

        return lambda: observe_touch(notify, work)

    @Slot(int, str)
    def _phase(self, generation, operation):
        if generation != self.generation:
            return
        self._clear()
        if operation:
            self.operation = operation
            self.delay.start(150 if operation == "oath" else 450)

    def _show(self):
        host = self.parent().window()
        modal = QApplication.activeModalWidget()
        if modal and host.isAncestorOf(modal):
            host = modal
        self.popup = TouchPopup(host, self.operation, self.progress)
        self.popup.show()

    def _clear(self):
        self.delay.stop()
        if self.popup is not None:
            if isValid(self.popup):
                self.popup.hide()
                self.popup.deleteLater()
            self.popup = None

    def stop(self):
        self.generation += 1
        self._clear()
