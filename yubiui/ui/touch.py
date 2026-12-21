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
        self.state = "touch"
        self.pulse = QVariantAnimation(self)
        self.pulse.setStartValue(0.0)
        self.pulse.setEndValue(1.0)
        self.pulse.setDuration(2200)
        self.pulse.setLoopCount(-1)
        self.pulse.valueChanged.connect(lambda _: self.update())

    def showEvent(self, event):
        super().showEvent(event)
        if self.state == "touch":
            self.pulse.start()

    def set_state(self, state):
        self.state = state
        if state == "touch" and self.isVisible():
            self.pulse.start()
        else:
            self.pulse.stop()
        self.update()

    def hideEvent(self, event):
        self.pulse.stop()
        super().hideEvent(event)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(Qt.PenStyle.NoPen)
        p.translate(120, 57)
        if self.state != "touch":
            theme = current_theme()
            color = QColor(
                {"done": theme.ok, "error": theme.danger, "checking": theme.accent}[
                    self.state
                ]
            )
            fill = QColor(color)
            fill.setAlphaF(0.12)
            p.setBrush(fill)
            p.drawEllipse(QPointF(), 39, 39)
            if self.state == "checking":
                p.setBrush(color)
                for x in (-14, 0, 14):
                    p.drawEllipse(QPointF(x, 0), 4, 4)
            else:
                pen = QPen(color, 5)
                pen.setCapStyle(Qt.PenCapStyle.RoundCap)
                p.setPen(pen)
                if self.state == "done":
                    p.drawLine(-16, 0, -5, 11)
                    p.drawLine(-5, 11, 17, -12)
                else:
                    p.drawLine(-12, -12, 12, 12)
                    p.drawLine(-12, 12, 12, -12)
            p.end()
            return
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
        self.context = QLabel()
        self.context.setObjectName("pageSubtitle")
        self.title = QLabel()
        self.title.setStyleSheet("font-size: 22px; font-weight: 700;")
        self.detail = QLabel()
        self.prompt(operation, progress)
        self.detail.setFixedWidth(306)
        self.detail.setWordWrap(True)
        self.detail.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.dismiss = QPushButton(self.tr("Gizle"))
        self.dismiss.clicked.connect(self.hide)
        self.dismiss.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        for widget in (self.context, self.art, self.title, self.detail, self.dismiss):
            layout.addWidget(widget, 0, Qt.AlignmentFlag.AlignHCenter)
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

    def prompt(self, operation, progress):
        self.context.setText(
            {
                "agent": self.tr("Dosya imzalama"),
                "commit": self.tr("Git · Commit imzası · 1/2"),
                "tag": self.tr("Git · Etiket imzası · 2/2"),
                "oath": self.tr("Tek kullanımlık kod"),
                "fido": self.tr("FIDO2 SSH anahtarı"),
                "reset": self.tr("FIDO2 sıfırlama"),
                "piv": self.tr("PIV işlemi"),
            }[operation]
            + progress
        )
        self.title.setText(
            self.tr("Işık yanınca dokunun")
            if operation != "oath"
            else self.tr("YubiKey’e dokunun")
        )
        self.setWindowTitle(self.title.text())
        self.detail.setText(
            self.tr(
                "PIN istenirse agent penceresine girin. Işık yanıp söndüğünde altın renkli alana kısa dokunun."
            )
            if operation in ("agent", "commit", "tag")
            else self.tr(
                "Işık yanıp söndüğünde anahtarın altın renkli alanına kısa dokunun."
            )
        )
        self.art.set_state("touch")
        self._describe()

    def result(self, state):
        self.art.set_state(state)
        if state == "checking":
            self.title.setText(self.tr("Kontrol ediliyor…"))
            self.detail.setText(self.tr("Şu anda dokunmanız gerekmiyor."))
        elif state == "done":
            self.title.setText(self.tr("İmzalama tamamlandı"))
            self.detail.setText(self.tr("İmzalar doğrulandı."))
        else:
            self.title.setText(self.tr("İşlem tamamlanamadı"))
            self.detail.setText(self.tr("Ayrıntılar için işlem penceresine bakın."))
        self._describe()

    def _describe(self):
        self.setWindowTitle(self.title.text())
        self.setAccessibleName(self.context.text() + " · " + self.title.text())
        self.setAccessibleDescription(self.detail.text())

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
        self.linger = QTimer(self)
        self.linger.setSingleShot(True)
        self.linger.timeout.connect(self.stop)
        self.changed.connect(self._phase, Qt.ConnectionType.QueuedConnection)

    def watch(self, work, progress="", *, continuation=False):
        if continuation:
            self.generation += 1
            self.delay.stop()
        else:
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
        self.delay.stop()
        if operation:
            self.operation = operation
            if self.popup is not None and isValid(self.popup):
                self.popup.prompt(operation, self.progress)
            else:
                self.delay.start(150 if operation == "oath" else 450)
        elif (
            self.popup is not None
            and isValid(self.popup)
            and self.operation in ("commit", "tag", "agent")
        ):
            self.popup.result("checking")
        else:
            self._clear()

    def finish_signing(self, success):
        self.generation += 1
        self.delay.stop()
        if self.popup is None or not isValid(self.popup) or not self.popup.isVisible():
            self.stop()
            return
        self.popup.result("done" if success else "error")
        self.linger.start(2400 if success else 3200)

    def _show(self):
        host = self.parent().window()
        modal = QApplication.activeModalWidget()
        if modal and host.isAncestorOf(modal):
            host = modal
        self.popup = TouchPopup(host, self.operation, self.progress)
        self.popup.show()

    def _clear(self):
        self.linger.stop()
        self.delay.stop()
        if self.popup is not None:
            if isValid(self.popup):
                self.popup.hide()
                self.popup.deleteLater()
            self.popup = None

    def stop(self):
        self.generation += 1
        self._clear()
