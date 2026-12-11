"""Generate PIV recovery values offline and copy them securely."""

import secrets
import sys

from PySide6.QtCore import QCoreApplication
from PySide6.QtWidgets import (
    QApplication,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from yubiui.core.clipboard import clear_pending, copy_sensitive
from yubiui.core.i18n import install_translators
from yubiui.ui.theme import apply_theme


def generate_recovery_values() -> dict[str, str]:
    def digits() -> str:
        return "".join(str(secrets.randbelow(10)) for _ in range(8))

    pin = digits()
    puk = digits()
    while puk == pin:
        puk = digits()
    return {"pin": pin, "puk": puk, "management_key": secrets.token_hex(32)}


class RecoveryValuesWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(
            QCoreApplication.translate("RecoveryValuesWindow", "PIV kurtarma değerleri")
        )
        self.setMinimumWidth(620)
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        explanation = QLabel(
            QCoreApplication.translate(
                "RecoveryValuesWindow",
                "Bu değerler seçtiğiniz bir YubiKey için üretilir. Cihaza yazılmaz, dosyaya veya loglara kaydedilmez. Değerleri parola yöneticisine kaydettikten sonra pencereyi kapatın.",
            )
        )
        explanation.setWordWrap(True)
        explanation.setObjectName("pageSubtitle")
        layout.addWidget(explanation)
        form = QFormLayout()
        self.fields: dict[str, QLineEdit] = {}
        self.copy_buttons: dict[str, QPushButton] = {}
        self.show_buttons: dict[str, QPushButton] = {}
        for key, label in (
            ("pin", "PIV PIN"),
            ("puk", "PIV PUK"),
            (
                "management_key",
                QCoreApplication.translate(
                    "RecoveryValuesWindow", "AES-256 yönetim anahtarı"
                ),
            ),
        ):
            field = QLineEdit()
            field.setReadOnly(True)
            field.setEchoMode(QLineEdit.EchoMode.Password)
            field.setMinimumWidth(230)
            self.fields[key] = field
            copy_button = QPushButton(
                QCoreApplication.translate("RecoveryValuesWindow", "Kopyala")
            )
            copy_button.clicked.connect(lambda _checked=False, k=key: self._copy(k))
            self.copy_buttons[key] = copy_button
            show_button = QPushButton(
                QCoreApplication.translate("RecoveryValuesWindow", "Göster")
            )
            show_button.clicked.connect(lambda _checked=False, k=key: self._toggle(k))
            self.show_buttons[key] = show_button
            row = QHBoxLayout()
            row.addWidget(field, 1)
            row.addWidget(show_button)
            row.addWidget(copy_button)
            form.addRow(label, row)
        layout.addLayout(form)
        self.status = QLabel()
        self.status.setWordWrap(True)
        self.status.setObjectName("pageSubtitle")
        layout.addWidget(self.status)
        regenerate = QPushButton(
            QCoreApplication.translate("RecoveryValuesWindow", "Yeni değerler üret")
        )
        regenerate.clicked.connect(self._regenerate)
        layout.addWidget(regenerate, 0)
        self._regenerate()

    def _regenerate(self) -> None:
        clear_pending()
        values = generate_recovery_values()
        for key, field in self.fields.items():
            field.setText(values[key])
            field.setEchoMode(QLineEdit.EchoMode.Password)
            self.show_buttons[key].setText(
                QCoreApplication.translate("RecoveryValuesWindow", "Göster")
            )
        self.status.setText(
            QCoreApplication.translate(
                "RecoveryValuesWindow",
                "Değerler üretildi; önce parola yöneticisine kaydedin.",
            )
        )

    def _toggle(self, key: str) -> None:
        field = self.fields[key]
        hidden = field.echoMode() == QLineEdit.EchoMode.Password
        field.setEchoMode(
            QLineEdit.EchoMode.Normal if hidden else QLineEdit.EchoMode.Password
        )
        self.show_buttons[key].setText(
            QCoreApplication.translate("RecoveryValuesWindow", "Gizle")
            if hidden
            else QCoreApplication.translate("RecoveryValuesWindow", "Göster")
        )

    def _copy(self, key: str) -> None:
        delay = copy_sensitive(self.fields[key].text(), clear_after=60)
        self.status.setText(
            QCoreApplication.translate(
                "RecoveryValuesWindow",
                "Kopyalandı; {0} saniye sonra pano temizlenecek. Şimdi parola yöneticisine yapıştırın.",
            ).format(delay)
        )

    def clear(self) -> None:
        clear_pending()
        for field in self.fields.values():
            field.clear()
        self.status.clear()

    def closeEvent(self, event) -> None:
        self.clear()
        super().closeEvent(event)


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("yubiUI")
    install_translators(app)
    apply_theme(app)
    window = RecoveryValuesWindow()
    app.aboutToQuit.connect(window.clear)
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
