import sys
from pathlib import Path

from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from yubiui.core.i18n import install_translators
from yubiui.ui.finder import install_services
from yubiui.ui.main_window import MainWindow
from yubiui.ui.theme import apply_theme

ICON_PATH = Path(__file__).parent / "yubiui" / "assets" / "icon.png"


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("yubiUI")
    install_translators(app)
    if ICON_PATH.exists():
        app.setWindowIcon(QIcon(str(ICON_PATH)))
    apply_theme(app)
    app.styleHints().colorSchemeChanged.connect(lambda _scheme: apply_theme(app))
    window = MainWindow()
    if window.menu_bar.tray.isVisible():
        app.setQuitOnLastWindowClosed(False)
    app.aboutToQuit.connect(window.shutdown)
    window.show()
    app.finder_services = install_services(app, window)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
