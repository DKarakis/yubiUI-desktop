"""Generate page screenshots for design review using the offscreen backend."""

import os
import sys
import tempfile
import time
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication

from yubiui.core.i18n import install_translators
from yubiui.ui.main_window import MainWindow
from yubiui.ui.theme import apply_theme


def main() -> int:
    output_dir = Path(tempfile.mkdtemp(prefix="yubiui-screenshots-"))
    app = QApplication(sys.argv)
    app.setApplicationName("yubiUI")
    install_translators(app)
    apply_theme(app)
    window = MainWindow()
    window.resize(980, 640)
    window.show()

    def shoot() -> None:
        theme = os.environ.get("YUBIUI_THEME", "auto")
        for index, page in enumerate(window.pages):
            window.sidebar.setCurrentRow(index)
            app.processEvents()
            deadline = time.monotonic() + 8
            while page.is_busy and time.monotonic() < deadline:
                app.processEvents()
                time.sleep(0.05)
            app.processEvents()
            if page.is_busy:
                raise RuntimeError(
                    f"{page.title} ekran görüntüsü için zamanında yüklenmedi"
                )
            window.grab().save(str(output_dir / f"yubiui_{theme}_{index}.png"))
        window.shutdown()
        app.quit()

    QTimer.singleShot(2500, shoot)
    app.exec()
    print(f"ekran görüntüleri alındı: {output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
