"""Bridge macOS Services requests to the file review dialog."""

import ctypes
import json
import sys
from pathlib import Path

from PySide6.QtCore import QThread
from PySide6.QtWidgets import QApplication

_Review = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.c_char_p)


class FinderServices:
    def __init__(self, window, library: Path):
        self.window = window
        self.callback = _Review(self.receive)
        self.register = ctypes.CDLL(str(library)).YubiUIRegisterServices
        self.register.argtypes = [_Review]
        self.register.restype = None
        self.register(self.callback)

    def close(self):
        self.register(_Review())

    def receive(self, mode, payload):
        # ctypes callbacks must never propagate exceptions into AppKit.
        try:
            app = QApplication.instance()
            if (
                mode not in (0, 1)
                or QThread.currentThread() != app.thread()
                or app.activeModalWidget()
                or self.window._shutting_down
                or self.window.signing_dialog is not None
            ):
                return 0
            paths = json.loads(payload)
            if (
                not isinstance(paths, list)
                or not paths
                or not all(
                    isinstance(p, str) and p.startswith("/") and "\0" not in p
                    for p in paths
                )
            ):
                return 0
            self.window.menu_bar.show_window()
            self.window.show_file_signing(bool(mode), [Path(p) for p in paths])
            return 1
        except Exception:
            return 0


def install_services(app, window):
    if sys.platform == "darwin" and getattr(sys, "frozen", False):
        library = Path(sys._MEIPASS) / "libYubiUIServices.dylib"
        provider = FinderServices(window, library)
        app.aboutToQuit.connect(provider.close)
        return provider
    return None
