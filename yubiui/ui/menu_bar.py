"""macOS menü çubuğu cihaz durumu ve hızlı TOTP erişimi."""

import sys
import time
from pathlib import Path

from PySide6.QtCore import QObject, QSettings
from PySide6.QtGui import QAction, QIcon
from PySide6.QtWidgets import QMenu, QSystemTrayIcon


class MenuBarController(QObject):
    def __init__(self, window):
        super().__init__(window)
        self.window = window
        self.oath = next(page for page in window.pages if page.title == "Authenticator")
        self._settings = QSettings("yubiUI", "yubiUI")
        icon_path = Path(__file__).resolve().parents[1] / "assets" / "trayTemplate.png"
        tray_icon = QIcon(str(icon_path)) if icon_path.exists() else window.windowIcon()
        tray_icon.setIsMask(True)
        self.tray = QSystemTrayIcon(tray_icon, self)
        self.tray.setToolTip("yubiUI — YubiKey Yönetimi")
        self.menu = QMenu(window)
        self.status_action = QAction("YubiKey takılı değil", self.menu)
        self.status_action.setEnabled(False)
        self.menu.addAction(self.status_action)

        open_action = QAction("yubiUI'yi aç", self.menu)
        open_action.triggered.connect(self.show_window)
        self.menu.addAction(open_action)

        self.totp_menu = QMenu("Hızlı TOTP", self.menu)
        self.totp_menu.aboutToShow.connect(self.refresh_totp)
        self.menu.addMenu(self.totp_menu)
        self.show_codes_action = QAction("Menüde kod rakamlarını göster", self.menu)
        self.show_codes_action.setCheckable(True)
        self.show_codes_action.setChecked(
            self._settings.value("oath/show_menu_codes", True, type=bool)
        )
        self.show_codes_action.triggered.connect(self._toggle_show_codes)
        self.menu.addAction(self.show_codes_action)
        self.menu.addSeparator()
        quit_action = QAction("yubiUI'den Çık", self.menu)
        quit_action.triggered.connect(window.request_quit)
        self.menu.addAction(quit_action)
        self.tray.setContextMenu(self.menu)

        window.monitor.changed.connect(self.set_device)
        self.oath.stateChanged.connect(self._rebuild_totp)
        self.set_device(window.monitor.device)
        if sys.platform == "darwin" and QSystemTrayIcon.isSystemTrayAvailable():
            self.tray.show()

    def set_device(self, device) -> None:
        self.status_action.setText(
            f"Bağlı: {device.name}" if device is not None else "YubiKey takılı değil"
        )
        self.totp_menu.setEnabled(device is not None)
        self._rebuild_totp()

    def show_window(self) -> None:
        self.window.show()
        self.window.raise_()
        self.window.activateWindow()

    def open_oath(self) -> None:
        self.show_window()
        self.window._open_page("Authenticator")

    def refresh_totp(self) -> None:
        self._rebuild_totp()
        if self.oath.is_connected and not self.oath.is_busy and not self.oath._locked:
            self.oath.refresh()

    def _rebuild_totp(self) -> None:
        self.totp_menu.clear()
        if not self.oath.is_connected:
            self.totp_menu.addAction("YubiKey takılı değil").setEnabled(False)
            return
        if self.oath._locked:
            action = self.totp_menu.addAction("Önce OATH kilidini aç…")
            action.triggered.connect(self.open_oath)
            return
        credentials = self.oath.quick_credentials()
        now = int(time.time())
        for credential in credentials:
            label = credential["name"]
            if credential["issuer"]:
                label = f"{credential['issuer']} · {label}"
            if credential["code"] and credential["valid_to"] > now:
                remaining = credential["valid_to"] - now
                if self.show_codes_action.isChecked():
                    label += f" — {credential['code']} · {remaining} sn"
                else:
                    label += f" — {remaining} sn"
            else:
                label += " — Kod üret"
            if credential["touch"]:
                label += " · dokunmalı"
            action = self.totp_menu.addAction(label)
            action.setEnabled(not self.oath.is_busy)
            action.triggered.connect(
                lambda _checked=False, c=credential: self.oath.quick_totp(c)
            )
        if not credentials:
            self.totp_menu.addAction("TOTP hesabı yok").setEnabled(False)
        self.totp_menu.addSeparator()
        action = self.totp_menu.addAction("Authenticator'ı aç…")
        action.triggered.connect(self.open_oath)

    def _toggle_show_codes(self, checked: bool) -> None:
        self.show_codes_action.setChecked(checked)
        self._settings.setValue("oath/show_menu_codes", checked)
        self._rebuild_totp()

    def shutdown(self) -> None:
        self.tray.hide()
