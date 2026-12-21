"""Main window: sidebar navigation and device-monitor integration."""

import json
import sys
from datetime import datetime
from html import escape
from pathlib import Path

from PySide6.QtCore import (
    QCoreApplication,
    QItemSelectionModel,
    QSettings,
    QSignalBlocker,
    QSize,
    Qt,
)
from PySide6.QtGui import QAction, QActionGroup, QFontDatabase
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from .. import __version__
from ..core import worker
from ..core.clipboard import clear_pending
from ..core.diagnostics import device_diagnostics, system_diagnostics
from ..core.history import HistoryStore
from ..core.i18n import LANGUAGE_SETTING, selected_language
from ..core.login_item import LoginItemManager
from ..core.monitor import ConnectedDevice, DeviceMonitor
from ..core.ops import with_device
from .file_signing import FileSigningDialog
from .git_signing import GitSigningDialog
from .history import HistoryDialog
from .menu_bar import MenuBarController
from .pages.advanced import AdvancedPage
from .pages.base import BasePage
from .pages.dashboard import DashboardPage
from .pages.fido import FidoPage
from .pages.oath import OathPage
from .pages.openpgp import OpenPgpPage
from .pages.otp import OtpPage
from .pages.piv import PivPage
from .pages.security import SecurityPage
from .pages.ssh_agent import SshAgentPage
from .quick_totp import QuickTotpDialog
from .recovery import RecoveryWizard
from .theme import current_theme
from .widgets import error_box, info_box


class KeySwitcher(QListWidget):
    def selectionCommand(self, index, event=None):
        # A connected key stays selected even on modifier-click or empty space.
        flag = QItemSelectionModel.SelectionFlag
        if not index.isValid() or not index.flags() & Qt.ItemFlag.ItemIsEnabled:
            return flag.NoUpdate
        command = super().selectionCommand(index, event)
        if command & (flag.Toggle | flag.Deselect):
            return flag.ClearAndSelect
        return command


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(
            QCoreApplication.translate("MainWindow", "yubiUI — YubiKey Yönetimi")
        )
        self.resize(1100, 760)
        self.history = HistoryStore()
        self.login_item = LoginItemManager()
        self._settings = QSettings("yubiUI", "yubiUI")
        self._shutting_down = False

        central = QWidget()
        self.setCentralWidget(central)
        layout = QHBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        self.dashboard = DashboardPage()
        security_page = SecurityPage()
        security_page.navigateRequested.connect(self._open_page)
        self.signing_dialog = None
        self.ssh_agent = SshAgentPage()
        self.ssh_agent.files_button.clicked.connect(
            lambda: self.show_file_signing(True)
        )
        self.ssh_agent.git_button.clicked.connect(self.show_git_signing)
        self.pages: list[BasePage] = [
            self.dashboard,
            security_page,
            OathPage(),
            PivPage(),
            OtpPage(),
            FidoPage(),
            OpenPgpPage(),
            AdvancedPage(),
            self.ssh_agent,
        ]

        sidebar_container = QWidget()
        sidebar_container.setObjectName("sidebarContainer")
        sidebar_container.setFixedWidth(210)
        sidebar_layout = QVBoxLayout(sidebar_container)
        sidebar_layout.setContentsMargins(0, 0, 0, 0)
        sidebar_layout.setSpacing(0)
        brand = QLabel(QCoreApplication.translate("MainWindow", "yubiUI"))
        brand.setObjectName("sidebarTitle")
        brand.setContentsMargins(22, 22, 12, 0)
        sidebar_layout.addWidget(brand)
        brand_subtitle = QLabel(
            QCoreApplication.translate("MainWindow", "YubiKey Yönetimi")
        )
        brand_subtitle.setObjectName("sidebarSubtitle")
        brand_subtitle.setContentsMargins(22, 2, 12, 16)
        sidebar_layout.addWidget(brand_subtitle)

        self.key_label = QLabel(
            QCoreApplication.translate("MainWindow", "BAĞLI CİHAZLAR")
        )
        self.key_label.setObjectName("sidebarSection")
        self.key_label.setContentsMargins(22, 0, 12, 5)
        self.key_switcher = KeySwitcher()
        self.key_switcher.setObjectName("keySwitcher")
        self.key_switcher.setAccessibleName(self.key_label.text())
        self.key_switcher.setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff
        )
        self.key_switcher.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        self.key_switcher.currentItemChanged.connect(self._select_key)
        self.key_switcher.itemDoubleClicked.connect(self._edit_key_alias)
        for widget in (self.key_label, self.key_switcher):
            sidebar_layout.addWidget(widget)
            widget.hide()

        section_label = QLabel(QCoreApplication.translate("MainWindow", "UYGULAMALAR"))
        section_label.setObjectName("sidebarSection")
        section_label.setContentsMargins(22, 0, 12, 8)
        sidebar_layout.addWidget(section_label)

        self.sidebar = QListWidget()
        self.sidebar.setObjectName("sidebar")
        for page in self.pages:
            self.sidebar.addItem(page.title)
            self.sidebar.item(self.sidebar.count() - 1).setSizeHint(QSize(160, 40))
        sidebar_layout.addWidget(self.sidebar, 1)
        version_label = QLabel(
            QCoreApplication.translate("MainWindow", "Sürüm {0}").format(__version__)
        )
        version_label.setObjectName("sidebarVersion")
        version_label.setContentsMargins(22, 8, 12, 16)
        sidebar_layout.addWidget(version_label)
        layout.addWidget(sidebar_container)

        self.stack = QStackedWidget()
        for page in self.pages:
            page.history = self.history
            page.operation_state_changed.connect(self._update_switcher_state)
            self.stack.addWidget(page)
        layout.addWidget(self.stack, 1)

        self.sidebar.currentRowChanged.connect(self._page_selected)
        self.sidebar.setCurrentRow(0)

        self.device_status = QLabel()
        self.statusBar().addPermanentWidget(self.device_status)
        self.monitor = DeviceMonitor(parent=self)
        self._set_status(None)
        self.monitor.devices_changed.connect(self._update_keys)
        self.monitor.changed.connect(self._device_changed)

        self._build_menus()
        self.menu_bar = MenuBarController(self)
        self.monitor.start()
        oath = next(page for page in self.pages if page.title == "Authenticator")
        oath.codeCopied.connect(self._code_copied)

    def _build_menus(self) -> None:
        app_menu = self.menuBar().addMenu(
            QCoreApplication.translate("MainWindow", "yubiUI")
        )
        about = QAction(
            QCoreApplication.translate("MainWindow", "yubiUI Hakkında"), self
        )
        about.setMenuRole(QAction.MenuRole.AboutRole)
        about.triggered.connect(self._about)
        app_menu.addAction(about)
        licenses_action = QAction(
            QCoreApplication.translate("MainWindow", "Üçüncü Taraf Lisansları…"), self
        )
        licenses_action.triggered.connect(self.show_licenses)
        app_menu.addAction(licenses_action)
        language_menu = app_menu.addMenu(
            QCoreApplication.translate("MainWindow", "Dil")
        )
        self._language_group = QActionGroup(self)
        self._language_group.setExclusive(True)
        self._language_actions = {}
        current_language = selected_language(self._settings)
        for code, label in (
            ("system", QCoreApplication.translate("MainWindow", "Sistem varsayılanı")),
            ("en", "English"),
            ("tr", "Türkçe"),
        ):
            action = QAction(label, self)
            action.setCheckable(True)
            action.setChecked(code == current_language)
            action.triggered.connect(
                lambda _checked=False, value=code: self._set_language(value)
            )
            self._language_group.addAction(action)
            language_menu.addAction(action)
            self._language_actions[code] = action
        app_menu.addSeparator()
        if sys.platform == "darwin":
            self._login_action = QAction(
                QCoreApplication.translate("MainWindow", "Başlangıçta aç"), self
            )
            self._login_action.setCheckable(True)
            self._login_action.setChecked(self.login_item.is_enabled())
            self._login_action.triggered.connect(self.toggle_login_item)
            app_menu.addAction(self._login_action)
            app_menu.addSeparator()
        self._hide_after_copy_action = QAction(
            QCoreApplication.translate(
                "MainWindow", "Kod kopyalanınca pencereyi gizle"
            ),
            self,
        )
        self._hide_after_copy_action.setCheckable(True)
        self._hide_after_copy_action.setChecked(
            self._settings.value("ui/hide_after_copy", False, type=bool)
        )
        self._hide_after_copy_action.triggered.connect(
            lambda checked: self._settings.setValue("ui/hide_after_copy", checked)
        )
        app_menu.addAction(self._hide_after_copy_action)
        app_menu.addSeparator()
        quit_action = QAction(
            QCoreApplication.translate("MainWindow", "yubiUI'den Çık"), self
        )
        quit_action.setMenuRole(QAction.MenuRole.QuitRole)
        quit_action.setShortcut("Ctrl+Q")
        quit_action.triggered.connect(self.request_quit)
        app_menu.addAction(quit_action)

        page_menu = self.menuBar().addMenu(
            QCoreApplication.translate("MainWindow", "Sayfa")
        )
        for index, page in enumerate(self.pages):
            action = QAction(page.title, self)
            action.setShortcut(f"Ctrl+{index + 1}")
            action.triggered.connect(
                lambda _checked=False, i=index: self.sidebar.setCurrentRow(i)
            )
            page_menu.addAction(action)

        page_menu.addSeparator()
        self.file_action = QAction(
            QCoreApplication.translate("MainWindow", "Dosya imzalama merkezi…"), self
        )
        self.file_action.setShortcut("Ctrl+Shift+S")
        self.file_action.triggered.connect(lambda: self.show_file_signing(False))
        page_menu.addAction(self.file_action)
        self.git_action = QAction(self.tr("Git imzalama…"), self)
        self.git_action.triggered.connect(self.show_git_signing)
        page_menu.addAction(self.git_action)

        device_menu = self.menuBar().addMenu(
            QCoreApplication.translate("MainWindow", "Cihaz")
        )
        self.alias_action = QAction(self.dashboard.alias_button.text(), self)
        self.alias_action.triggered.connect(self.edit_alias)
        device_menu.addAction(self.alias_action)
        self._update_alias_controls()
        recovery = QAction(
            QCoreApplication.translate("MainWindow", "Kurtarma sihirbazı…"), self
        )
        recovery.triggered.connect(self.show_recovery_wizard)
        device_menu.addAction(recovery)
        quick_totp = QAction(
            QCoreApplication.translate("MainWindow", "Hızlı TOTP…"), self
        )
        quick_totp.setShortcut("Ctrl+K")
        quick_totp.triggered.connect(self.show_quick_totp)
        device_menu.addAction(quick_totp)
        refresh = QAction(
            QCoreApplication.translate("MainWindow", "Sayfayı yenile"), self
        )
        refresh.setShortcut("Ctrl+R")
        refresh.triggered.connect(
            lambda _checked=False: self.pages[self.stack.currentIndex()].refresh()
        )
        device_menu.addAction(refresh)
        device_menu.addSeparator()
        history_action = QAction(
            QCoreApplication.translate("MainWindow", "İşlem geçmişi…"), self
        )
        history_action.triggered.connect(self.show_history)
        device_menu.addAction(history_action)
        self._diagnostics_action = QAction(
            QCoreApplication.translate("MainWindow", "Tanılama raporu dışa aktar…"),
            self,
        )
        self._diagnostics_action.triggered.connect(self.export_diagnostics)
        device_menu.addAction(self._diagnostics_action)

    def _set_language(self, language: str) -> None:
        if language == selected_language(self._settings):
            return
        self._settings.setValue(LANGUAGE_SETTING, language)
        self._settings.sync()
        info_box(
            self,
            QCoreApplication.translate("MainWindow", "Dil"),
            QCoreApplication.translate(
                "MainWindow",
                "Dil değişikliği yubiUI yeniden başlatıldığında uygulanacak.",
            ),
        )

    def _about(self) -> None:
        QMessageBox.about(
            self,
            QCoreApplication.translate("MainWindow", "yubiUI"),
            QCoreApplication.translate(
                "MainWindow",
                "yubiUI — YubiKey yönetim arayüzü\n\nOATH, PIV, OTP, FIDO2 ve OpenPGP için tek cihaz yönetimi.\nGüvenlik denetimi ve gelişmiş cihaz yapılandırması içerir.\nyubikit + PySide6 ile geliştirildi.\n\nQt/PySide6, LGPLv3 kapsamında değiştirilebilir paylaşımlı kütüphaneler olarak kullanılır. Ayrıntılar Üçüncü Taraf Lisansları menüsündedir.",
            ),
        )

    def show_licenses(self) -> None:
        if getattr(sys, "frozen", False):
            path = Path(sys.executable).resolve().parents[1] / "Resources"
            path /= "licenses/THIRD_PARTY_NOTICES.txt"
        else:
            from ..core.notices import ROOT, collect

            path = ROOT / "build/licenses/THIRD_PARTY_NOTICES.txt"
            if not path.exists():
                path = collect()
        if not path.is_file():
            error_box(
                self,
                QCoreApplication.translate("MainWindow", "Lisanslar"),
                QCoreApplication.translate(
                    "MainWindow", "Üçüncü taraf lisans dosyası bulunamadı."
                ),
            )
            return
        dialog = QDialog(self)
        dialog.setWindowTitle(
            QCoreApplication.translate("MainWindow", "Üçüncü Taraf Lisansları")
        )
        dialog.resize(800, 650)
        layout = QVBoxLayout(dialog)
        text = QPlainTextEdit(dialog)
        text.setReadOnly(True)
        text.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        text.setPlainText(path.read_text(encoding="utf-8"))
        layout.addWidget(text)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close, dialog)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        dialog.exec()

    def disconnected_status(self) -> str:
        if self.monitor.devices:
            return QCoreApplication.translate(
                "MainWindow", "Cihaz kimlikleri çakışıyor"
            )
        return QCoreApplication.translate("MainWindow", "YubiKey takılı değil")

    def _set_status(self, device) -> None:
        theme = current_theme()
        if device is None:
            dot = QCoreApplication.translate(
                "MainWindow", '<span style="color:{0}">●</span>'
            ).format(theme.offline)
            self.device_status.setText(f"{dot} {self.disconnected_status()}")
        else:
            dot = QCoreApplication.translate(
                "MainWindow", '<span style="color:{0}">●</span>'
            ).format(theme.ok)
            self.device_status.setText(
                QCoreApplication.translate("MainWindow", "{0} Bağlı: {1}").format(
                    dot, escape(self.device_label(device))
                )
            )

    def _page_selected(self, index: int) -> None:
        self.stack.setCurrentIndex(index)
        self.pages[index].refresh()

    def _open_page(self, title: str) -> None:
        for index, page in enumerate(self.pages):
            if page.title == title:
                self.sidebar.setCurrentRow(index)
                return

    def toggle_login_item(self, checked: bool) -> None:
        if sys.platform != "darwin":
            return
        self._login_action.setEnabled(False)

        def done(_result=None) -> None:
            self._login_action.setEnabled(True)
            self._login_action.setChecked(self.login_item.is_enabled())

        def fail(message: str) -> None:
            self._login_action.setEnabled(True)
            self._login_action.setChecked(self.login_item.is_enabled())
            error_box(
                self,
                QCoreApplication.translate("MainWindow", "Başlangıçta açma"),
                message,
            )

        worker.run_task(lambda: self.login_item.set_enabled(checked), done, fail)

    def show_history(self) -> None:
        HistoryDialog(self, self.history).exec()

    def show_quick_totp(self) -> None:
        oath = next(page for page in self.pages if page.title == "Authenticator")
        dialog = QuickTotpDialog(self, oath)
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dialog.exec()

    def show_git_signing(self):
        if self.signing_dialog is None and not self._shutting_down:
            self._show_signing(GitSigningDialog(self))

    def show_file_signing(self, signing=False, paths=None) -> None:
        if self._shutting_down or self.signing_dialog is not None:
            return
        self._show_signing(FileSigningDialog(self, signing), paths)

    def _show_signing(self, dialog, paths=None):
        self.signing_dialog = dialog

        def finished(_result):
            dialog.cancel.set()
            dialog.deleteLater()
            self.signing_dialog = None

        # Return to AppKit immediately, including when launched from Finder.
        dialog.finished.connect(finished)
        dialog.setWindowModality(Qt.WindowModality.ApplicationModal)
        dialog.show()
        if paths:
            dialog.load(paths)

    def show_recovery_wizard(self) -> None:
        RecoveryWizard(self, self.monitor).exec()

    def _code_copied(self) -> None:
        if self._hide_after_copy_action.isChecked() and self.menu_bar.tray.isVisible():
            self.hide()

    def export_diagnostics(self) -> None:
        report = system_diagnostics()
        device = self.monitor.device
        if device is None:
            self._save_diagnostics(report)
            return
        self._diagnostics_action.setEnabled(False)

        def ok(device_report) -> None:
            self._diagnostics_action.setEnabled(True)
            report.update(device_report)
            self._save_diagnostics(report)

        def fail(message: str) -> None:
            self._diagnostics_action.setEnabled(True)
            error_box(
                self, QCoreApplication.translate("MainWindow", "Tanılama"), message
            )

        worker.run_task(
            lambda: with_device(device.fingerprint, device_diagnostics), ok, fail
        )

    def _save_diagnostics(self, report: dict) -> None:
        default_name = f"yubiui-diagnostics-{datetime.now():%Y%m%d-%H%M%S}.json"
        path, _ = QFileDialog.getSaveFileName(
            self,
            QCoreApplication.translate("MainWindow", "Tanılama raporunu kaydet"),
            default_name,
            QCoreApplication.translate("MainWindow", "JSON (*.json)"),
        )
        if not path:
            return
        try:
            Path(path).write_text(
                json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            error_box(
                self,
                QCoreApplication.translate("MainWindow", "Tanılama"),
                QCoreApplication.translate(
                    "MainWindow", "Rapor kaydedilemedi: {0}"
                ).format(exc),
            )
            return
        info_box(
            self,
            QCoreApplication.translate("MainWindow", "Tanılama"),
            QCoreApplication.translate("MainWindow", "Rapor kaydedildi:\n{0}").format(
                path
            ),
        )

    def request_quit(self) -> None:
        if self._shutting_down:
            return
        self.hide()
        self.shutdown(lambda _completed: QApplication.instance().quit())

    def shutdown(self, on_complete=None) -> None:
        """Clear transient data without blocking the GUI on active device work."""
        if self._shutting_down:
            return
        self._shutting_down = True
        if self.signing_dialog is not None:
            self.signing_dialog.touch_feedback.stop()
            self.signing_dialog.cancel.set()
        for page in self.pages:
            page.touch_feedback.stop()
        self.monitor.stop()
        self.menu_bar.shutdown()
        clear_pending()
        self.ssh_agent.shutdown(lambda: worker.shutdown(on_complete=on_complete))

    def _alias(self, device: ConnectedDevice) -> str:
        if not device.suffix:
            return ""
        return self._settings.value(f"aliases/{device.fingerprint}", "", type=str)

    def _key_suffix(self, device: ConnectedDevice) -> str:
        if device.suffix:
            return f"••{device.suffix}"
        return f"#{self.monitor.devices.index(device) + 1}"

    def device_label(self, device: ConnectedDevice) -> str:
        alias = self._alias(device)
        label = f"{alias} · {device.name}" if alias else device.name
        if len(self.monitor.devices) > 1:
            label += f"  {self._key_suffix(device)}"
        return label

    def _update_alias_controls(self) -> None:
        device = self.monitor.device
        enabled = bool(device and device.suffix)
        self.alias_action.setEnabled(enabled)
        self.dashboard.alias_button.setVisible(enabled)

    def _alias_unavailable(self) -> str:
        return QCoreApplication.translate(
            "MainWindow",
            "Seri numarası okunamadığı için bu cihaza takma ad verilemiyor.",
        )

    def _edit_key_alias(self, item: QListWidgetItem) -> None:
        device = self.monitor.device
        if device and device.fingerprint == item.data(Qt.ItemDataRole.UserRole):
            self.edit_alias()

    def edit_alias(self) -> None:
        device = self.monitor.device
        if not device:
            return
        if not device.suffix:
            info_box(self, self.alias_action.text(), self._alias_unavailable())
            return
        dialog = QInputDialog(self)
        dialog.setWindowTitle(self.alias_action.text())
        dialog.setLabelText(
            QCoreApplication.translate(
                "MainWindow",
                "{0}  ••{1}\nBu Mac’te kullanılacak takma adı girin. Kaldırmak için boş bırakın.",
            ).format(device.name, device.suffix)
        )
        dialog.setTextValue(self._alias(device))
        dialog.findChild(QLineEdit).setMaxLength(32)
        accepted = dialog.exec()
        alias = dialog.textValue().strip()
        dialog.deleteLater()
        if not accepted or not self.monitor.can_select(device.fingerprint):
            return
        key = f"aliases/{device.fingerprint}"
        if alias:
            self._settings.setValue(key, alias)
        else:
            self._settings.remove(key)
        self._update_keys()

    def _update_switcher_state(self) -> None:
        pending = any(page.tracked_operation_pending for page in self.pages)
        self.key_switcher.setEnabled(not pending)

    def _select_key(self, item: QListWidgetItem | None) -> None:
        if item is not None:
            self.monitor.select(item.data(Qt.ItemDataRole.UserRole))

    def _update_keys(self) -> None:
        devices = self.monitor.devices
        conflict = QCoreApplication.translate(
            "MainWindow",
            "Aynı kimliğe sahip YubiKey’ler ayrı ayrı seçilemiyor. Bu cihazlardan yalnızca birini bağlı bırakın.",
        )
        for page in self.pages:
            page.placeholder.setText(
                conflict
                if devices and not self.monitor.device
                else page.disconnected_text
            )
        self._set_status(self.monitor.device)
        self.menu_bar.update_status(self.monitor.device)
        switcher = self.key_switcher
        self.key_label.setVisible(len(devices) > 1)
        switcher.setVisible(len(devices) > 1)
        with QSignalBlocker(switcher):
            switcher.clear()
            if len(devices) < 2:
                return
            for device in devices:
                selectable = self.monitor.can_select(device.fingerprint)
                suffix = self._key_suffix(device) if selectable else "⚠"
                name = (
                    (self._alias(device) or device.name) if selectable else device.name
                )
                item = QListWidgetItem(f"{name}  {suffix}", switcher)
                item.setData(Qt.ItemDataRole.UserRole, device.fingerprint)
                item.setSizeHint(QSize(160, 36))
                if not selectable:
                    item.setFlags(Qt.ItemFlag.NoItemFlags)
                    item.setToolTip(conflict)
                    continue
                tooltip = escape(self.device_label(device))
                if not device.suffix:
                    tooltip += "<br>" + escape(self._alias_unavailable())
                item.setToolTip(f"<qt>{tooltip}</qt>")
                if device == self.monitor.device:
                    switcher.setCurrentItem(item)
            switcher.setFixedHeight(36 * min(len(devices), 3) + 12)

    def _device_changed(self, device) -> None:
        self._update_alias_controls()
        if device is not None and self.key_switcher.count():
            with QSignalBlocker(self.key_switcher):
                self.key_switcher.setCurrentRow(self.monitor.devices.index(device))
        for page in self.pages:
            page.set_device(device)
        self._set_status(device)
