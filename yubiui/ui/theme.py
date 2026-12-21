"""Light/dark theme definitions and stylesheet generation.

Colors are explicitly tuned because macOS dark mode can produce poor contrast
with ``palette()`` role references. ``apply_theme`` is called again when the
system theme changes.

For development and testing, ``YUBIUI_THEME=dark|light`` overrides the theme.
"""

import os
from dataclasses import dataclass
from string import Template

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QApplication


@dataclass(frozen=True)
class Theme:
    window: str
    sidebar: str
    card: str
    base: str
    border: str
    text: str
    muted: str
    accent: str
    accent_hover: str
    accent_pressed: str
    accent_text: str
    button: str
    button_hover: str
    button_pressed: str
    danger: str
    ok: str
    offline: str
    alternate: str


LIGHT = Theme(
    window="#f5f6f8",
    sidebar="#eef0f3",
    card="#ffffff",
    base="#ffffff",
    border="#d9dee5",
    text="#1f2328",
    muted="#66707a",
    accent="#0969da",
    accent_hover="#075fc0",
    accent_pressed="#054fa3",
    accent_text="#ffffff",
    button="#f6f8fa",
    button_hover="#eaeef2",
    button_pressed="#dde3e9",
    danger="#cf222e",
    ok="#1a7f37",
    offline="#8b949e",
    alternate="#f3f5f7",
)

DARK = Theme(
    window="#181a1f",
    sidebar="#121417",
    card="#22262d",
    base="#191c21",
    border="#343b45",
    text="#e4e7eb",
    muted="#9aa3ad",
    accent="#3b82f6",
    accent_hover="#2f74e8",
    accent_pressed="#2563c7",
    accent_text="#ffffff",
    button="#2b3138",
    button_hover="#353c45",
    button_pressed="#3f4750",
    danger="#f85149",
    ok="#3fb950",
    offline="#6e7681",
    alternate="#1c2026",
)


def current_theme() -> Theme:
    override = os.environ.get("YUBIUI_THEME", "").lower()
    if override == "dark":
        return DARK
    if override == "light":
        return LIGHT
    scheme = QGuiApplication.styleHints().colorScheme()
    return DARK if scheme == Qt.ColorScheme.Dark else LIGHT


_STYLESHEET = Template(
    """
QMainWindow, QDialog { background: $window; }

QLabel { color: $text; background: transparent; }
QLabel[class="infoKey"] { color: $muted; }
QLabel#placeholder { color: $muted; font-size: 15px; }
QLabel#pageTitle { font-size: 24px; font-weight: 700; }
QLabel#pageSubtitle { color: $muted; font-size: 13px; }

QTabBar#fileModes::tab {
    background: $button; color: $text; border: 1px solid $border;
    border-radius: 7px; margin-left: 4px; padding: 7px 12px;
}
QTabBar#fileModes::tab:selected { background: $accent; color: $accent_text; border-color: $accent; }
QLabel#signing-success, QLabel#signing-warning, QLabel#signing-error {
    background: $card; border-radius: 6px; padding: 8px 12px;
}
QLabel#signing-success { border-left: 4px solid $ok; }
QLabel#signing-warning { border-left: 4px solid #d29922; }
QLabel#signing-error { border-left: 4px solid $danger; }

QWidget#sidebarContainer {
    background: $sidebar;
    border: none;
    border-right: 1px solid $border;
}
QLabel#sidebarTitle { color: $text; font-size: 22px; font-weight: 700; }
QLabel#sidebarSubtitle { color: $muted; font-size: 11px; }
QLabel#sidebarSection { color: $muted; font-size: 10px; font-weight: 600; }
QLabel#sidebarVersion { color: $muted; font-size: 11px; }
QListWidget#keySwitcher {
    background: transparent;
    border: none;
    margin-bottom: 12px;
    outline: 0;
    font-size: 12px;
}
QListWidget#keySwitcher::item {
    background: $card;
    color: $text;
    border: 1px solid $border;
    margin: 2px 10px;
    padding: 0 9px;
    border-radius: 7px;
}
QListWidget#keySwitcher::item:hover { background: $button_hover; }
QListWidget#keySwitcher::item:disabled { color: $muted; background: $sidebar; }
QListWidget#keySwitcher::item:selected {
    border-color: $accent;
    color: $accent;
    font-weight: 600;
}
QListWidget#keySwitcher:focus::item:selected { border-width: 2px; }
QListWidget#sidebar {
    background: transparent;
    border: none;
    outline: 0;
}
QListWidget#sidebar::item {
    padding: 10px 14px;
    margin: 3px 8px;
    border-radius: 8px;
    color: $text;
}
QListWidget#sidebar::item:selected {
    background: $accent;
    color: $accent_text;
    font-weight: 600;
}
QListWidget#sidebar::item:hover:!selected { background: $button_hover; }

QGroupBox {
    background: $card;
    border: 1px solid $border;
    border-radius: 12px;
    margin-top: 18px;
    padding-top: 16px;
    font-weight: 600;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 14px;
    padding: 0 4px;
    color: $text;
}

QPushButton {
    background: $button;
    border: 1px solid $border;
    border-radius: 7px;
    padding: 7px 14px;
    color: $text;
}
QPushButton:hover { background: $button_hover; }
QPushButton:pressed { background: $button_pressed; }
QPushButton:disabled { color: $muted; border-color: $border; }
QPushButton#primary {
    background: $accent;
    border: 1px solid $accent;
    color: $accent_text;
    font-weight: 600;
}
QPushButton#primary:hover { background: $accent_hover; border-color: $accent_hover; }
QPushButton#primary:pressed { background: $accent_pressed; border-color: $accent_pressed; }
QPushButton#primary:disabled {
    background: $button;
    color: $muted;
    border-color: $border;
}
QPushButton#danger { color: $danger; border: 1px solid $danger; }
QPushButton#danger:hover { background: $danger; color: #ffffff; }

QLineEdit, QComboBox, QSpinBox {
    background: $base;
    border: 1px solid $border;
    border-radius: 6px;
    padding: 7px 9px;
    color: $text;
    selection-background-color: $accent;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus { border-color: $accent; }
QPlainTextEdit#recoveryPlan, QPlainTextEdit#gitPreview {
    background: $base;
    color: $text;
    border: 1px solid $border;
    border-radius: 8px;
    padding: 8px;
    selection-background-color: $accent;
    selection-color: $accent_text;
}
QComboBox::drop-down { border: none; width: 24px; }
QComboBox QAbstractItemView {
    background: $card;
    color: $text;
    selection-background-color: $accent;
    selection-color: $accent_text;
}

QTableWidget, QTreeWidget {
    background: $base;
    alternate-background-color: $alternate;
    border: 1px solid $border;
    border-radius: 6px;
    gridline-color: transparent;
    color: $text;
    selection-background-color: $accent;
    selection-color: $accent_text;
}
QTableWidget::item { padding: 8px 6px; }
QTreeWidget::item { padding: 5px 2px; }
QHeaderView::section {
    background: $alternate;
    color: $muted;
    border: none;
    border-bottom: 1px solid $border;
    padding: 8px 6px;
    font-weight: 600;
}

QCheckBox { color: $text; spacing: 8px; }
QStatusBar { background: $sidebar; border-top: 1px solid $border; }
QStatusBar::item { border: none; }
QStatusBar QLabel { padding: 4px 8px; }

QScrollArea { background: transparent; border: none; }
#pageContent { background: $window; }

QScrollBar:vertical {
    background: transparent;
    width: 10px;
    margin: 2px;
}
QScrollBar::handle:vertical {
    background: $border;
    min-height: 30px;
    border-radius: 5px;
}
QScrollBar::handle:vertical:hover { background: $muted; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar:horizontal {
    background: transparent;
    height: 10px;
    margin: 2px;
}
QScrollBar::handle:horizontal {
    background: $border;
    min-width: 30px;
    border-radius: 5px;
}
QScrollBar::handle:horizontal:hover { background: $muted; }
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }

QToolTip {
    background: $card;
    color: $text;
    border: 1px solid $border;
    padding: 4px 8px;
}
"""
)


def build_stylesheet(theme: Theme) -> str:
    return _STYLESHEET.substitute(vars(theme))


def apply_theme(app: QApplication) -> None:
    app.setStyleSheet(build_stylesheet(current_theme()))
