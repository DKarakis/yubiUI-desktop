"""Audit page combining security status across applications."""

from PySide6.QtCore import QT_TRANSLATE_NOOP, QCoreApplication, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from ...core.audit import security_audit
from ..theme import current_theme
from ..widgets import error_box
from .base import BasePage

LEVEL_LABELS = {
    "risk": QT_TRANSLATE_NOOP("SecurityPage", "Risk"),
    "warning": QT_TRANSLATE_NOOP("SecurityPage", "Uyarı"),
    "info": QT_TRANSLATE_NOOP("SecurityPage", "Bilgi"),
    "good": QT_TRANSLATE_NOOP("SecurityPage", "İyi"),
}


class SecurityPage(BasePage):
    title = QT_TRANSLATE_NOOP("SecurityPage", "Güvenlik Denetimi")
    subtitle = QT_TRANSLATE_NOOP(
        "SecurityPage",
        "PIN'ler, anahtarlar, sertifikalar ve kullanıcı doğrulama ayarları",
    )
    navigateRequested = Signal(str)

    def build_ui(self, layout: QVBoxLayout) -> None:
        summary_group = QGroupBox(QCoreApplication.translate("SecurityPage", "Özet"))
        summary_layout = QHBoxLayout(summary_group)
        self.summary = QLabel(
            QCoreApplication.translate("SecurityPage", "Denetim bekleniyor…")
        )
        self.summary.setWordWrap(True)
        summary_layout.addWidget(self.summary, 1)
        refresh_btn = QPushButton(
            QCoreApplication.translate("SecurityPage", "Yeniden denetle")
        )
        refresh_btn.clicked.connect(self.refresh)
        summary_layout.addWidget(refresh_btn)
        layout.addWidget(summary_group)

        checks_group = QGroupBox(QCoreApplication.translate("SecurityPage", "Bulgular"))
        checks_layout = QVBoxLayout(checks_group)
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(
            [
                QCoreApplication.translate("SecurityPage", "Durum"),
                QCoreApplication.translate("SecurityPage", "Kontrol"),
                QCoreApplication.translate("SecurityPage", "Açıklama"),
                QCoreApplication.translate("SecurityPage", "Sayfa"),
            ]
        )
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setWordWrap(True)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(38)
        self.table.setMinimumHeight(360)
        checks_layout.addWidget(self.table)
        row = QHBoxLayout()
        open_btn = QPushButton(
            QCoreApplication.translate("SecurityPage", "İlgili ayarlara git")
        )
        open_btn.clicked.connect(self.open_settings)
        row.addWidget(open_btn)
        row.addStretch(1)
        checks_layout.addLayout(row)
        layout.addWidget(checks_group, 1)

    def reset_transient(self) -> None:
        self.summary.setText(
            QCoreApplication.translate("SecurityPage", "Denetim bekleniyor…")
        )
        self.table.setRowCount(0)

    def refresh(self) -> None:
        self.run_op(security_audit, self._show)

    def _show(self, checks: list[dict]) -> None:
        counts = {
            level: sum(c["level"] == level for c in checks) for level in LEVEL_LABELS
        }
        self.summary.setText(
            QCoreApplication.translate(
                "SecurityPage",
                "{0} risk · {1} uyarı · {2} bilgi · {3} iyi durumda\nDenetim PIN denemesi yapmaz ve cihaz yapılandırmasını değiştirmez.",
            ).format(counts["risk"], counts["warning"], counts["info"], counts["good"])
        )
        theme = current_theme()
        colors = {
            "risk": QColor(theme.danger),
            "warning": QColor("#bc8a00" if theme.text == "#1f2328" else "#d29922"),
            "info": QColor(theme.muted),
            "good": QColor(theme.ok),
        }
        self.table.setRowCount(len(checks))
        for row, check in enumerate(checks):
            level = QCoreApplication.translate(
                "SecurityPage", LEVEL_LABELS[check["level"]]
            )
            values = [level, check["title"], check["detail"], check["target"]]
            for col, value in enumerate(values):
                item = QTableWidgetItem(value)
                if col == 0:
                    item.setForeground(colors[check["level"]])
                if col == 2:
                    item.setToolTip(value)
                self.table.setItem(row, col, item)
        self.table.resizeRowsToContents()

    def open_settings(self) -> None:
        row = self.table.currentRow()
        if row < 0:
            error_box(
                self,
                QCoreApplication.translate("SecurityPage", "Seçim yok"),
                QCoreApplication.translate(
                    "SecurityPage", "Önce bir denetim bulgusu seçin."
                ),
            )
            return
        self.navigateRequested.emit(self.table.item(row, 3).text())
