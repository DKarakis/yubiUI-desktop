"""Uygulamaların güvenlik durumunu bir araya getiren denetim sayfası."""

from PySide6.QtCore import Qt, Signal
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

LEVEL_TR = {"risk": "Risk", "warning": "Uyarı", "info": "Bilgi", "good": "İyi"}


class SecurityPage(BasePage):
    title = "Güvenlik Denetimi"
    subtitle = "PIN'ler, anahtarlar, sertifikalar ve kullanıcı doğrulama ayarları"
    navigateRequested = Signal(str)

    def build_ui(self, layout: QVBoxLayout) -> None:
        summary_group = QGroupBox("Özet")
        summary_layout = QHBoxLayout(summary_group)
        self.summary = QLabel("Denetim bekleniyor…")
        self.summary.setWordWrap(True)
        summary_layout.addWidget(self.summary, 1)
        refresh_btn = QPushButton("Yeniden denetle")
        refresh_btn.clicked.connect(self.refresh)
        summary_layout.addWidget(refresh_btn)
        layout.addWidget(summary_group)

        checks_group = QGroupBox("Bulgular")
        checks_layout = QVBoxLayout(checks_group)
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Durum", "Kontrol", "Açıklama", "Sayfa"])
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
        open_btn = QPushButton("İlgili ayarlara git")
        open_btn.clicked.connect(self.open_settings)
        row.addWidget(open_btn)
        row.addStretch(1)
        checks_layout.addLayout(row)
        layout.addWidget(checks_group, 1)

    def refresh(self) -> None:
        self.run_op(security_audit, self._show)

    def _show(self, checks: list[dict]) -> None:
        counts = {level: sum(c["level"] == level for c in checks) for level in LEVEL_TR}
        self.summary.setText(
            f"{counts['risk']} risk · {counts['warning']} uyarı · "
            f"{counts['info']} bilgi · {counts['good']} iyi durumda\n"
            "Denetim PIN denemesi yapmaz ve cihaz yapılandırmasını değiştirmez."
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
            values = [LEVEL_TR[check["level"]], check["title"], check["detail"], check["target"]]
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
            error_box(self, "Seçim yok", "Önce bir denetim bulgusu seçin.")
            return
        self.navigateRequested.emit(self.table.item(row, 3).text())
