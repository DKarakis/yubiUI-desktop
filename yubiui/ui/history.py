"""Secret-free operation history view."""

from datetime import datetime

from PySide6.QtCore import QCoreApplication
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from ..core.history import HistoryStore
from .widgets import confirm


class HistoryDialog(QDialog):
    def __init__(self, parent, store: HistoryStore):
        super().__init__(parent)
        self.store = store
        self.setWindowTitle(
            QCoreApplication.translate("HistoryDialog", "İşlem geçmişi")
        )
        self.resize(780, 440)
        layout = QVBoxLayout(self)
        note = QLabel(
            QCoreApplication.translate(
                "HistoryDialog",
                "Yalnızca zaman, sayfa, işlem ve sonuç saklanır. PIN, parola, secret, private key, hesap adı ve hata metni kaydedilmez. Son 200 işlem tutulur.",
            )
        )
        note.setWordWrap(True)
        layout.addWidget(note)

        events = list(reversed(store.events()))
        self.table = QTableWidget(len(events), 4)
        self.table.setHorizontalHeaderLabels(
            [
                QCoreApplication.translate("HistoryDialog", "Zaman"),
                QCoreApplication.translate("HistoryDialog", "Sayfa"),
                QCoreApplication.translate("HistoryDialog", "İşlem"),
                QCoreApplication.translate("HistoryDialog", "Sonuç"),
            ]
        )
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        for row, event in enumerate(events):
            timestamp = event.get("timestamp", "")
            try:
                timestamp = (
                    datetime.fromisoformat(timestamp)
                    .astimezone()
                    .strftime("%Y-%m-%d %H:%M:%S")
                )
            except (TypeError, ValueError):
                pass
            status = (
                QCoreApplication.translate("HistoryDialog", "Başarılı")
                if event.get("status") == "success"
                else QCoreApplication.translate("HistoryDialog", "Başarısız")
            )
            values = [timestamp, event.get("page", ""), event.get("action", ""), status]
            for column, value in enumerate(values):
                self.table.setItem(row, column, QTableWidgetItem(str(value)))
        layout.addWidget(self.table, 1)

        row = QHBoxLayout()
        clear = QPushButton(
            QCoreApplication.translate("HistoryDialog", "Geçmişi temizle…")
        )
        clear.setObjectName("danger")
        clear.clicked.connect(self._clear)
        row.addWidget(clear)
        row.addStretch(1)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        row.addWidget(buttons)
        layout.addLayout(row)

    def _clear(self) -> None:
        if confirm(
            self,
            QCoreApplication.translate("HistoryDialog", "Geçmişi temizle"),
            QCoreApplication.translate("HistoryDialog", "İşlem geçmişi silinsin mi?"),
            danger=True,
        ):
            self.store.clear()
            self.accept()
