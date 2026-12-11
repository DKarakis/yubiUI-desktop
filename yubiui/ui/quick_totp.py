import time

from PySide6.QtCore import QCoreApplication, Qt, QTimer
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QVBoxLayout,
)

CREDENTIAL_ROLE = int(Qt.ItemDataRole.UserRole)
ID_ROLE = CREDENTIAL_ROLE + 1


class QuickTotpDialog(QDialog):
    def __init__(self, parent, oath):
        super().__init__(parent)
        self.oath = oath
        self.setWindowTitle(QCoreApplication.translate("QuickTotpDialog", "Hızlı TOTP"))
        self.resize(540, 440)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 18, 18, 18)
        layout.setSpacing(12)

        self.search = QLineEdit()
        self.search.setPlaceholderText(
            QCoreApplication.translate("QuickTotpDialog", "Sağlayıcı veya hesap ara…")
        )
        self.search.setClearButtonEnabled(True)
        layout.addWidget(self.search)

        self.list = QListWidget()
        self.list.setAlternatingRowColors(True)
        self.list.setSelectionMode(QListWidget.SelectionMode.SingleSelection)
        layout.addWidget(self.list, 1)

        self.empty = QLabel()
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty.setWordWrap(True)
        layout.addWidget(self.empty, 1)

        self.status = QLabel()
        self.status.setObjectName("pageSubtitle")
        self.status.setWordWrap(True)
        layout.addWidget(self.status)

        row = QHBoxLayout()
        hint = QLabel(
            QCoreApplication.translate(
                "QuickTotpDialog", "Enter: kodu kopyala · Esc: kapat"
            )
        )
        hint.setObjectName("pageSubtitle")
        row.addWidget(hint, 1)
        self.copy_btn = QPushButton(
            QCoreApplication.translate("QuickTotpDialog", "Kodu kopyala")
        )
        self.copy_btn.setObjectName("primary")
        self.copy_btn.setDefault(True)
        row.addWidget(self.copy_btn)
        layout.addLayout(row)

        self.search.textChanged.connect(self._filter)
        self.search.returnPressed.connect(self._copy_selected)
        self.list.itemActivated.connect(lambda _item: self._copy_selected())
        self.list.currentItemChanged.connect(self._update_copy_button)
        self.copy_btn.clicked.connect(self._copy_selected)
        self.oath.stateChanged.connect(self._reload)
        self.oath.codeCopied.connect(self.accept)

        self._timer = QTimer(self)
        self._timer.setInterval(1000)
        self._timer.timeout.connect(self._update_countdowns)
        self._timer.start()
        self._reload()
        self.search.setFocus()

    def _reload(self) -> None:
        selected_item = self.list.currentItem()
        selected_id = selected_item.data(ID_ROLE) if selected_item else None
        self.list.clear()
        if not self.oath.is_connected:
            self.empty.setText(
                QCoreApplication.translate("QuickTotpDialog", "YubiKey takılı değil.")
            )
        elif self.oath._locked:
            self.empty.setText(
                QCoreApplication.translate(
                    "QuickTotpDialog", "Hızlı kodlar için önce OATH kilidini açın."
                )
            )
        else:
            self.empty.setText(
                QCoreApplication.translate("QuickTotpDialog", "TOTP hesabı yok.")
            )
        for credential in (
            self.oath.quick_credentials() if not self.oath._locked else []
        ):
            item = QListWidgetItem()
            item.setData(CREDENTIAL_ROLE, credential)
            item.setData(ID_ROLE, credential["id"])
            self._set_item_text(item, credential)
            self.list.addItem(item)
            if credential["id"] == selected_id:
                self.list.setCurrentItem(item)
        self._filter()
        self._update_empty_state()

    def _set_item_text(self, item: QListWidgetItem, credential: dict) -> None:
        favorite = (
            "★ " if self.oath._credential_id(credential) in self.oath._favorites else ""
        )
        label = credential["name"]
        if credential["issuer"]:
            label = f"{credential['issuer']} · {label}"
        remaining = max(0, credential["valid_to"] - int(time.time()))
        if credential["code"] and remaining:
            detail = QCoreApplication.translate("QuickTotpDialog", "{0} sn").format(
                remaining
            )
        elif credential["touch"]:
            detail = QCoreApplication.translate(
                "QuickTotpDialog", "Kod için YubiKey'e dokun"
            )
        else:
            detail = QCoreApplication.translate("QuickTotpDialog", "Kod üret")
        if credential["touch"]:
            detail += QCoreApplication.translate("QuickTotpDialog", " · dokunmalı")
        item.setText(
            QCoreApplication.translate("QuickTotpDialog", "{0}{1}\n{2}").format(
                favorite, label, detail
            )
        )

    def _update_countdowns(self) -> None:
        for row in range(self.list.count()):
            item = self.list.item(row)
            self._set_item_text(item, item.data(CREDENTIAL_ROLE))

    def _filter(self) -> None:
        needle = self.search.text().strip().lower()
        first_visible = None
        for row in range(self.list.count()):
            item = self.list.item(row)
            hidden = bool(needle) and needle not in item.text().lower()
            item.setHidden(hidden)
            if not hidden and first_visible is None:
                first_visible = item
        current = self.list.currentItem()
        if current is None or current.isHidden():
            self.list.setCurrentItem(first_visible)
        self._update_copy_button()
        self._update_empty_state()

    def _update_empty_state(self) -> None:
        visible = any(
            not self.list.item(row).isHidden() for row in range(self.list.count())
        )
        if self.list.count() and not visible:
            self.empty.setText(
                QCoreApplication.translate(
                    "QuickTotpDialog", "Aramanızla eşleşen hesap yok."
                )
            )
        self.empty.setVisible(not visible)
        self.list.setVisible(visible)

    def _update_copy_button(self, *_args) -> None:
        item = self.list.currentItem()
        self.copy_btn.setEnabled(
            item is not None and not item.isHidden() and self.oath.is_connected
        )

    def _copy_selected(self) -> None:
        item = self.list.currentItem()
        if item is None or item.isHidden():
            return
        if self.oath.is_busy:
            self.status.setText(
                QCoreApplication.translate(
                    "QuickTotpDialog",
                    "Cihaz işlemi sürüyor; tamamlanınca yeniden deneyin.",
                )
            )
            return
        credential = item.data(CREDENTIAL_ROLE)
        if not credential["code"] or credential["valid_to"] <= int(time.time()):
            self.status.setText(
                QCoreApplication.translate(
                    "QuickTotpDialog", "YubiKey'e dokunun; kod üretiliyor."
                )
                if credential["touch"]
                else QCoreApplication.translate("QuickTotpDialog", "Kod üretiliyor…")
            )
        self.oath.quick_totp(credential)
