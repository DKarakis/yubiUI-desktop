"""FIDO2 sayfası: PIN, passkey'ler ve donanım destekli SSH anahtarları."""

from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)
from yubikit.core.fido import FidoConnection
from yubikit.ctap2 import (
    PERMISSION_CREDENTIAL_MGMT,
    ClientPin,
    CredentialManagement,
    Ctap2Session,
)

from ...core.ssh import generate_fido_ssh_key
from ..widgets import InfoGrid, ask_new_secret, ask_secret, confirm_keyword, error_box, info_box
from .base import BasePage


def _read_info(device):
    with device.open_connection(FidoConnection) as conn:
        with Ctap2Session(conn) as ctap:
            info = ctap.get_info()
            with ClientPin(ctap) as client_pin:
                retries = client_pin.get_pin_retries()
            return info, retries


def _open_credential_mgmt(ctap: Ctap2Session, pin: str) -> CredentialManagement:
    """PIN doğrulayıp CredentialManagement facade'i döndürür.

    ClientPin oturumu context manager içinde tüketip geri verir; token alındıktan
    sonra oturum CredentialManagement'a devredilir.
    """
    with ClientPin(ctap) as client_pin:
        token = client_pin.get_pin_token(pin, PERMISSION_CREDENTIAL_MGMT)
        protocol = client_pin.protocol
    return CredentialManagement(ctap, protocol, token)


def _enumerate_credentials(device, pin: str):
    with device.open_connection(FidoConnection) as conn:
        with Ctap2Session(conn) as ctap:
            with _open_credential_mgmt(ctap, pin) as mgmt:
                return _list_credentials(mgmt)


def _find_rp(entry: dict):
    """RP girdisinden (entity, rpIDHash) çiftini yapısına göre bulur.

    Native katmanın sözlük anahtarları sürümler arasında kayabildiği için
    sabit numara yerine değer şekline bakılır: RP entity 'id' alanı metin
    olan sözlük, hash ise 32 baytlık değerdir.
    """
    rp_entity: dict = {}
    rp_hash: bytes | None = None
    for value in entry.values():
        if isinstance(value, dict) and isinstance(value.get("id"), str):
            rp_entity = value
        elif isinstance(value, bytes) and len(value) == 32:
            rp_hash = value
    return rp_entity, rp_hash


def _find_credential(entry: dict):
    """Credential girdisinden (user entity, credential id) çiftini bulur."""
    user: dict = {}
    cred_id = b""
    for value in entry.values():
        if not isinstance(value, dict):
            continue
        if value.get("type") == "public-key" and isinstance(value.get("id"), bytes):
            cred_id = value["id"]
        elif "name" in value or "displayName" in value:
            user = value
    return user, cred_id


def _list_credentials(mgmt: CredentialManagement):
    result = []
    for rp_entry in mgmt.enumerate_rps():
        rp_entity, rp_hash = _find_rp(rp_entry)
        if rp_hash is None:
            continue
        rp_id = rp_entity.get("id", "?")
        for cred_entry in mgmt.enumerate_creds(rp_hash):
            user, cred_id = _find_credential(cred_entry)
            result.append(
                {
                    "rp_id": rp_id,
                    "user_name": user.get("name", ""),
                    "display_name": user.get("displayName", ""),
                    "cred_id": cred_id,
                }
            )
    return result


def _delete_credential(device, pin: str, cred_id: bytes):
    with device.open_connection(FidoConnection) as conn:
        with Ctap2Session(conn) as ctap:
            with _open_credential_mgmt(ctap, pin) as mgmt:
                mgmt.delete_cred(cred_id)
                return _list_credentials(mgmt)


class FidoSshDialog(QDialog):
    def __init__(self, parent: QWidget):
        super().__init__(parent)
        self.setWindowTitle("FIDO2 SSH anahtarı oluştur")
        self.resize(560, 390)
        layout = QVBoxLayout(self)
        explanation = QLabel(
            "OpenSSH security-key anahtarı üretir. Private key dosyası yalnızca "
            "cihazdaki anahtarın referansını taşır; bağlantı için YubiKey gerekir."
        )
        explanation.setObjectName("pageSubtitle")
        explanation.setWordWrap(True)
        layout.addWidget(explanation)
        form = QFormLayout()
        self.key_type = QComboBox()
        self.key_type.addItems(["ed25519-sk", "ecdsa-sk"])
        form.addRow("Anahtar tipi:", self.key_type)
        self.path = QLineEdit(str(Path.home() / ".ssh" / "id_ed25519_sk"))
        path_row = QHBoxLayout()
        path_row.addWidget(self.path)
        browse = QPushButton("Seç…")
        browse.clicked.connect(self._browse)
        path_row.addWidget(browse)
        form.addRow("Kayıt konumu:", path_row)
        self.comment = QLineEdit("yubikey-fido2")
        form.addRow("Yorum:", self.comment)
        self.application = QLineEdit("yubiui")
        self.application.setToolTip("OpenSSH application değeri ssh:<ad> biçiminde saklanır.")
        form.addRow("Uygulama adı (ssh:…):", self.application)
        self.resident = QCheckBox("Resident key olarak cihazda sakla (ssh-keygen -K ile geri indirilebilir)")
        self.resident.setChecked(True)
        form.addRow(self.resident)
        self.verify = QCheckBox("Her SSH kullanımında FIDO2 PIN'i doğrula")
        self.verify.setChecked(True)
        form.addRow(self.verify)
        layout.addLayout(form)
        note = QLabel(
            "Dokunma doğrulaması OpenSSH tarafından varsayılan olarak zorunludur. "
            "Üretim sırasında yalnızca seçili YubiKey takılı olmalı; cihazı çıkarıp takmayın."
        )
        note.setObjectName("pageSubtitle")
        note.setWordWrap(True)
        layout.addWidget(note)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def _browse(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "SSH private key konumu", self.path.text())
        if path:
            self.path.setText(path)

    def values(self) -> dict:
        return {
            "key_type": self.key_type.currentText(),
            "path": self.path.text().strip(),
            "comment": self.comment.text().strip(),
            "application": self.application.text().strip(),
            "resident": self.resident.isChecked(),
            "verify_required": self.verify.isChecked(),
        }


class FidoSshResultDialog(QDialog):
    def __init__(self, parent: QWidget, result: dict):
        super().__init__(parent)
        self.setWindowTitle("FIDO2 SSH anahtarı hazır")
        self.resize(700, 500)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Public key — sunucudaki ~/.ssh/authorized_keys dosyasına ekleyin:"))
        public_text = QPlainTextEdit(result["public_key"])
        public_text.setReadOnly(True)
        public_text.setMaximumHeight(100)
        layout.addWidget(public_text)
        copy_public = QPushButton("Public key'i kopyala")
        copy_public.clicked.connect(
            lambda: QGuiApplication.clipboard().setText(result["public_key"])
        )
        layout.addWidget(copy_public, 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(QLabel("Örnek ~/.ssh/config kaydı:"))
        config_text = QPlainTextEdit(result["config"])
        config_text.setReadOnly(True)
        layout.addWidget(config_text)
        copy_config = QPushButton("Yapılandırmayı kopyala")
        copy_config.clicked.connect(lambda: QGuiApplication.clipboard().setText(result["config"]))
        layout.addWidget(copy_config, 0, Qt.AlignmentFlag.AlignLeft)
        note = (
            f"Dosyalar:\n{result['path']}\n{result['public_path']}\n\n"
            "Private key dosyası tek başına anahtarın kopyası değildir; YubiKey olmadan kullanılamaz."
        )
        if result["resident"]:
            note += "\n\nBaşka bir Mac'te referans dosyalarını 'ssh-keygen -K' ile indirebilirsiniz."
        note_label = QLabel(note)
        note_label.setObjectName("pageSubtitle")
        note_label.setWordWrap(True)
        layout.addWidget(note_label)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


class FidoPage(BasePage):
    title = "FIDO2"
    subtitle = "PIN yönetimi, passkey'ler ve donanım destekli SSH"

    def build_ui(self, layout: QVBoxLayout) -> None:
        pin_group = QGroupBox("PIN yönetimi")
        pin_layout = QVBoxLayout(pin_group)
        self.pin_info = InfoGrid()
        self.pin_state_v = self.pin_info.add("PIN durumu")
        self.retries_v = self.pin_info.add("PIN deneme hakkı")
        pin_layout.addWidget(self.pin_info)
        pin_note = QLabel(
            "PIN cihazda saklanır; uygulama yalnızca gerektiğinde sorar ve "
            "hiçbir yerde kaydetmez."
        )
        pin_note.setObjectName("pageSubtitle")
        pin_note.setWordWrap(True)
        pin_layout.addWidget(pin_note)
        pin_row = QHBoxLayout()
        pin_btn = QPushButton("PIN ayarla / değiştir…")
        pin_btn.clicked.connect(self.change_pin)
        pin_row.addWidget(pin_btn)
        pin_row.addStretch(1)
        pin_layout.addLayout(pin_row)
        layout.addWidget(pin_group)

        passkey_group = QGroupBox("Passkey'ler (resident credentials)")
        passkey_layout = QVBoxLayout(passkey_group)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["RP / Kullanıcı", "Credential ID"])
        self.tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.tree.setRootIsDecorated(True)
        self.tree.setUniformRowHeights(True)
        passkey_layout.addWidget(self.tree)
        passkey_btns = QHBoxLayout()
        list_btn = QPushButton("Listele…")
        list_btn.clicked.connect(self.list_passkeys)
        passkey_btns.addWidget(list_btn)
        delete_btn = QPushButton("Seçili passkey'i sil…")
        delete_btn.setObjectName("danger")
        delete_btn.clicked.connect(self.delete_passkey)
        passkey_btns.addWidget(delete_btn)
        passkey_btns.addStretch(1)
        passkey_layout.addLayout(passkey_btns)
        layout.addWidget(passkey_group, 1)

        ssh_group = QGroupBox("FIDO2 ile SSH")
        ssh_layout = QHBoxLayout(ssh_group)
        ssh_hint = QLabel(
            "ed25519-sk / ecdsa-sk, resident key ve her kullanımda PIN seçenekleriyle OpenSSH anahtarı oluşturun."
        )
        ssh_hint.setObjectName("pageSubtitle")
        ssh_hint.setWordWrap(True)
        ssh_layout.addWidget(ssh_hint, 1)
        ssh_btn = QPushButton("FIDO2 SSH sihirbazı…")
        ssh_btn.clicked.connect(self.generate_ssh_key)
        ssh_layout.addWidget(ssh_btn)
        layout.addWidget(ssh_group)

        device_group = QGroupBox("Cihaz bilgileri")
        device_layout = QVBoxLayout(device_group)
        self.info = InfoGrid()
        self.versions_v = self.info.add("Protokoller")
        self.rk_v = self.info.add("Resident key desteği")
        device_layout.addWidget(self.info)
        device_btns = QHBoxLayout()
        refresh_btn = QPushButton("Yenile")
        refresh_btn.clicked.connect(self.refresh)
        device_btns.addWidget(refresh_btn)
        reset_btn = QPushButton("FIDO sıfırla…")
        reset_btn.setObjectName("danger")
        reset_btn.clicked.connect(self.reset_fido)
        device_btns.addWidget(reset_btn)
        device_btns.addStretch(1)
        device_layout.addLayout(device_btns)
        layout.addWidget(device_group)

        self._pin_set = False

    def refresh(self) -> None:
        self.run_op(_read_info, self._show)

    def _show(self, result) -> None:
        info, retries = result
        self.versions_v.setText(", ".join(info.get("versions", [])) or "—")
        options = info.get("options", {})
        self._pin_set = bool(options.get("clientPin"))
        self.pin_state_v.setText("Ayarlı" if self._pin_set else "Ayarlı değil")
        remaining, total = retries
        self.retries_v.setText(
            f"{remaining} / {total}" if total is not None else str(remaining)
        )
        self.rk_v.setText("Evet" if options.get("rk") else "Hayır")

    def reset_transient(self) -> None:
        self.tree.clear()
        self._pin_set = False

    # -- işlemler --

    def change_pin(self) -> None:
        if self._pin_set:
            old = ask_secret(self, "FIDO2 PIN değiştir", "Mevcut PIN:", 4, 63)
            if old is None:
                return
            new = ask_new_secret(self, "FIDO2 PIN değiştir", "Yeni PIN:", 4, 63)
            if new is None:
                return

            def op(device) -> None:
                with device.open_connection(FidoConnection) as conn:
                    with Ctap2Session(conn) as ctap:
                        with ClientPin(ctap) as client_pin:
                            client_pin.change_pin(old, new)

            self.run_op(op, history_action="FIDO2 PIN değiştir")
        else:
            new = ask_new_secret(self, "FIDO2 PIN ayarla", "Yeni PIN:", 4, 63)
            if new is None:
                return

            def op(device) -> None:
                with device.open_connection(FidoConnection) as conn:
                    with Ctap2Session(conn) as ctap:
                        with ClientPin(ctap) as client_pin:
                            client_pin.set_pin(new)

            self.run_op(op, history_action="FIDO2 PIN ayarla")

    def list_passkeys(self) -> None:
        pin = ask_secret(self, "Passkey listesi", "FIDO2 PIN:", 4, 63)
        if pin is None:
            return
        self.run_op(lambda d: _enumerate_credentials(d, pin), self._fill_tree)

    def _fill_tree(self, credentials) -> None:
        self.tree.clear()
        rp_items: dict[str, QTreeWidgetItem] = {}
        rp_counts: dict[str, int] = {}
        for cred in credentials:
            rp_item = rp_items.get(cred["rp_id"])
            if rp_item is None:
                rp_item = QTreeWidgetItem([cred["rp_id"], ""])
                rp_item.setFlags(rp_item.flags() & ~Qt.ItemFlag.ItemIsSelectable)
                font = rp_item.font(0)
                font.setBold(True)
                rp_item.setFont(0, font)
                self.tree.addTopLevelItem(rp_item)
                rp_items[cred["rp_id"]] = rp_item
                rp_counts[cred["rp_id"]] = 0
            rp_counts[cred["rp_id"]] += 1

            name = cred["user_name"]
            display = cred["display_name"]
            if name and display and name != display:
                user = f"{display} ({name})"
            else:
                user = name or display or "(isimsiz)"
            cred_hex = cred["cred_id"].hex()
            child = QTreeWidgetItem([user, f"{cred_hex[:10]}…{cred_hex[-6:]}"])
            child.setData(0, Qt.ItemDataRole.UserRole, cred)
            rp_item.addChild(child)
        for rp_id, item in rp_items.items():
            count = rp_counts[rp_id]
            item.setText(1, f"{count} passkey")
        self.tree.expandAll()
        if not credentials:
            info_box(self, "Passkey listesi", "Cihazda kayıtlı passkey bulunamadı.")

    def delete_passkey(self) -> None:
        item = self.tree.currentItem()
        if item is None or item.data(0, Qt.ItemDataRole.UserRole) is None:
            error_box(self, "Seçim yok", "Listeden bir passkey seçin.")
            return
        cred = item.data(0, Qt.ItemDataRole.UserRole)
        pin = ask_secret(self, "Passkey sil", "FIDO2 PIN:", 4, 63)
        if pin is None:
            return

        def ok(credentials) -> None:
            info_box(self, "Passkey sil", "Passkey silindi.")
            self._fill_tree(credentials)

        self.run_op(
            lambda d: _delete_credential(d, pin, cred["cred_id"]),
            ok,
            history_action="FIDO2 passkey sil",
        )

    def generate_ssh_key(self) -> None:
        dialog = FidoSshDialog(self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        values = dialog.values()
        if not values["path"] or not values["comment"] or not values["application"]:
            error_box(self, "Eksik bilgi", "Kayıt konumu, yorum ve uygulama adı zorunludur.")
            return
        pin = ask_secret(self, "FIDO2 SSH", "FIDO2 PIN:", 4, 63)
        if pin is None:
            return
        self.run_op(
            lambda d: generate_fido_ssh_key(d, values, pin),
            lambda result: FidoSshResultDialog(self, result).exec(),
            history_action="FIDO2 SSH anahtarı üret",
        )

    def reset_fido(self) -> None:
        if not confirm_keyword(
            self,
            "FIDO sıfırlama",
            "TÜM FIDO verileri (passkey'ler, PIN) silinecek. Geri alınamaz.\n"
            "İşlem sırasında anahtarı çıkarıp takmanız istenecek.",
            "SIFIRLA",
        ):
            return

        def op(device) -> None:
            device.reinsert()
            with device.open_connection(FidoConnection) as conn:
                with Ctap2Session(conn) as ctap:
                    ctap.reset()

        self.run_op(op, history_action="FIDO2 uygulamasını sıfırla")
