"""OpenPGP page: key lifecycle, touch policies, and cardholder management."""

from datetime import datetime, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, x25519
from PySide6.QtCore import QT_TRANSLATE_NOOP, QCoreApplication, Qt
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QAbstractItemView,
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
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)
from yubikit.core.smartcard import SmartCardConnection
from yubikit.openpgp import (
    DO,
    KEY_REF,
    OID,
    PIN_POLICY,
    RSA_SIZE,
    UIF,
    EcAttributes,
    OpenPgpSession,
    RsaAttributes,
)

from ..widgets import InfoGrid, ask_new_secret, ask_secret, confirm, error_box, info_box
from .base import BasePage

KEY_LABELS = [
    (KEY_REF.SIG, QT_TRANSLATE_NOOP("OpenPgpPage", "İmza")),
    (KEY_REF.DEC, QT_TRANSLATE_NOOP("OpenPgpPage", "Şifreleme")),
    (KEY_REF.AUT, QT_TRANSLATE_NOOP("OpenPgpPage", "Kimlik doğrulama")),
    (KEY_REF.ATT, "Attestation"),
]
MANAGED_KEYS = KEY_LABELS[:3]
STATUS_LABELS = {
    "NONE": QT_TRANSLATE_NOOP("OpenPgpPage", "Yok"),
    "GENERATED": QT_TRANSLATE_NOOP("OpenPgpPage", "Cihazda üretilmiş"),
    "IMPORTED": QT_TRANSLATE_NOOP("OpenPgpPage", "İçe aktarılmış"),
}
UIF_LABELS = {
    UIF.OFF: QT_TRANSLATE_NOOP("OpenPgpPage", "Kapalı"),
    UIF.ON: QT_TRANSLATE_NOOP("OpenPgpPage", "Her kullanımda"),
    UIF.FIXED: QT_TRANSLATE_NOOP("OpenPgpPage", "Her kullanımda (sabit)"),
    UIF.CACHED: QT_TRANSLATE_NOOP("OpenPgpPage", "Önbellekli"),
    UIF.CACHED_FIXED: QT_TRANSLATE_NOOP("OpenPgpPage", "Önbellekli (sabit)"),
}


def _open_pgp(device):
    conn = device.open_connection(SmartCardConnection)
    return conn, OpenPgpSession(conn)


def _authorized(device, admin_pin: str, fn):
    conn, pgp = _open_pgp(device)
    with conn, pgp:
        pgp.verify_admin(admin_pin)
        return fn(pgp)


def _algorithm_text(attributes) -> str:
    if hasattr(attributes, "n_len"):
        return f"RSA {attributes.n_len}"
    if hasattr(attributes, "oid"):
        return attributes.oid.name
    return "—"


def _read_text(pgp: OpenPgpSession, data_object: DO) -> str:
    try:
        return pgp.get_data(data_object).decode("utf-8", errors="replace")
    except Exception:
        return ""


def _read_state(device):
    conn, pgp = _open_pgp(device)
    with conn, pgp:
        version = pgp.version
        pw_status = pgp.get_pin_status()
        counter = pgp.get_signature_counter()
        key_info = pgp.get_key_information()
        fingerprints = pgp.get_fingerprints()
        try:
            times = pgp.get_generation_times()
        except Exception:
            times = {}
        rows = []
        for ref, label in KEY_LABELS:
            status = key_info.get(ref)
            status_name = getattr(status, "name", str(status))
            fp = fingerprints.get(ref)
            created = times.get(ref)
            created_text = "—"
            if created:
                try:
                    created_text = datetime.fromtimestamp(
                        int(created), tz=timezone.utc
                    ).strftime("%Y-%m-%d")
                except (TypeError, ValueError, OSError):
                    created_text = str(created)
            try:
                algorithm = _algorithm_text(pgp.get_algorithm_attributes(ref))
            except Exception:
                algorithm = "—"
            try:
                touch_source = UIF_LABELS.get(
                    pgp.get_uif(ref), QT_TRANSLATE_NOOP("OpenPgpPage", "Bilinmiyor")
                )
                touch = QCoreApplication.translate("OpenPgpPage", touch_source)
            except Exception:
                touch = "—"
            rows.append(
                {
                    "ref": ref,
                    "label": QCoreApplication.translate("OpenPgpPage", label),
                    "occupied": bool(status),
                    "status": QCoreApplication.translate(
                        "OpenPgpPage", STATUS_LABELS.get(status_name, status_name)
                    ),
                    "algorithm": algorithm,
                    "touch": touch,
                    "fingerprint": fp.hex().upper()
                    if fp and fp.strip(b"\x00")
                    else "—",
                    "created": created_text,
                }
            )
        identity = {
            "name": _read_text(pgp, DO.NAME).replace("<<", " "),
            "login": _read_text(pgp, DO.LOGIN_DATA),
            "url": _read_text(pgp, DO.URL),
        }
        return version, pw_status, counter, rows, identity


def _prepare_slot(pgp: OpenPgpSession, ref: KEY_REF, overwrite: bool) -> None:
    if not pgp.get_key_information().get(ref):
        return
    if not overwrite:
        raise RuntimeError(
            QCoreApplication.translate(
                "openpgp", "Seçilen slot dolu; güvenlik için üzerine yazılmadı."
            )
        )
    pgp.delete_key(ref)


def _curve_oid(private_key):
    if isinstance(private_key, ed25519.Ed25519PrivateKey):
        return OID.Ed25519
    if isinstance(private_key, x25519.X25519PrivateKey):
        return OID.X25519
    if isinstance(private_key, ec.EllipticCurvePrivateKey):
        curves = {
            "secp256r1": OID.SECP256R1,
            "secp384r1": OID.SECP384R1,
            "secp521r1": OID.SECP521R1,
        }
        if private_key.curve.name in curves:
            return curves[private_key.curve.name]
    raise ValueError(
        QCoreApplication.translate("openpgp", "Desteklenmeyen eliptik eğri.")
    )


def _attributes_for_private_key(ref: KEY_REF, private_key):
    if isinstance(private_key, rsa.RSAPrivateKey):
        try:
            size = RSA_SIZE(private_key.key_size)
        except ValueError:
            raise ValueError(
                QCoreApplication.translate(
                    "openpgp", "RSA anahtarı 2048, 3072 veya 4096 bit olmalı."
                )
            ) from None
        return RsaAttributes.create(size)
    oid = _curve_oid(private_key)
    if oid == OID.Ed25519 and ref == KEY_REF.DEC:
        raise ValueError(
            QCoreApplication.translate(
                "openpgp", "Ed25519 şifreleme slotunda kullanılamaz; X25519 gerekli."
            )
        )
    if oid == OID.X25519 and ref != KEY_REF.DEC:
        raise ValueError(
            QCoreApplication.translate(
                "openpgp", "X25519 yalnızca şifreleme slotunda kullanılabilir."
            )
        )
    return EcAttributes.create(ref, oid)


def _load_private_key(data: bytes, password: str | None):
    secret = password.encode("utf-8") if password is not None else None
    if b"BEGIN OPENSSH PRIVATE KEY" in data:
        return serialization.load_ssh_private_key(data, password=secret)
    try:
        return serialization.load_pem_private_key(data, password=secret)
    except ValueError:
        return serialization.load_der_private_key(data, password=secret)


class GenerateDialog(QDialog):
    def __init__(self, parent: QWidget):
        super().__init__(parent)
        self.setWindowTitle(
            QCoreApplication.translate("GenerateDialog", "OpenPGP anahtarı üret")
        )
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.slot = QComboBox()
        for ref, label in MANAGED_KEYS:
            self.slot.addItem(QCoreApplication.translate("OpenPgpPage", label), ref)
        form.addRow(QCoreApplication.translate("GenerateDialog", "Slot:"), self.slot)
        self.algorithm = QComboBox()
        for value, label in [
            (
                "curve25519",
                QCoreApplication.translate(
                    "GenerateDialog", "Curve25519 (slota göre Ed25519 / X25519)"
                ),
            ),
            ("p256", "NIST P-256"),
            ("p384", "NIST P-384"),
            ("rsa2048", "RSA 2048"),
            ("rsa3072", "RSA 3072"),
            ("rsa4096", "RSA 4096"),
        ]:
            self.algorithm.addItem(label, value)
        form.addRow(
            QCoreApplication.translate("GenerateDialog", "Algoritma:"), self.algorithm
        )
        layout.addLayout(form)
        note = QLabel(
            QCoreApplication.translate(
                "GenerateDialog",
                "Üretim RSA 4096'da birkaç dakika sürebilir. Özel anahtar cihazdan çıkarılamaz.",
            )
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

    def values(self):
        return self.slot.currentData(), self.algorithm.currentData()


class IdentityDialog(QDialog):
    def __init__(self, parent: QWidget, identity: dict):
        super().__init__(parent)
        self.setWindowTitle(
            QCoreApplication.translate(
                "IdentityDialog", "OpenPGP kart sahibi bilgileri"
            )
        )
        layout = QVBoxLayout(self)
        note = QLabel(
            QCoreApplication.translate(
                "IdentityDialog",
                "Bunlar kart üzerindeki cardholder alanlarıdır; imzalı OpenPGP kullanıcı kimliği (UID) oluşturmak için GnuPG anahtar yönetimi gerekir.",
            )
        )
        note.setObjectName("pageSubtitle")
        note.setWordWrap(True)
        layout.addWidget(note)
        form = QFormLayout()
        self.name = QLineEdit(identity["name"])
        self.login = QLineEdit(identity["login"])
        self.url = QLineEdit(identity["url"])
        form.addRow(QCoreApplication.translate("IdentityDialog", "Ad:"), self.name)
        form.addRow(
            QCoreApplication.translate("IdentityDialog", "Login / e-posta:"), self.login
        )
        form.addRow(
            QCoreApplication.translate("IdentityDialog", "Public key URL:"), self.url
        )
        layout.addLayout(form)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def values(self) -> dict:
        return {
            "name": self.name.text().strip(),
            "login": self.login.text().strip(),
            "url": self.url.text().strip(),
        }


class OpenPgpPage(BasePage):
    title = QT_TRANSLATE_NOOP("OpenPgpPage", "OpenPGP")
    subtitle = QT_TRANSLATE_NOOP(
        "OpenPgpPage", "Anahtarlar, dokunma politikaları, kart sahibi ve PIN yönetimi"
    )

    def build_ui(self, layout: QVBoxLayout) -> None:
        self._occupied: set[KEY_REF] = set()
        self._identity = {"name": "", "login": "", "url": ""}

        status_group = QGroupBox(QCoreApplication.translate("OpenPgpPage", "Durum"))
        status_layout = QVBoxLayout(status_group)
        self.info = InfoGrid()
        self.version_v = self.info.add(
            QCoreApplication.translate("OpenPgpPage", "Kart sürümü")
        )
        self.counter_v = self.info.add(
            QCoreApplication.translate("OpenPgpPage", "İmza sayacı")
        )
        self.attempts_v = self.info.add(
            QCoreApplication.translate(
                "OpenPgpPage", "PIN denemeleri (kullanıcı / reset / admin)"
            )
        )
        self.signature_pin_v = self.info.add(
            QCoreApplication.translate("OpenPgpPage", "İmza PIN politikası")
        )
        status_layout.addWidget(self.info)
        layout.addWidget(status_group)

        keys_group = QGroupBox(QCoreApplication.translate("OpenPgpPage", "Anahtarlar"))
        keys_layout = QVBoxLayout(keys_group)
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(
            [
                QCoreApplication.translate("OpenPgpPage", "Slot"),
                QCoreApplication.translate("OpenPgpPage", "Durum"),
                QCoreApplication.translate("OpenPgpPage", "Algoritma"),
                QCoreApplication.translate("OpenPgpPage", "Dokunma"),
                QCoreApplication.translate("OpenPgpPage", "Parmak izi"),
                QCoreApplication.translate("OpenPgpPage", "Oluşturma"),
            ]
        )
        header = self.table.horizontalHeader()
        for col in range(6):
            header.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        header.setDefaultAlignment(
            Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        )
        self.table.verticalHeader().setDefaultSectionSize(30)
        self.table.setMinimumHeight(180)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        keys_layout.addWidget(self.table)
        button_rows = [
            [
                (
                    QCoreApplication.translate("OpenPgpPage", "Anahtar üret…"),
                    self.generate_key,
                ),
                (
                    QCoreApplication.translate("OpenPgpPage", "Private key içe aktar…"),
                    self.import_key,
                ),
                (
                    QCoreApplication.translate("OpenPgpPage", "Public key export…"),
                    self.export_public_key,
                ),
            ],
            [
                (
                    QCoreApplication.translate("OpenPgpPage", "Dokunma politikası…"),
                    self.set_touch_policy,
                ),
                (
                    QCoreApplication.translate("OpenPgpPage", "İmza PIN politikası…"),
                    self.set_signature_pin_policy,
                ),
                (
                    QCoreApplication.translate("OpenPgpPage", "Anahtarı sil…"),
                    self.delete_key,
                ),
            ],
        ]
        for entries in button_rows:
            row = QHBoxLayout()
            for text, handler in entries:
                btn = QPushButton(text)
                if text == QCoreApplication.translate("OpenPgpPage", "Anahtarı sil…"):
                    btn.setObjectName("danger")
                btn.clicked.connect(handler)
                row.addWidget(btn)
            row.addStretch(1)
            keys_layout.addLayout(row)
        layout.addWidget(keys_group)

        identity_group = QGroupBox(
            QCoreApplication.translate("OpenPgpPage", "Kart sahibi ve GnuPG")
        )
        identity_layout = QVBoxLayout(identity_group)
        self.identity_v = QLabel("—")
        self.identity_v.setWordWrap(True)
        identity_layout.addWidget(self.identity_v)
        row = QHBoxLayout()
        identity_btn = QPushButton(
            QCoreApplication.translate(
                "OpenPgpPage", "Kart sahibi bilgilerini düzenle…"
            )
        )
        identity_btn.clicked.connect(self.edit_identity)
        row.addWidget(identity_btn)
        gpg_btn = QPushButton(
            QCoreApplication.translate("OpenPgpPage", "GPG / SSH yapılandırması…")
        )
        gpg_btn.clicked.connect(self.show_gpg_help)
        row.addWidget(gpg_btn)
        row.addStretch(1)
        identity_layout.addLayout(row)
        layout.addWidget(identity_group)

        pin_group = QGroupBox(QCoreApplication.translate("OpenPgpPage", "PIN yönetimi"))
        pin_layout = QHBoxLayout(pin_group)
        for text, handler in [
            (QCoreApplication.translate("OpenPgpPage", "Yenile"), self.refresh),
            (
                QCoreApplication.translate("OpenPgpPage", "PIN değiştir…"),
                self.change_pin,
            ),
            (
                QCoreApplication.translate("OpenPgpPage", "Admin PIN değiştir…"),
                self.change_admin_pin,
            ),
        ]:
            btn = QPushButton(text)
            btn.clicked.connect(handler)
            pin_layout.addWidget(btn)
        pin_layout.addStretch(1)
        layout.addWidget(pin_group)
        layout.addStretch(1)

    def reset_transient(self) -> None:
        self._occupied = set()
        self._identity = {"name": "", "login": "", "url": ""}
        self.table.setRowCount(0)

    def refresh(self) -> None:
        self.run_op(_read_state, self._show)

    def _show(self, result) -> None:
        version, pw_status, counter, rows, identity = result
        self.version_v.setText(str(version))
        self.counter_v.setText(str(counter))
        self.attempts_v.setText(
            QCoreApplication.translate("OpenPgpPage", "{0} / {1} / {2}").format(
                pw_status.attempts_user,
                pw_status.attempts_reset,
                pw_status.attempts_admin,
            )
        )
        self.signature_pin_v.setText(str(pw_status.pin_policy_user))
        self._identity = identity
        identity_parts = [identity["name"], identity["login"], identity["url"]]
        self.identity_v.setText(
            " · ".join(part for part in identity_parts if part)
            or QCoreApplication.translate(
                "OpenPgpPage", "Kart sahibi bilgisi girilmemiş"
            )
        )
        self._occupied = {row["ref"] for row in rows if row["occupied"]}
        self.table.setRowCount(len(rows))
        columns = ["label", "status", "algorithm", "touch", "fingerprint", "created"]
        for row_index, row_data in enumerate(rows):
            for col, key in enumerate(columns):
                item = QTableWidgetItem(row_data[key])
                if key == "fingerprint":
                    item.setToolTip(row_data[key])
                self.table.setItem(row_index, col, item)

    def _selected_ref(self, managed_only: bool = True) -> KEY_REF | None:
        row = self.table.currentRow()
        choices = MANAGED_KEYS if managed_only else KEY_LABELS
        if row < 0 or row >= len(choices):
            error_box(
                self,
                QCoreApplication.translate("OpenPgpPage", "Seçim yok"),
                QCoreApplication.translate(
                    "OpenPgpPage", "Önce yönetilebilir bir anahtar slotu seçin."
                ),
            )
            return None
        return choices[row][0]

    def _confirm_overwrite(self, ref: KEY_REF) -> bool:
        return ref not in self._occupied or confirm(
            self,
            QCoreApplication.translate("OpenPgpPage", "Slot dolu"),
            QCoreApplication.translate(
                "OpenPgpPage",
                "Seçilen slottaki mevcut anahtar silinecek ve değiştirilecek. Devam edilsin mi?",
            ),
            danger=True,
        )

    def generate_key(self) -> None:
        dialog = GenerateDialog(self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        ref, algorithm = dialog.values()
        if not self._confirm_overwrite(ref):
            return
        admin = ask_secret(
            self,
            QCoreApplication.translate("OpenPgpPage", "OpenPGP anahtarı üret"),
            QCoreApplication.translate("OpenPgpPage", "Admin PIN:"),
            8,
            127,
        )
        if admin is None:
            return

        def work(pgp: OpenPgpSession):
            _prepare_slot(pgp, ref, ref in self._occupied)
            if algorithm.startswith("rsa"):
                return pgp.generate_rsa_key(ref, RSA_SIZE(int(algorithm[3:])))
            if algorithm == "curve25519":
                oid = OID.X25519 if ref == KEY_REF.DEC else OID.Ed25519
            else:
                oid = OID.SECP256R1 if algorithm == "p256" else OID.SECP384R1
            return pgp.generate_ec_key(ref, oid)

        def op(device):
            return _authorized(device, admin, work)

        self.run_op(
            op,
            self._done(
                QCoreApplication.translate(
                    "OpenPgpPage", "OpenPGP anahtarı cihazda üretildi."
                )
            ),
            history_action=QCoreApplication.translate(
                "OpenPgpPage", "OpenPGP anahtarı üret"
            ),
        )

    def import_key(self) -> None:
        ref = self._selected_ref()
        if ref is None or not self._confirm_overwrite(ref):
            return
        path, _ = QFileDialog.getOpenFileName(
            self,
            QCoreApplication.translate("OpenPgpPage", "Private key seç"),
            "",
            QCoreApplication.translate(
                "OpenPgpPage", "Anahtarlar (*.pem *.key *.der);;Tüm dosyalar (*)"
            ),
        )
        if not path:
            return
        try:
            with open(path, "rb") as fh:
                data = fh.read(1024 * 1024 + 1)
            if len(data) > 1024 * 1024:
                raise ValueError(
                    QCoreApplication.translate(
                        "OpenPgpPage", "Anahtar dosyası 1 MiB sınırını aşıyor."
                    )
                )
        except OSError as exc:
            error_box(
                self,
                QCoreApplication.translate("OpenPgpPage", "Dosya okunamadı"),
                str(exc),
            )
            return
        password = None
        while True:
            try:
                private_key = _load_private_key(data, password)
                break
            except TypeError:
                password = ask_secret(
                    self,
                    QCoreApplication.translate("OpenPgpPage", "Şifreli private key"),
                    QCoreApplication.translate("OpenPgpPage", "Anahtar parolası:"),
                )
                if password is None:
                    return
            except (ValueError, UnicodeError) as exc:
                error_box(
                    self,
                    QCoreApplication.translate("OpenPgpPage", "Private key okunamadı"),
                    str(exc),
                )
                return
        try:
            attributes = _attributes_for_private_key(ref, private_key)
        except ValueError as exc:
            error_box(
                self,
                QCoreApplication.translate("OpenPgpPage", "Desteklenmeyen anahtar"),
                str(exc),
            )
            return
        admin = ask_secret(
            self,
            QCoreApplication.translate("OpenPgpPage", "OpenPGP private key içe aktar"),
            QCoreApplication.translate("OpenPgpPage", "Admin PIN:"),
            8,
            127,
        )
        if admin is None:
            return

        def work(pgp: OpenPgpSession) -> None:
            _prepare_slot(pgp, ref, ref in self._occupied)
            if bytes(pgp.get_algorithm_attributes(ref)) != bytes(attributes):
                pgp.set_algorithm_attributes(ref, attributes)
            pgp.put_key(ref, private_key)

        self.run_op(
            lambda d: _authorized(d, admin, work),
            self._done(
                QCoreApplication.translate(
                    "OpenPgpPage",
                    "Private key içe aktarıldı. Diskteki kaynak dosya ayrıca korunmalı veya güvenli silinmelidir.",
                )
            ),
            history_action=QCoreApplication.translate(
                "OpenPgpPage", "OpenPGP private key içe aktar"
            ),
        )

    def export_public_key(self) -> None:
        ref = self._selected_ref(managed_only=False)
        if ref is None:
            return

        def op(device):
            conn, pgp = _open_pgp(device)
            with conn, pgp:
                return pgp.get_public_key(ref)

        def save(public_key) -> None:
            formats = ["PEM SubjectPublicKeyInfo (*.pem)"]
            if not isinstance(public_key, x25519.X25519PublicKey):
                formats.insert(0, "OpenSSH (*.pub)")
            path, selected_filter = QFileDialog.getSaveFileName(
                self,
                QCoreApplication.translate("OpenPgpPage", "Public key export"),
                "openpgp-public",
                ";;".join(formats),
            )
            if not path:
                return
            try:
                if selected_filter.startswith("OpenSSH"):
                    data = public_key.public_bytes(
                        serialization.Encoding.OpenSSH,
                        serialization.PublicFormat.OpenSSH,
                    )
                else:
                    data = public_key.public_bytes(
                        serialization.Encoding.PEM,
                        serialization.PublicFormat.SubjectPublicKeyInfo,
                    )
                with open(path, "wb") as fh:
                    fh.write(data + (b"\n" if not data.endswith(b"\n") else b""))
            except (OSError, ValueError) as exc:
                error_box(
                    self,
                    QCoreApplication.translate(
                        "OpenPgpPage", "Public key export edilemedi"
                    ),
                    str(exc),
                )
                return
            info_box(
                self,
                QCoreApplication.translate("OpenPgpPage", "OpenPGP"),
                QCoreApplication.translate(
                    "OpenPgpPage",
                    "Ham public key kaydedildi:\n{0}\n\nİmzalı OpenPGP paketi için GnuPG'nin --export işlevini kullanın.",
                ).format(path),
            )

        self.run_op(op, save)

    def set_touch_policy(self) -> None:
        ref = self._selected_ref()
        if ref is None:
            return
        options = [UIF.OFF, UIF.ON, UIF.CACHED]
        dialog = QDialog(self)
        dialog.setWindowTitle(
            QCoreApplication.translate("OpenPgpPage", "Dokunma politikası")
        )
        layout = QVBoxLayout(dialog)
        form = QFormLayout()
        combo = QComboBox()
        for option in options:
            combo.addItem(
                QCoreApplication.translate("OpenPgpPage", UIF_LABELS[option]), option
            )
        combo.setCurrentIndex(1)
        form.addRow(QCoreApplication.translate("OpenPgpPage", "Politika:"), combo)
        layout.addLayout(form)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        admin = ask_secret(
            self,
            QCoreApplication.translate("OpenPgpPage", "Dokunma politikası"),
            QCoreApplication.translate("OpenPgpPage", "Admin PIN:"),
            8,
            127,
        )
        if admin is None:
            return

        self.run_op(
            lambda d: _authorized(
                d, admin, lambda pgp: pgp.set_uif(ref, combo.currentData())
            ),
            self._done(
                QCoreApplication.translate(
                    "OpenPgpPage", "Dokunma politikası güncellendi."
                )
            ),
            history_action=QCoreApplication.translate(
                "OpenPgpPage", "OpenPGP dokunma politikasını değiştir"
            ),
        )

    def set_signature_pin_policy(self) -> None:
        choices = [PIN_POLICY.ALWAYS, PIN_POLICY.ONCE]
        dialog = QDialog(self)
        dialog.setWindowTitle(
            QCoreApplication.translate("OpenPgpPage", "İmza PIN politikası")
        )
        layout = QVBoxLayout(dialog)
        combo = QComboBox()
        combo.addItem(
            QCoreApplication.translate("OpenPgpPage", "Her imzada PIN iste"),
            PIN_POLICY.ALWAYS,
        )
        combo.addItem(
            QCoreApplication.translate("OpenPgpPage", "Oturumda bir kez PIN iste"),
            PIN_POLICY.ONCE,
        )
        layout.addWidget(combo)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        admin = ask_secret(
            self,
            QCoreApplication.translate("OpenPgpPage", "İmza PIN politikası"),
            QCoreApplication.translate("OpenPgpPage", "Admin PIN:"),
            8,
            127,
        )
        if admin is None:
            return
        policy = choices[combo.currentIndex()]
        self.run_op(
            lambda d: _authorized(
                d, admin, lambda pgp: pgp.set_signature_pin_policy(policy)
            ),
            self._done(
                QCoreApplication.translate(
                    "OpenPgpPage", "İmza PIN politikası güncellendi."
                )
            ),
            history_action=QCoreApplication.translate(
                "OpenPgpPage", "OpenPGP imza PIN politikasını değiştir"
            ),
        )

    def delete_key(self) -> None:
        ref = self._selected_ref()
        if ref is None:
            return
        if not confirm(
            self,
            QCoreApplication.translate("OpenPgpPage", "OpenPGP anahtarını sil"),
            QCoreApplication.translate(
                "OpenPgpPage", "Seçili slottaki anahtar kalıcı olarak silinsin mi?"
            ),
            danger=True,
        ):
            return
        admin = ask_secret(
            self,
            QCoreApplication.translate("OpenPgpPage", "OpenPGP anahtarını sil"),
            QCoreApplication.translate("OpenPgpPage", "Admin PIN:"),
            8,
            127,
        )
        if admin is None:
            return
        self.run_op(
            lambda d: _authorized(d, admin, lambda pgp: pgp.delete_key(ref)),
            self._done(
                QCoreApplication.translate("OpenPgpPage", "OpenPGP anahtarı silindi.")
            ),
            history_action=QCoreApplication.translate(
                "OpenPgpPage", "OpenPGP {0} anahtarını sil"
            ).format(ref.name),
        )

    def edit_identity(self) -> None:
        dialog = IdentityDialog(self, self._identity)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        values = dialog.values()
        limits = {"name": 39, "login": 254, "url": 254}
        for key, limit in limits.items():
            if len(values[key].encode("utf-8")) > limit:
                error_box(
                    self,
                    QCoreApplication.translate("OpenPgpPage", "Alan çok uzun"),
                    QCoreApplication.translate(
                        "OpenPgpPage", "{0} en fazla {1} bayt olabilir."
                    ).format(key, limit),
                )
                return
        admin = ask_secret(
            self,
            QCoreApplication.translate("OpenPgpPage", "Kart sahibi bilgileri"),
            QCoreApplication.translate("OpenPgpPage", "Admin PIN:"),
            8,
            127,
        )
        if admin is None:
            return

        def work(pgp: OpenPgpSession) -> None:
            pgp.put_data(DO.NAME, values["name"].encode("utf-8"))
            pgp.put_data(DO.LOGIN_DATA, values["login"].encode("utf-8"))
            pgp.put_data(DO.URL, values["url"].encode("utf-8"))

        self.run_op(
            lambda d: _authorized(d, admin, work),
            self._done(
                QCoreApplication.translate(
                    "OpenPgpPage", "Kart sahibi bilgileri güncellendi."
                )
            ),
            history_action=QCoreApplication.translate(
                "OpenPgpPage", "OpenPGP kart sahibi bilgilerini değiştir"
            ),
        )

    def show_gpg_help(self) -> None:
        text = QCoreApplication.translate(
            "OpenPgpPage",
            "OpenPGP kartını GnuPG ile görmek:\n  gpg --card-status\n\ngpg-agent'ı başlatmak:\n  gpgconf --launch gpg-agent\n\nSSH için ~/.gnupg/gpg-agent.conf dosyasına:\n  enable-ssh-support\n\nArdından:\n  gpgconf --kill gpg-agent\n  gpgconf --launch gpg-agent\n  export SSH_AUTH_SOCK=$(gpgconf --list-dirs agent-ssh-socket)\n  ssh-add -L\n\nİmzalı OpenPGP public key export:\n  gpg --armor --export <anahtar-kimligi>\n\nBu komutlar bilgi amaçlıdır; yubiUI GnuPG yapılandırma dosyalarını değiştirmez.",
        )
        dialog = QDialog(self)
        dialog.setWindowTitle(
            QCoreApplication.translate("OpenPgpPage", "GnuPG / SSH yapılandırması")
        )
        dialog.resize(680, 440)
        layout = QVBoxLayout(dialog)
        edit = QPlainTextEdit(text)
        edit.setReadOnly(True)
        layout.addWidget(edit)
        copy = QPushButton(
            QCoreApplication.translate("OpenPgpPage", "Komutları kopyala")
        )
        copy.clicked.connect(lambda: QGuiApplication.clipboard().setText(text))
        layout.addWidget(copy, 0, Qt.AlignmentFlag.AlignLeft)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        dialog.exec()

    def _done(self, message: str):
        def handler(_result) -> None:
            info_box(
                self, QCoreApplication.translate("OpenPgpPage", "OpenPGP"), message
            )
            self.refresh()

        return handler

    def change_pin(self) -> None:
        old = ask_secret(
            self,
            QCoreApplication.translate("OpenPgpPage", "PIN değiştir"),
            QCoreApplication.translate("OpenPgpPage", "Mevcut PIN:"),
            6,
            127,
        )
        if old is None:
            return
        new = ask_new_secret(
            self,
            QCoreApplication.translate("OpenPgpPage", "PIN değiştir"),
            QCoreApplication.translate("OpenPgpPage", "Yeni PIN:"),
            6,
            127,
        )
        if new is None:
            return

        def op(device) -> None:
            conn, pgp = _open_pgp(device)
            with conn, pgp:
                pgp.change_pin(old, new)

        self.run_op(
            op,
            self._done(
                QCoreApplication.translate("OpenPgpPage", "OpenPGP PIN'i güncellendi.")
            ),
            history_action=QCoreApplication.translate(
                "OpenPgpPage", "OpenPGP kullanıcı PIN'ini değiştir"
            ),
        )

    def change_admin_pin(self) -> None:
        old = ask_secret(
            self,
            QCoreApplication.translate("OpenPgpPage", "Admin PIN değiştir"),
            QCoreApplication.translate("OpenPgpPage", "Mevcut admin PIN:"),
            8,
            127,
        )
        if old is None:
            return
        new = ask_new_secret(
            self,
            QCoreApplication.translate("OpenPgpPage", "Admin PIN değiştir"),
            QCoreApplication.translate("OpenPgpPage", "Yeni admin PIN:"),
            8,
            127,
        )
        if new is None:
            return

        def op(device) -> None:
            conn, pgp = _open_pgp(device)
            with conn, pgp:
                pgp.change_admin(old, new)

        self.run_op(
            op,
            self._done(
                QCoreApplication.translate(
                    "OpenPgpPage", "OpenPGP admin PIN'i güncellendi."
                )
            ),
            history_action=QCoreApplication.translate(
                "OpenPgpPage", "OpenPGP admin PIN'ini değiştir"
            ),
        )
