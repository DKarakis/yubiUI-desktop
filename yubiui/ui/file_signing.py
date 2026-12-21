"""Offline OpenSSH verification and interactive YubiKey file signing."""

from pathlib import Path
from threading import Event

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..core import file_signing as files
from ..core.worker import run_task


def _label(text=""):
    label = QLabel(text)
    label.setWordWrap(True)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return label


class FileSigningDialog(QDialog):
    def __init__(self, window, signing=False):
        super().__init__(window)
        self.owner = window
        self.monitor = window.monitor
        self.cancel = Event()
        self.busy = False
        self.documents = []
        self.token = None
        self.signer = None
        self.setAcceptDrops(True)
        self.resize(800, 600)
        self.setWindowTitle(self.tr("Dosya imzalama merkezi"))
        root = QVBoxLayout(self)
        root.setContentsMargins(22, 20, 22, 18)
        root.setSpacing(12)
        self.panel = QWidget()
        root.addWidget(self.panel, 1)
        layout = QVBoxLayout(self.panel)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        header = QHBoxLayout()
        title = _label(self.windowTitle())
        title.setObjectName("pageTitle")
        header.addWidget(title, 1)
        self.mode = QComboBox()
        self.mode.addItems([self.tr("İmzayı doğrula"), self.tr("YubiKey ile imzala")])
        self.mode.setCurrentIndex(int(signing))
        header.addWidget(self.mode)
        layout.addLayout(header)
        row = QHBoxLayout()
        self.hint = _label()
        self.hint.setObjectName("pageSubtitle")
        row.addWidget(self.hint, 1)
        self.choose = QPushButton(self.tr("Dosya seç…"))
        self.choose.clicked.connect(self._choose)
        row.addWidget(self.choose)
        self.clear = QPushButton(self.tr("Temizle"))
        self.clear.clicked.connect(self._reset)
        row.addWidget(self.clear)
        layout.addLayout(row)
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(
            [self.tr("Dosya"), self.tr("Bayt"), self.tr("Durum")]
        )
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAcceptDrops(False)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(38)
        self.table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch
        )
        self.table.setColumnWidth(1, 125)
        self.table.setColumnWidth(2, 200)
        self.table.currentCellChanged.connect(self._details)
        layout.addWidget(self.table, 1)
        self.path_display = QLineEdit()
        self.path_display.setReadOnly(True)
        self.path_display.setAccessibleName(self.tr("Dosya"))
        self.path_display.hide()
        layout.addWidget(self.path_display)
        self.details = _label()
        layout.addWidget(self.details)

        self.verification = QWidget()
        form = QFormLayout(self.verification)
        form.setContentsMargins(0, 0, 0, 0)
        self.signature = QLineEdit()
        self.trusted = QLineEdit()
        self.identity = QLineEdit("local")
        for name, field in (
            (self.tr("İmza (.sig)"), self.signature),
            (self.tr("Güvenilen açık anahtar"), self.trusted),
        ):
            path_row = QHBoxLayout()
            field.setReadOnly(True)
            path_row.addWidget(field, 1)
            browse = QPushButton(self.tr("Seç…"))
            browse.setAccessibleName(name)
            browse.clicked.connect(lambda _, target=field: self._browse(target))
            path_row.addWidget(browse)
            form.addRow(name, path_row)
        form.addRow(self.tr("İmzalayan"), self.identity)
        form.addRow(
            _label(
                self.tr(
                    "Tek bir .pub anahtarı için local kullanın. Adlandırılmış imzalayan için kimliği ve anahtarı içeren tek satırlık güven kaydını seçin."
                )
            )
        )
        layout.addWidget(self.verification)
        self.signing_options = QWidget()
        sign_box = QVBoxLayout(self.signing_options)
        sign_box.setContentsMargins(0, 0, 0, 0)
        self.device = _label()
        self.keys = QComboBox()
        self.keys.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self.keys.setPlaceholderText(self.tr("İmzalama anahtarı seçin"))
        self.keys.currentIndexChanged.connect(self._key_changed)
        sign_box.addWidget(self.device)
        sign_box.addWidget(self.keys)
        sign_box.addWidget(
            _label(
                self.tr(
                    "Her dosya için ayrı dokunuş gerekebilir. Doğrulanan imzalar dosyanın yanına .sig uzantısıyla kaydedilir. Mevcut dosyalar korunur."
                )
            )
        )
        layout.addWidget(self.signing_options)
        self.key_info = _label()
        layout.addWidget(self.key_info)
        self.approve = QCheckBox()
        self.approve.toggled.connect(self._enabled)
        layout.addWidget(self.approve)
        self.status = _label()
        root.addWidget(self.status)
        footer = QHBoxLayout()
        self.close_button = QPushButton(self.tr("Kapat"))
        self.close_button.clicked.connect(self.reject)
        footer.addWidget(self.close_button)
        footer.addStretch()
        self.prepare = QPushButton()
        self.prepare.clicked.connect(self._prepare)
        footer.addWidget(self.prepare)
        self.action = QPushButton()
        self.action.setObjectName("primary")
        self.action.clicked.connect(self._run)
        footer.addWidget(self.action)
        root.addLayout(footer)
        for button in self.findChildren(QPushButton):
            button.setAutoDefault(False)
        self.mode.currentIndexChanged.connect(self._reset)
        for entry in (self.signature, self.trusted, self.identity):
            entry.textChanged.connect(self._invalidate)
        self.monitor.changed.connect(self._device_changed)
        self._reset()

    @property
    def signing(self):
        return self.mode.currentIndex() == 1

    def _reset(self):
        self.finished_queue = False
        self.choose.setText(self.tr("Dosya seç…"))
        self.keys.setEnabled(True)
        self.documents.clear()
        self.table.setRowCount(0)
        self.path_display.clear()
        self.path_display.hide()
        self.details.clear()
        self.signature.clear()
        self.trusted.clear()
        self.identity.setText("local")
        self.verification.setVisible(not self.signing)
        self.signing_options.setVisible(self.signing)
        self.hint.setText(
            self.tr("Bir veya daha fazla dosyayı buraya bırakın.")
            if self.signing
            else self.tr(
                "Dosyayı buraya bırakın. Doğrulama çevrimdışı çalışır ve YubiKey gerektirmez."
            )
        )
        self.prepare.setText(
            self.tr("Anahtarları yükle") if self.signing else self.tr("Anahtarı incele")
        )
        self.action.setText(self.tr("İmzala") if self.signing else self.tr("Doğrula"))
        self.approve.setText(
            self.tr("Dosyaları ve seçilen imzalama anahtarını kontrol ettim.")
            if self.signing
            else self.tr(
                "Anahtarın parmak izini bağımsız ve güvenilir bir kaynaktan doğruladım."
            )
        )
        self._device_changed()
        self._invalidate()

    def _device_changed(self):
        device = self.monitor.device
        self.device.setText(
            self.owner.device_label(device)
            if device
            else self.tr("İmzalamak için bir YubiKey bağlayın.")
        )
        if self.signing:
            if self.busy:
                self.cancel.set()
            self._invalidate()

    def _invalidate(self):
        self.signer = None
        self.token = None
        self.keys.clear()
        self.key_info.clear()
        self.approve.setChecked(False)
        self.status.clear()
        if not self.signing and self.table.rowCount():
            self._result(0, self.tr("Bekliyor"))
        self._enabled()

    def _key_changed(self):
        self.approve.setChecked(False)
        key = self.keys.currentData()
        if key:
            kind = (
                self.tr("Klasik") if key.algorithm == files.P384 else self.tr("Hibrit")
            )
            self.key_info.setText(f"{kind} · {key.algorithm}\n{key.fingerprint}")
        else:
            self.key_info.clear()
        self._enabled()

    def _enabled(self):
        ready = bool(self.documents) and not self.busy and not self.finished_queue
        selected = self.keys.currentData() if self.signing else self.signer
        self.approve.setEnabled(ready and bool(selected))
        self.action.setEnabled(ready and bool(selected) and self.approve.isChecked())
        self.prepare.setEnabled(
            ready
            and (
                bool(self.monitor.device)
                if self.signing
                else bool(
                    self.signature.text()
                    and self.trusted.text()
                    and self.identity.text()
                )
            )
        )
        self.close_button.setText(self.tr("İptal") if self.busy else self.tr("Kapat"))

    def _details(self, *_):
        row = self.table.currentRow()
        if 0 <= row < len(self.documents):
            doc = self.documents[row]
            path = doc.destination if self.signing else doc.path
            self.path_display.setText(str(path))
            self.path_display.setCursorPosition(len(str(path)))
            self.path_display.show()
            self.details.setText(f"SHA-256   {doc.digest}")

    def _result(self, row, text):
        item = QTableWidgetItem(text)
        item.setToolTip(text)
        self.table.setItem(row, 2, item)

    def _browse(self, target):
        path, _ = QFileDialog.getOpenFileName(self, self.windowTitle())
        if path:
            target.setText(path)

    def _choose(self):
        if self.signing:
            paths, _ = QFileDialog.getOpenFileNames(self, self.windowTitle())
        else:
            path, _ = QFileDialog.getOpenFileName(self, self.windowTitle())
            paths = [path] if path else []
        if paths:
            self.load([Path(p) for p in paths])

    def dragEnterEvent(self, event):
        urls = event.mimeData().urls()
        if not self.busy and urls and all(url.isLocalFile() for url in urls):
            event.acceptProposedAction()

    def dropEvent(self, event):
        if self.busy:
            return
        paths = [
            Path(url.toLocalFile())
            for url in event.mimeData().urls()
            if url.isLocalFile()
        ]
        if paths:
            self.load(paths)
            event.acceptProposedAction()

    def load(self, paths):
        if not self.signing and len(paths) != 1:
            self.status.setText(self.tr("Doğrulama için tek dosya seçin."))
            return
        self._reset()
        paths = list(dict.fromkeys(paths))
        self._task(
            lambda: [files.inspect_file(p, self.cancel) for p in paths], self._loaded
        )

    def _loaded(self, docs):
        self.documents = docs
        self.table.setRowCount(len(docs))
        for row, doc in enumerate(docs):
            item = QTableWidgetItem(doc.path.name)
            item.setToolTip(str(doc.path))
            self.table.setItem(row, 0, item)
            self.table.setItem(row, 1, QTableWidgetItem(f"{doc.size:,}"))
            self._result(row, self.tr("Bekliyor"))
        self.table.setCurrentCell(0, 0)
        if not self.signing:
            self.signature.setText(str(docs[0].destination))
        self._enabled()

    def _prepare(self):
        self._invalidate()
        if self.signing:
            fingerprint = self.monitor.device.fingerprint
            self._task(lambda: files.available_keys(fingerprint), self._keys_loaded)
        else:
            path = Path(self.trusted.text())
            identity = self.identity.text()
            self._task(lambda: files.read_signer(path, identity), self._signer_loaded)

    def _keys_loaded(self, result):
        self.token, keys = result
        for key in keys:
            self.keys.addItem(f"{key.algorithm}    {key.fingerprint}", key)
        preferred = next(
            (
                index
                for index, key in enumerate(keys)
                if key.algorithm == files.agent.ED
            ),
            -1,
        )
        self.keys.setCurrentIndex(preferred)
        self._key_changed()

    def _signer_loaded(self, signer):
        self.signer = signer
        self.key_info.setText(f"{signer.key.algorithm}\n{signer.key.fingerprint}")
        self._enabled()

    def _task(self, work, success, failure=None, interactive=False):
        self.busy = True
        self.cancel.clear()
        self.panel.setEnabled(False)
        self._enabled()
        self.status.setText(
            self.tr("PIN’i agent penceresine girin ve istendiğinde YubiKey’e dokunun.")
            if interactive
            else self.tr("İşleniyor…")
        )

        def run():
            try:
                return work(), None
            except files.SigningError as exc:
                return None, str(exc)
            except Exception:
                return None, "file"

        def finish(pair):
            result, reason = pair
            self.busy = False
            if self.cancel.is_set() and not interactive:
                reason = "cancelled"
            self.panel.setEnabled(True)
            self._enabled()
            if self.owner._shutting_down:
                self.reject()
                return
            self.status.clear()
            if reason:
                self.status.setText(self._message(reason))
                if failure:
                    failure(reason)
            else:
                success(result)

        run_task(run, finish, lambda _: finish((None, "file")))

    def _run(self):
        self.approve.setChecked(False)
        if self.signing:
            self.monitor.stop()
            self._sign_next(0)
        else:
            doc = self.documents[0]
            signer = self.signer
            signature = Path(self.signature.text())
            self._result(0, self.tr("Doğrulanıyor"))
            self._task(
                lambda: files.verify(doc, signature, signer, self.cancel),
                self._verified,
                lambda _: self._result(0, self.tr("Doğrulanamadı")),
            )

    def _verified(self, _):
        self._result(0, self.tr("Doğrulandı"))
        self.status.setText(
            self.tr(
                "İmza, seçtiğiniz güvenilir anahtar ve gösterilen dosya içeriğiyle eşleşiyor."
            )
        )

    def _sign_next(self, row):
        doc = self.documents[row]
        self.table.setCurrentCell(row, 0)
        self._result(row, self.tr("İmzalanıyor"))
        fingerprint = self.monitor.device.fingerprint
        key = self.keys.currentData()
        token = self.token

        def done(_):
            self._result(row, self.tr("Kaydedildi"))
            if row + 1 < len(self.documents) and self.cancel.is_set():
                for index in range(row + 1, len(self.documents)):
                    self._result(index, self.tr("Atlandı"))
                self.status.setText(self._message("cancelled"))
                self._invalidate_queue()
            elif row + 1 < len(self.documents):
                self._sign_next(row + 1)
            else:
                self.status.setText(self.tr("İmzalar doğrulanıp kaydedildi."))
                self._invalidate_queue()

        def failed(reason):
            self._result(row, self._message(reason))
            for index in range(row + 1, len(self.documents)):
                self._result(index, self.tr("Atlandı"))
            self._invalidate_queue()

        self._task(
            lambda: files.sign(doc, fingerprint, token, key, self.cancel),
            done,
            failed,
            interactive=True,
        )

    def _invalidate_queue(self):
        self.monitor.start()
        self.finished_queue = True
        self.action.setEnabled(False)
        self.approve.setEnabled(False)
        self.keys.setEnabled(False)
        self.prepare.setEnabled(False)
        self.choose.setText(self.tr("Yeni seçim…"))

    def _message(self, reason):
        return {
            "cancelled": self.tr("İşlem iptal edildi."),
            "timeout": self.tr("İşlem zaman aşımına uğradı."),
            "changed": self.tr("Dosya değişti. Yeniden seçin."),
            "exists": self.tr("İmza zaten var. Üzerine yazılmadı."),
            "key": self.tr("Desteklenen bir açık anahtar bulunamadı."),
            "identity": self.tr("İmzalayan kimliği güven kaydıyla eşleşmiyor."),
            "device": self.tr("Cihaz veya anahtar değişti."),
            "agent": self.tr("yubikey-agent bağlantısını ve cihazı kontrol edin."),
            "unsupported": self.tr("Uyumlu bir OpenSSH kurulumu bulunamadı."),
            "sign": self.tr("İmzalama tamamlanamadı. Agent ve cihazı kontrol edin."),
            "verify": self.tr(
                "İmza doğrulanamadı. Dosyayı, imzayı ve güvenilen anahtarı kontrol edin."
            ),
        }.get(reason, self.tr("Dosyaya erişilemedi veya işlem tamamlanamadı."))

    def reject(self):
        if self.busy:
            self.cancel.set()
            self.status.setText(self.tr("İptal ediliyor…"))
            return
        super().reject()
