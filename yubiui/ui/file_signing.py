"""Offline OpenSSH verification and interactive YubiKey file signing."""

from collections import Counter
from dataclasses import dataclass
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
    QTabBar,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..core import file_signing as files
from ..core.trusted_signers import TrustedSigners
from ..core.worker import run_task
from .touch import TouchFeedback
from .widgets import confirm


@dataclass(frozen=True)
class Unavailable:
    path: Path


def _sources(paths):
    if len(paths) < 2:
        return paths
    selected = set(paths)
    sources = []
    for path in paths:
        if path.name.endswith(".sig"):
            companion = Path(str(path) + ".sig")
            # A selected a.sig can be both a signature and an input for a.sig.sig.
            if companion not in selected and path.parent / path.name[:-4] in selected:
                continue
            if companion not in selected and not companion.is_file():
                raise files.SigningError("pair")
        sources.append(path)
    if not sources:
        raise files.SigningError("pair")
    return sources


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
        self.touch_feedback = TouchFeedback(self)
        self.busy = False
        self.device_task = False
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
        self.mode = QTabBar()
        self.mode.setObjectName("fileModes")
        self.mode.setDrawBase(False)
        self.mode.addTab(self.tr("İmzayı doğrula"))
        self.mode.addTab(self.tr("YubiKey ile imzala"))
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
        self.signature.setPlaceholderText(self.tr("Bir .sig dosyası seçin"))
        self.trusted = QLineEdit()
        self.identity = QLineEdit("local")
        self.directory = TrustedSigners(window._settings)
        self.saved = QComboBox()
        self.saved.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self.save_key = QPushButton(self.tr("Kaydet"))
        self.save_key.clicked.connect(lambda: self._update_directory(False))
        self.remove_key = QPushButton(self.tr("Kaldır"))
        self.remove_key.clicked.connect(lambda: self._update_directory(True))
        saved_row = QHBoxLayout()
        saved_row.addWidget(self.saved, 1)
        saved_row.addWidget(self.save_key)
        saved_row.addWidget(self.remove_key)
        form.addRow(self.tr("İmzalayan rehberi"), saved_row)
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
            if field is self.signature:
                self.browse_signature = browse
            if field is self.trusted:
                self.key_row = path_row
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
        self.retry = QPushButton(self.tr("Kalanları yeniden seç"))
        self.retry.clicked.connect(lambda: self.load(self.remaining, retry=True))
        footer.addWidget(self.retry)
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
        self.mode.currentChanged.connect(self._reset)
        for entry in (self.signature, self.trusted, self.identity):
            entry.textChanged.connect(self._invalidate)
        self.saved.currentIndexChanged.connect(self._select_saved)
        self.monitor.changed.connect(self._device_changed)
        self._reset()

    @property
    def signing(self):
        return self.mode.currentIndex() == 1

    def _reset(self):
        self.touch_feedback.stop()
        self.saved.setCurrentIndex(0)
        self.remaining = []
        self.retry.hide()
        self.finished_queue = False
        self.choose.setText(self.tr("Dosya seç…"))
        self.keys.setEnabled(True)
        self.documents.clear()
        self.table.setRowCount(0)
        self.path_display.clear()
        self.path_display.hide()
        self.details.clear()
        self.browse_signature.setEnabled(True)
        self.signature.clear()
        self.trusted.clear()
        self.identity.setText("local")
        self.verification.setVisible(not self.signing)
        self.signing_options.setVisible(self.signing)
        self.hint.setText(
            self.tr("Bir veya daha fazla dosyayı buraya bırakın.")
            if self.signing
            else self.tr(
                "Dosyaları tek başına veya .sig imzalarıyla bırakın. Çevrimdışı doğrulama için YubiKey gerekmez."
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
        if not self.signing:
            self._reload_directory()

    def _reload_directory(self):
        try:
            entries = self.directory.entries()
        except files.SigningError:
            entries = []
            self._status(self._message("directory"), "error")
        self.saved.blockSignals(True)
        self.saved.clear()
        self.saved.addItem(self.tr("Dosyadan seç"))
        for signer in entries:
            self.saved.addItem(f"{signer.identity} · {signer.key.fingerprint}", signer)
        self.saved.blockSignals(False)
        self._enabled()

    def _select_saved(self):
        signer = self.saved.currentData()
        self.trusted.clear()
        self.verification.layout().setRowVisible(self.key_row, signer is None)
        self.identity.setReadOnly(signer is not None)
        self.identity.setText(signer.identity if signer else "local")
        self._invalidate()

    def _current_entry(self):
        signer = self.saved.currentData()
        if signer is None:
            return True
        try:
            if signer in self.directory.entries():
                return True
        except files.SigningError:
            pass
        self.saved.setCurrentIndex(0)
        self._reload_directory()
        self._status(self._message("directory"), "error")
        return False

    def _update_directory(self, remove):
        signer = self.saved.currentData() if remove else self.signer
        if not signer or (not remove and not self.approve.isChecked()):
            return
        prompt = (
            self.tr("Bu kaydı yerel rehberden kaldırmak istiyor musunuz?")
            if remove
            else self.tr(
                "Kimliği ve açık anahtarı bu bilgisayara kaydetmek istiyor musunuz?"
            )
        )
        if not confirm(
            self,
            self.tr("İmzalayan rehberi"),
            f"{prompt}\n\n{signer.identity}\n{signer.key.fingerprint}",
            danger=remove,
        ):
            return
        try:
            self.directory.update(signer, remove=remove)
        except files.SigningError as exc:
            self._status(self._message(str(exc)), "error")
            return
        self.saved.setCurrentIndex(0)
        self._reload_directory()
        if not remove:
            self._status(self.tr("İmzalayan kaydedildi."), "success")

    def _device_changed(self):
        device = self.monitor.device
        self.device.setText(
            self.owner.device_label(device)
            if device
            else self.tr("İmzalamak için bir YubiKey bağlayın.")
        )
        if self.signing:
            if self.device_task:
                self.touch_feedback.stop()
                self.cancel.set()
            self._invalidate()

    def _invalidate(self):
        self.signer = None
        self.token = None
        self.keys.clear()
        self.key_info.clear()
        self.approve.setChecked(False)
        self._status()
        if not self.signing:
            for row in range(self.table.rowCount()):
                self._pending(row)
        self._enabled()

    def _status(self, text="", kind="info"):
        self.status.setObjectName("signing-" + kind)
        self.status.setText(text)
        self.status.setVisible(bool(text))
        self.status.style().unpolish(self.status)
        self.status.style().polish(self.status)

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
        ready = (
            any(not isinstance(doc, Unavailable) for doc in self.documents)
            and not self.busy
            and not self.finished_queue
        )
        selected = self.keys.currentData() if self.signing else self.signer
        self.approve.setEnabled(ready and bool(selected))
        self.action.setEnabled(ready and bool(selected) and self.approve.isChecked())
        stored = self.saved.currentData()
        self.remove_key.setEnabled(stored is not None and not self.busy)
        self.save_key.setEnabled(
            ready
            and bool(self.signer)
            and self.approve.isChecked()
            and not stored
            and all(
                self.saved.itemData(i) != self.signer
                for i in range(1, self.saved.count())
            )
        )
        self.prepare.setEnabled(
            ready
            and (
                bool(self.monitor.device)
                if self.signing
                else bool(
                    self.signature.text()
                    and (stored or self.trusted.text())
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
            self.details.setText(
                "" if isinstance(doc, Unavailable) else f"SHA-256   {doc.digest}"
            )

    def _pending(self, row):
        self._result(
            row,
            self.tr("Dosya okunamadı")
            if isinstance(self.documents[row], Unavailable)
            else self.tr("Bekliyor"),
        )

    def _result(self, row, text):
        item = QTableWidgetItem(text)
        item.setToolTip(text)
        self.table.setItem(row, 2, item)

    def _browse(self, target):
        path, _ = QFileDialog.getOpenFileName(self, self.windowTitle())
        if path:
            target.setText(path)

    def _choose(self):
        paths, _ = QFileDialog.getOpenFileNames(self, self.windowTitle())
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

    def load(self, paths, *, retry=False):
        if self.busy:
            return
        if not retry:
            self._reset()
        paths = list(dict.fromkeys(paths))
        if not paths:
            return
        signing = self.signing

        def inspect():
            sources = paths if signing else _sources(paths)
            docs = []
            for path in sources:
                try:
                    docs.append(files.inspect_file(path, self.cancel))
                except (OSError, files.SigningError):
                    if signing or len(sources) == 1 or self.cancel.is_set():
                        raise
                    docs.append(Unavailable(path))
            if not signing and len(docs) == 1:
                try:
                    files.read_signature(docs[0].destination)
                except files.SigningError:
                    return docs, False
            return docs, True

        def loaded(result):
            if retry:
                self._reset()
            self._loaded(*result)

        self._task(inspect, loaded)

    def _loaded(self, docs, has_signature=True):
        self.documents = docs
        self.table.setRowCount(len(docs))
        names = Counter(doc.path.name for doc in docs)
        for row, doc in enumerate(docs):
            label = doc.path.name
            if names[label] > 1:
                label += f" — {doc.path.parent}"
            item = QTableWidgetItem(label)
            item.setToolTip(str(doc.path))
            self.table.setItem(row, 0, item)
            self.table.setItem(
                row,
                1,
                QTableWidgetItem(
                    "—" if isinstance(doc, Unavailable) else f"{doc.size:,}"
                ),
            )
            self._pending(row)
        self.table.setCurrentCell(0, 0)
        if not self.signing:
            if len(docs) > 1:
                self.browse_signature.setEnabled(False)
                self.signature.setText(self.tr("Her dosyanın yanındaki .sig imzası"))
            elif has_signature:
                self.signature.setText(str(docs[0].destination))
            else:
                self._status(self._message("signature"), "warning")
        self._enabled()

    def _prepare(self):
        self._invalidate()
        if self.signing:
            fingerprint = self.monitor.device.fingerprint
            self._task(
                lambda: files.signing_options(fingerprint),
                self._keys_loaded,
                device=True,
            )
        else:
            if not self._current_entry():
                return
            stored = self.saved.currentData()
            path = Path(self.trusted.text())
            identity = self.identity.text()
            signature = (
                Path(self.signature.text()) if len(self.documents) == 1 else None
            )

            def prepare():
                if signature is not None:
                    files.read_signature(signature)
                return stored or files.read_signer(path, identity)

            self._task(prepare, self._signer_loaded)

    def _keys_loaded(self, result):
        self.token, keys, report = result
        summary = f"{report.version} ({report.client}) · yubikey-agent {report.agent}"
        if not any(k.algorithm != files.P384 for k in keys):
            if not report.supported:
                reason = self.tr("Bu OpenSSH sürümü hibrit anahtarları desteklemiyor.")
            elif any(
                k.algorithm in (files.agent.ED, files.agent.EC) for k in report.keys
            ):
                reason = self.tr(
                    "OpenSSH, agent’ın sunduğu hibrit anahtarı desteklemiyor."
                )
            else:
                reason = self.tr("Agent hibrit anahtar sunmadı.")
            self._status(f"{summary}\n{reason}", "warning")
        else:
            self._status(summary)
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

    def _task(self, work, success, failure=None, interactive=False, device=False):
        self.device_task = device or interactive
        self.busy = True
        self.cancel.clear()
        self.panel.setEnabled(False)
        self._enabled()
        self._status(
            self.tr(
                "{0}/{1} · İstenirse PIN’i agent penceresine girin ve YubiKey’e dokunun."
            ).format(self.table.currentRow() + 1, len(self.documents))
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
            self.device_task = False
            if self.cancel.is_set() and not interactive:
                reason = "cancelled"
            self.panel.setEnabled(True)
            self._enabled()
            if self.owner._shutting_down:
                self.reject()
                return
            self._status()
            if reason:
                self._status(self._message(reason), "error")
                if failure:
                    failure(reason)
            else:
                success(result)

        worker = (
            self.touch_feedback.watch(
                run,
                f" · {self.table.currentRow() + 1}/{len(self.documents)}",
                continuation=self.table.currentRow() > 0,
            )
            if interactive
            else run
        )
        run_task(worker, finish, lambda _: finish((None, "file")))

    def _run(self):
        self.approve.setChecked(False)
        if self.signing:
            self.monitor.stop()
            self._sign_next(0)
        elif self._current_entry():
            for row in range(len(self.documents)):
                self._pending(row)
            self._verify_next(0, 0)

    def _verify_next(self, row, passed):
        total = len(self.documents)
        while row < total and isinstance(self.documents[row], Unavailable):
            row += 1
        if row == total:
            self._summary(passed, total)
            return
        doc = self.documents[row]
        signer = self.signer
        signature = doc.destination if total > 1 else Path(self.signature.text())
        self.table.setCurrentCell(row, 0)
        self._result(row, self.tr("Doğrulanıyor"))

        def completed(reason=None):
            if reason:
                label = (
                    self.tr("İmza yok veya okunamadı")
                    if reason == "signature"
                    else self.tr("Doğrulanamadı")
                )
                self._result(row, label)
                self.table.item(row, 2).setToolTip(self._message(reason))
            else:
                self._result(row, self.tr("Doğrulandı"))
            if reason == "cancelled":
                self._result(row, self._message(reason))
                for skipped in range(row + 1, total):
                    self._result(skipped, self.tr("Atlandı"))
                return
            if total == 1:
                if not reason:
                    self._verified()
                return
            count = passed + int(reason is None)
            if row + 1 < total:
                if self._current_entry():
                    self._verify_next(row + 1, count)
                return
            self._summary(count, total)

        self._task(
            lambda: files.verify(doc, signature, signer, self.cancel),
            lambda _: completed(),
            completed,
        )

    def _summary(self, count, total):
        self._status(
            self.tr("{0}/{1} dosya doğrulandı.").format(count, total),
            "success" if count == total else "error",
        )

    def _verified(self):
        self._status(
            self.tr(
                "İmza, seçtiğiniz güvenilir anahtar ve gösterilen dosya içeriğiyle eşleşiyor."
            ),
            "success",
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
                self._status(self._message("cancelled"), "warning")
                self._invalidate_queue(row + 1)
            elif row + 1 < len(self.documents):
                self._sign_next(row + 1)
            else:
                self.touch_feedback.finish_signing(True)
                self._status(self.tr("İmzalar doğrulanıp kaydedildi."), "success")
                self._invalidate_queue()

        def failed(reason):
            self.touch_feedback.finish_signing(False)
            self._result(row, self._message(reason))
            for index in range(row + 1, len(self.documents)):
                self._result(index, self.tr("Atlandı"))
            self._invalidate_queue(row)

        self._task(
            lambda: files.sign(doc, fingerprint, token, key, self.cancel),
            done,
            failed,
            interactive=True,
        )

    def _invalidate_queue(self, first_remaining=None):
        if first_remaining is not None:
            self.remaining = [doc.path for doc in self.documents[first_remaining:]]
            self.retry.show()
        self.monitor.start()
        self.finished_queue = True
        self.action.setEnabled(False)
        self.approve.setEnabled(False)
        self.keys.setEnabled(False)
        self.prepare.setEnabled(False)
        self.choose.setText(self.tr("Yeni seçim…"))

    def _message(self, reason):
        return {
            "pair": self.tr(
                "Her .sig imzasıyla birlikte aynı klasördeki asıl dosyayı seçin."
            ),
            "directory": self.tr("İmzalayan rehberine erişilemedi."),
            "rotation": self.tr(
                "Bu kimlik için farklı bir anahtar kayıtlı. Önce eski kaydı kaldırın ve yeni parmak izini doğrulayın."
            ),
            "signature": self.tr(
                "İmza bulunamadı veya okunamadı. Geçerli bir .sig dosyası seçin."
            ),
            "cancelled": self.tr("İşlem iptal edildi."),
            "timeout": self.tr("İşlem zaman aşımına uğradı."),
            "changed": self.tr("Dosya değişti. Yeniden seçin."),
            "exists": self.tr("İmza zaten var. Üzerine yazılmadı."),
            "key": self.tr("Desteklenen bir açık anahtar bulunamadı."),
            "identity": self.tr("İmzalayan kimliği güven kaydıyla eşleşmiyor."),
            "device": self.tr("Cihaz veya anahtar değişti."),
            "agent": self.tr(
                "SSH & PQ ekranından yubikey-agent bağlantısını ve cihazı kontrol edin."
            ),
            "unsupported": self.tr("Uyumlu bir OpenSSH kurulumu bulunamadı."),
            "sign": self.tr(
                "İmza alınamadı. PIN girişi iptal edilmiş veya dokunma süresi dolmuş olabilir. Agent ve cihazı kontrol edip kalan dosyaları yeniden seçin."
            ),
            "verify": self.tr(
                "İmza doğrulanamadı. Dosyayı, imzayı ve güvenilen anahtarı kontrol edin."
            ),
        }.get(reason, self.tr("Dosyaya erişilemedi veya işlem tamamlanamadı."))

    def reject(self):
        self.touch_feedback.stop()
        if self.busy:
            self.cancel.set()
            self._status(self.tr("İptal ediliyor…"))
            return
        super().reject()
