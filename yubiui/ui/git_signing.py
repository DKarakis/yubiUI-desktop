"""Review and manage one repository's Git signing configuration."""

from pathlib import Path
from threading import Event

from PySide6.QtGui import QFontDatabase
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from ..core import git_signing as git
from ..core.worker import run_task
from .file_signing import _label
from .touch import TouchFeedback


class GitSigningDialog(QDialog):
    def __init__(self, window):
        super().__init__(window)
        self.owner = window
        self.monitor = window.monitor
        self.touch_feedback = TouchFeedback(self)
        self.cancel = Event()
        self.busy = self.device_task = False
        self.repo = self.token = self.options = None
        self.program = None
        self.setWindowTitle(self.tr("Git imzalama"))
        self.resize(760, 670)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 18)
        layout.setSpacing(12)
        self.panel = QWidget()
        layout.addWidget(self.panel, 1)
        panel = QVBoxLayout(self.panel)
        panel.setContentsMargins(0, 0, 0, 0)
        panel.setSpacing(10)
        title = _label(self.windowTitle())
        title.setObjectName("pageTitle")
        panel.addWidget(title)
        panel.addWidget(
            _label(
                self.tr(
                    "Ayarlar seçili deponun .git/config dosyasına eklenir ve bağlı çalışma ağaçlarında da geçerlidir."
                )
            )
        )
        row = QHBoxLayout()
        self.path = QLineEdit()
        self.path.setReadOnly(True)
        self.path.setPlaceholderText(self.tr("Git deposunun ana klasörü"))
        self.choose = QPushButton(self.tr("Depo seç…"))
        self.choose.clicked.connect(self._choose)
        row.addWidget(self.path, 1)
        row.addWidget(self.choose)
        panel.addLayout(row)
        self.scope = _label()
        panel.addWidget(self.scope)
        row = QHBoxLayout()
        self.keys = QComboBox()
        self.keys.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self.keys.setPlaceholderText(self.tr("YubiKey imzalama anahtarı seçin"))
        self.keys.currentIndexChanged.connect(self._preview)
        self.load_keys = QPushButton(self.tr("Anahtarları yükle"))
        self.load_keys.clicked.connect(self._load)
        row.addWidget(self.keys, 1)
        row.addWidget(self.load_keys)
        panel.addLayout(row)
        self.fingerprint = _label()
        panel.addWidget(self.fingerprint)
        row = QHBoxLayout()
        self.commits = QCheckBox(self.tr("Tüm commit’leri imzala"))
        self.tags = QCheckBox(self.tr("Tüm etiketleri imzala"))
        for box in (self.commits, self.tags):
            box.toggled.connect(self._preview)
            row.addWidget(box)
        panel.addLayout(row)
        self.heading = _label()
        panel.addWidget(self.heading)
        self.preview = QPlainTextEdit()
        self.preview.setObjectName("gitPreview")
        self.preview.setFont(
            QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        )
        self.preview.setReadOnly(True)
        self.preview.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.preview.setPlaceholderText(
            self.tr("Anahtar seçtiğinizde eklenecek ayarlar burada görünür.")
        )
        panel.addWidget(self.preview, 1)
        hint = _label(
            self.tr(
                "İşaretlenmeyen seçenekler mevcut ayarları korur. Terminal’de git commit -S veya git tag -s kullanmadan önce agent soketini ayarlayın."
            )
        )
        panel.addWidget(hint)
        socket = QLineEdit(f"export SSH_AUTH_SOCK={git.agent.SOCKET}")
        socket.setReadOnly(True)
        panel.addWidget(socket)
        self.approve = QCheckBox()
        self.approve.toggled.connect(self._enabled)
        panel.addWidget(self.approve)
        self.status = _label()
        layout.addWidget(self.status)
        row = QHBoxLayout()
        self.close_button = QPushButton(self.tr("Kapat"))
        self.close_button.clicked.connect(self.reject)
        row.addWidget(self.close_button)
        row.addStretch()
        self.test = QPushButton(self.tr("Deneme imzala"))
        self.test.clicked.connect(self._test)
        row.addWidget(self.test)
        self.apply = QPushButton()
        self.apply.setObjectName("primary")
        self.apply.clicked.connect(self._apply)
        row.addWidget(self.apply)
        layout.addLayout(row)
        for button in self.findChildren(QPushButton):
            button.setAutoDefault(False)
        self.monitor.changed.connect(self._device_changed)
        self._device_changed()

    @property
    def removing(self):
        return bool(self.repo and self.repo.managed)

    def _device_changed(self):
        if self.device_task:
            self.cancel.set()
            self.touch_feedback.stop()
        if not self.removing:
            self._clear_keys()
            self._preview()

    def _clear_keys(self):
        self.token = self.program = None
        self.keys.clear()

    def _choose(self):
        folder = QFileDialog.getExistingDirectory(self, self.tr("Depo seç…"))
        if folder:
            self.open_repo(Path(folder))

    def open_repo(self, root):
        self.repo = None
        self.path.clear()
        self.scope.clear()
        self._preview()
        self._task(lambda: git.inspect(root), self._opened)

    def _opened(self, repo):
        self.repo = repo
        if self.removing:
            self._clear_keys()
            self.commits.setChecked(False)
            self.tags.setChecked(False)
        self.path.setText(str(repo.root))
        self.scope.setText(
            self.tr("Mevcut yerel ayarlar: {0}").format(", ".join(repo.overrides))
            if repo.overrides
            else ""
        )
        self._preview()

    def _load(self):
        self._clear_keys()
        fingerprint = self.monitor.device.fingerprint
        self._task(
            lambda: git.files.signing_options(fingerprint), self._loaded, device=True
        )

    def _loaded(self, result):
        self.token, keys, report = result
        self.program = Path(report.client).with_name("ssh-keygen")
        self.keys.blockSignals(True)
        for key in keys:
            self.keys.addItem(f"{key.algorithm} · …{key.fingerprint[-12:]}", key)
        self.keys.setCurrentIndex(-1)
        self.keys.blockSignals(False)
        self._preview()

    def _preview(self):
        self.approve.setChecked(False)
        self.options = None
        key = self.keys.currentData()
        self.fingerprint.setText(key.fingerprint if key else "")
        self.preview.clear()
        if self.removing:
            self.heading.setText(self.tr("Kaldırılacak ayarlar"))
            self.preview.setPlainText(self.repo.managed)
            self.apply.setText(self.tr("Geri al"))
            self.approve.setText(
                self.tr("Bu depodaki yubiUI ayarlarını kaldırmayı onaylıyorum.")
            )
        else:
            self.heading.setText(self.tr("Eklenecek ayarlar"))
            self.apply.setText(self.tr("Depoya uygula"))
            self.approve.setText(
                self.tr("Parmak izini ve Git imzalama ayarlarını kontrol ettim.")
            )
            if key:
                options = git.Options(
                    key, self.program, self.commits.isChecked(), self.tags.isChecked()
                )
                try:
                    self.preview.setPlainText(options.block())
                    self.options = options
                except git.SigningError:
                    self.status.setText(self._message("key"))
                    self._enabled()
                    return
        self.status.setText(
            self.tr(
                "Deneme, geçici depoda bir commit ve bir etiket imzalar. İki dokunuş gerekebilir."
            )
            if self.monitor.device or self.removing
            else self.tr(
                "İmzalama için YubiKey bağlayın. Geri almak için cihaz gerekmez."
            )
        )
        if self.removing:
            self.status.setText(
                self.tr(
                    "Geri alma, yubiUI bölümünü kaldırır. Önceki ayarlar yeniden geçerli olur."
                )
            )
        self._enabled()

    def _enabled(self):
        ready = not self.busy
        for control in (self.keys, self.commits, self.tags):
            control.setEnabled(not self.removing)
        self.load_keys.setEnabled(
            ready and not self.removing and bool(self.monitor.device)
        )
        self.approve.setEnabled(ready and (self.removing or bool(self.options)))
        approved = ready and self.approve.isChecked()
        self.test.setEnabled(approved and bool(self.options))
        self.apply.setEnabled(
            approved and bool(self.repo) and (self.removing or bool(self.options))
        )
        self.close_button.setText(self.tr("İptal") if self.busy else self.tr("Kapat"))

    def _apply(self):
        repo, options, token = self.repo, self.options, self.token
        fingerprint = self.monitor.device.fingerprint if options else None

        def work():
            digest = git.update(repo, options, fingerprint, token, self.cancel)
            try:
                refreshed = git.inspect(repo.root)
                if refreshed.digest == digest:
                    return refreshed
            except Exception:
                pass
            raise git.SigningError("saved")

        def saved(result):
            self._clear_keys()
            self.commits.setChecked(False)
            self.tags.setChecked(False)
            self._opened(result)
            self.status.setText(
                self.tr("Depo ayarları güncellendi.")
                if options
                else self.tr("yubiUI ayarları kaldırıldı.")
            )

        self._task(work, saved, device=bool(options))

    def _test(self):
        fingerprint = self.monitor.device.fingerprint
        options, token = self.options, self.token
        self._task(
            lambda: git.rehearse(options, fingerprint, token, self.cancel),
            lambda _: self.status.setText(
                self.tr(
                    "Geçici commit ve etiket imzalandı ve doğrulandı. Seçili depo değişmedi."
                )
            ),
            device=True,
            interactive=True,
        )

    def _task(self, work, success, *, device=False, interactive=False):
        self.touch_feedback.stop()
        self.busy = True
        self.device_task = device
        self.cancel.clear()
        self.approve.setChecked(False)
        self.panel.setEnabled(False)
        self._enabled()
        self.status.setText(
            self.tr("Deneme imzalanıyor…") if interactive else self.tr("İşleniyor…")
        )
        if interactive:
            self.monitor.stop()

        def run():
            try:
                return work(), None
            except git.SigningError as exc:
                return None, str(exc)
            except Exception:
                return None, "repo"

        def finish(pair):
            self.busy = self.device_task = False
            if self.owner._shutting_down:
                self.reject()
                return
            if interactive:
                self.monitor.start()
            self.panel.setEnabled(True)
            value, reason = pair
            if reason == "saved":
                self.repo = None
                self.path.clear()
                self.scope.clear()
                self._clear_keys()
                self._preview()
            elif self.cancel.is_set() and not isinstance(value, git.Repository):
                reason = "cancelled"
            if interactive:
                self.touch_feedback.finish_signing(not reason)
            if reason:
                self.status.setText(self._message(reason))
            else:
                success(value)
            self._enabled()

        run_task(
            self.touch_feedback.watch(run) if interactive else run,
            finish,
            lambda _: finish((None, "repo")),
        )

    def _message(self, reason):
        return {
            "saved": self.tr(
                "Ayarlar kaydedildi ancak görünüm yenilenemedi. Depoyu yeniden seçin."
            ),
            "locked": self.tr(
                "Git ayarları kilitli. Diğer Git işleminin bitmesini bekleyin."
            ),
            "changed": self.tr("Depo veya ayarlar değişti. Depoyu yeniden seçin."),
            "edited": self.tr(
                "yubiUI bölümü değişmiş veya sonuna başka ayarlar eklenmiş. Dosyayı elle inceleyin."
            ),
            "key": self.tr("Desteklenen bir açık anahtar bulunamadı."),
            "device": self.tr("Cihaz veya anahtar değişti."),
            "agent": self.tr("SSH & PQ ekranından agent bağlantısını kontrol edin."),
            "unsupported": self.tr("Uyumlu bir OpenSSH kurulumu bulunamadı."),
            "commit": self.tr(
                "Commit imzalanamadı (1/2). Agent ve cihazı kontrol edin."
            ),
            "tag": self.tr("Commit doğrulandı ancak etiket imzalanamadı (2/2)."),
            "verify-commit": self.tr("Git commit imzasını doğrulayamadı."),
            "verify-tag": self.tr("Git etiket imzasını doğrulayamadı."),
            "demo": self.tr(
                "Git imzalama denemesi başarısız oldu. Agent, cihaz ve Git sürümünü kontrol edin."
            ),
            "timeout": self.tr("İşlem zaman aşımına uğradı."),
            "cancelled": self.tr("İşlem iptal edildi."),
        }.get(
            reason,
            self.tr(
                "Git ayarlarına erişilemedi. Standart deponun ana klasörünü ve dosya izinlerini kontrol edin."
            ),
        )

    def reject(self):
        self.touch_feedback.stop()
        if self.busy:
            self.cancel.set()
            self.status.setText(self.tr("İptal ediliyor…"))
            return
        super().reject()
