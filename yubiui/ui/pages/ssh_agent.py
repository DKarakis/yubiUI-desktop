"""SSH agent compatibility, service controls and guided migration."""

from functools import partial

from PySide6.QtCore import QT_TRANSLATE_NOOP, QProcess, QProcessEnvironment, Qt, QTimer
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWizard,
    QWizardPage,
)

from ...core.ssh_agent import (
    AGENT,
    BREW,
    SOCKET,
    Report,
    inspect_agent,
    only_selected,
    supports_setup,
)
from ..widgets import confirm, error_box, info_box
from .base import BasePage
from .piv import show_public_key_dialog


class SshAgentPage(BasePage):
    title = QT_TRANSLATE_NOOP("SshAgentPage", "SSH & PQ")
    subtitle = QT_TRANSLATE_NOOP(
        "SshAgentPage", "Kuantum sonrası SSH • YubiKey ve OpenSSH uyumluluğu"
    )

    def build_ui(self, layout):
        self.report = None
        self._on_shutdown = None
        self.process = QProcess(self)
        env = QProcessEnvironment()
        system = QProcessEnvironment.systemEnvironment()
        for name in ("HOME", "USER", "LOGNAME", "TMPDIR", "LANG"):
            if system.contains(name):
                env.insert(name, system.value(name))
        env.insert("PATH", "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin")
        env.insert("HOMEBREW_NO_AUTO_UPDATE", "1")
        self.process.setProcessEnvironment(env)
        self.timeout = QTimer(self)
        self.timeout.setSingleShot(True)
        self.timeout.timeout.connect(self.process.kill)
        self.process.setStandardOutputFile(QProcess.nullDevice())
        self.process.setStandardErrorFile(QProcess.nullDevice())
        self.process.finished.connect(self._finished)
        self.process.errorOccurred.connect(self._process_error)

        def section(title):
            group = QGroupBox(title)
            layout.addWidget(group)
            return QVBoxLayout(group)

        def note(box, text=""):
            label = QLabel(text)
            label.setWordWrap(True)
            label.setTextFormat(Qt.TextFormat.PlainText)
            label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            box.addWidget(label)
            return label

        def actions(box, *items):
            row = QHBoxLayout()
            box.addLayout(row)
            buttons = []
            for title, callback in items:
                button = QPushButton(title)
                if callback is not None:
                    button.clicked.connect(callback)
                row.addWidget(button)
                buttons.append(button)
            row.addStretch()
            return buttons

        check = section(self.tr("Uyumluluk"))
        self.summary = note(check)
        note(
            check,
            self.tr(
                "Adaylar donanım tahminidir. İstemci ve sunucu aynı algoritmayı desteklemeli."
            ),
        )
        service = section("Homebrew · yubikey-agent")
        self.status = note(service)
        self.install, self.start, self.stop, self.reload = actions(
            service,
            (self.tr("Kur / güncelle"), self._install),
            (self.tr("Başlat"), partial(self._service, "start")),
            (self.tr("Durdur"), partial(self._service, "stop")),
            (self.tr("Yenile"), self.refresh),
        )
        self.setup, self.environment = actions(
            service,
            (self.tr("Anahtar kurulumunu hazırla…"), self._setup),
            (self.tr("Soket komutunu kopyala"), self._environment),
        )
        keys = section(self.tr("Seçili cihazın açık anahtarları"))
        self.keys = QComboBox()
        self.keys.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        keys.addWidget(self.keys)
        self.result = note(keys)
        self.read, self.export, self.files_button, self.git_button = actions(
            keys,
            (self.tr("Anahtarları listele"), partial(self._load, True)),
            (self.tr("Görüntüle ve kaydet…"), self._export),
            (self.tr("Dosya imzala…"), None),
            (self.tr("Git imzalama…"), None),
        )
        migration = section(self.tr("Sunucuya geçiş"))
        note(
            migration,
            self.tr(
                "Mevcut oturumu açık tutun. Yeni anahtarı ayrı bir oturumda doğrulayın."
            ),
        )
        (self.migrate,) = actions(
            migration, (self.tr("Geçiş sihirbazı…"), self._migrate)
        )
        layout.addStretch()
        self.reset_transient()

    def reset_transient(self):
        for dialog in self.findChildren(
            QDialog, options=Qt.FindChildOption.FindDirectChildrenOnly
        ):
            if dialog.isVisible():
                dialog.reject()
        self.report = None
        self.keys.clear()
        self.summary.clear()
        self.result.clear()
        self._controls()

    def _controls(self):
        r = self.report
        idle = not self.tracked_operation_pending and not self.is_busy
        self.files_button.setEnabled(idle)
        self.git_button.setEnabled(idle)
        self.install.setEnabled(idle and bool(r))
        self.reload.setEnabled(idle)
        self.start.setEnabled(idle and bool(r and r.agent))
        self.stop.setEnabled(self.start.isEnabled())
        self.setup.setEnabled(
            idle and bool(r and r.candidates and supports_setup(r.agent))
        )
        self.environment.setEnabled(idle and bool(r and r.socket))
        self.read.setEnabled(idle and bool(r and r.socket and r.piv))
        self.export.setEnabled(idle and self.keys.count() > 0)
        self.migrate.setEnabled(self.export.isEnabled())
        if self.tracked_operation_pending:
            self.status.setText(self.tr("Homebrew çalışıyor…"))
        elif r:
            socket = (
                self.tr("Soket bulundu") if r.socket else self.tr("Soket bulunamadı")
            )
            agent = r.agent or self.tr("Kurulu değil")
            self.status.setText(f"{agent} · {socket} · {SOCKET}")
        else:
            self.status.clear()

    def refresh(self):
        self._load(False)

    def _load(self, list_keys):
        if self.is_busy or self.tracked_operation_pending:
            return
        self.reset_transient()
        self.run_op(
            partial(inspect_agent, list_keys=list_keys),
            self._show,
            on_finish=self._controls,
        )

    def _show(self, report: Report):
        self.report = report
        missing = self.tr("Saptanamadı")
        candidates = ", ".join(report.candidates) or missing
        if not report.piv:
            candidates = self.tr("USB üzerinden PIV kapalı veya desteklenmiyor")
        self.summary.setText(
            self.tr("Firmware {0} · Adaylar: {1}\n{2} ({3}) · Hibrit SSH: {4}").format(
                report.firmware,
                candidates,
                report.client,
                report.version or missing,
                ", ".join(report.supported) or missing,
            )
        )
        self.keys.clear()
        for key in report.keys or ():
            self.keys.addItem(f"{key.algorithm}   {key.fingerprint}", key)
        if report.read_failed:
            self.result.setText(
                self.tr(
                    "Liste alınamadı. Servisi, cihazı ve ssh-add sürümünü kontrol edin."
                )
            )
        elif report.keys == ():
            self.result.setText(
                self.tr("Seçili cihazla eşleşen açık anahtar bulunamadı.")
            )
        else:
            self.result.setText(
                self.tr(
                    "Yalnızca ssh-add aracının tanıdığı anahtarlar gösterilir. Parmak izini doğrulayın."
                )
            )
        self._controls()

    def _copy(self, command):
        QGuiApplication.clipboard().setText(command)
        info_box(
            self,
            self.title,
            self.tr(
                "Komut kopyalandı. Terminal’de inceleyip çalıştırın, ardından sayfayı yenileyin.\n{0}"
            ).format(command),
        )

    def _install(self):
        action = "upgrade" if self.report.agent else "install"
        self._copy(f"{BREW} {action} yubikey-agent")

    def _environment(self):
        self._copy(f"export SSH_AUTH_SOCK={SOCKET}")

    def _setup(self):
        generation = self._device_generation
        warning = self.tr(
            "Komut seçili cihaza bağlı değildir. Çalıştırmadan hemen önce yalnızca hedef YubiKey’in takılı olduğunu yeniden doğrulayın. Önce PIV yuvalarını ve yedek erişimi kontrol edin. Kurulum PIV anahtarları oluşturabilir, PIN, PUK ve yönetim anahtarını değiştirebilir. Komutu çalıştırmadan önce yubiUI’ı ve diğer kart uygulamalarını kapatın. PIN’i yalnızca Terminal’de girin. Kurulum komutu kopyalansın mı?"
        )
        if (
            confirm(self, self.title, warning, danger=True)
            and generation == self._device_generation
        ):
            self.run_op(only_selected, self._setup_checked, on_finish=self._controls)

    def _setup_checked(self, matched):
        if matched:
            self._copy(f"{AGENT} -setup")
        else:
            error_box(
                self,
                self.title,
                self.tr(
                    "Yalnızca seri numarası okunabilen hedef YubiKey takılı olmalı."
                ),
            )

    def _export(self):
        key = self.keys.currentData()
        if key:
            show_public_key_dialog(self, key.line, f"{key.algorithm}.pub")

    def _migrate(self):
        key = self.keys.currentData()
        if not key:
            return
        wizard = QWizard(self)
        wizard.setWindowTitle(self.tr("Sunucuya geçiş"))
        wizard.setWizardStyle(QWizard.WizardStyle.ModernStyle)
        wizard.resize(600, 330)
        steps = (
            (
                self.tr("Yedek erişim"),
                self.tr(
                    "Mevcut oturumu açık tutun. Yedek giriş yöntemini ayrı bir oturumda deneyin."
                ),
            ),
            (
                self.tr("Açık anahtarı ekleyin"),
                self.tr(
                    "Parmak izini doğrulayın. Sunucudaki authorized_keys dosyasına yalnızca desteklenen en güçlü anahtarı ekleyin."
                ),
            ),
            (
                self.tr("Girişi doğrulayın"),
                self.tr(
                    "Yeni bir oturumda bu parmak iziyle giriş yapıldığını doğrulayın. Eski kaydı ancak başarılı testten sonra kaldırın."
                ),
            ),
        )
        for index, (title, instructions) in enumerate(steps):
            page = QWizardPage()
            page.setTitle(title)
            box = QVBoxLayout(page)
            label = QLabel(instructions)
            label.setWordWrap(True)
            box.addWidget(label)
            box.addWidget(QLabel(key.algorithm))
            box.addWidget(QLabel(key.fingerprint))
            if index == 1:
                button = QPushButton(self.tr("Görüntüle ve kaydet…"))
                button.clicked.connect(self._export)
                box.addWidget(button)
            done = QCheckBox(self.tr("Bu adımı tamamladım"))
            page.registerField(f"step{index}*", done)
            box.addWidget(done)
            wizard.addPage(page)
        wizard.exec()
        wizard.deleteLater()

    def _service(self, action):
        args = ["services", action, "yubikey-agent"]
        message = self.tr(
            "Bu komut kullanıcı hesabının tamamını ve oturum açılışında otomatik başlatmayı etkiler. Devam edilsin mi?\n{0}"
        ).format(" ".join([str(BREW), *args]))
        if not confirm(self, self.title, message):
            return
        self.tracked_operation_pending = True
        self.operation_state_changed.emit()
        self.reset_transient()
        self.timeout.start(60000)
        self.process.start(str(BREW), args)

    def _process_error(self, error):
        if error == QProcess.ProcessError.FailedToStart:
            self._finished(-1, QProcess.ExitStatus.CrashExit)

    def shutdown(self, on_complete):
        """Let the active service command finish or reach its existing timeout."""
        if self.tracked_operation_pending:
            self._on_shutdown = on_complete
        else:
            on_complete()

    def _finished(self, code, status):
        self.timeout.stop()
        self.tracked_operation_pending = False
        self.operation_state_changed.emit()
        if self._on_shutdown is not None:
            callback, self._on_shutdown = self._on_shutdown, None
            callback()
            return
        self.refresh()
        if code or status != QProcess.ExitStatus.NormalExit:
            error_box(
                self,
                self.title,
                self.tr(
                    "Homebrew işlemi başarısız. Terminal’de brew services info yubikey-agent ile kontrol edin."
                ),
            )
