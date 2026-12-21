"""Device-free smoke tests: GUI construction, page navigation, and configuration.

Run with QT_QPA_PLATFORM=offscreen; no physical YubiKey is required.
"""

import json
import os
import plistlib
import secrets
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from yubiui.core.clipboard import copy_one_time_code
from yubiui.core.diagnostics import system_diagnostics
from yubiui.core.history import HistoryStore
from yubiui.core.login_item import LABEL, LoginItemManager
from yubiui.core.monitor import ConnectedDevice
from yubiui.ui.main_window import MainWindow
from yubiui.ui.widgets import password_to_scan_codes, to_modhex


def check_config_constructors() -> None:
    from yubikit.yubiotp import (
        HmacSha1SlotConfiguration,
        HotpSlotConfiguration,
        StaticPasswordSlotConfiguration,
        YubiOtpSlotConfiguration,
    )

    YubiOtpSlotConfiguration(
        secrets.token_bytes(6), secrets.token_bytes(6), secrets.token_bytes(16)
    )
    StaticPasswordSlotConfiguration(password_to_scan_codes("Test123!"))
    HmacSha1SlotConfiguration(secrets.token_bytes(20))
    HotpSlotConfiguration(secrets.token_bytes(20))
    assert to_modhex(b"\x12\x34") == "bdef", to_modhex(b"\x12\x34")
    print("yapılandırma kurucuları: OK")


def check_device_permission_error() -> None:
    from unittest.mock import patch

    from yubiui.ui.widgets import (
        INPUT_MONITORING_SETTINGS_URL,
        _is_hid_permission_error,
        _macos_permission_dialog,
        error_box,
    )

    message = (
        "OSError: Transport error: hidapi error: hid_open_path: "
        "failed to open IOHIDDevice (0xE00002E2) (iokit/common) not permitted"
    )
    assert _is_hid_permission_error(message)
    assert not _is_hid_permission_error("OSError: dosya yazılamadı: not permitted")
    assert not _is_hid_permission_error("OSError: /tmp/hid-notes/dosya: not permitted")
    with (
        patch("yubiui.ui.widgets.sys.platform", "darwin"),
        patch("yubiui.ui.widgets._macos_permission_dialog") as permission_dialog,
        patch("yubiui.ui.widgets.QMessageBox.critical") as critical,
    ):
        error_box(None, "İşlem başarısız", message)
        permission_dialog.assert_called_once_with(None, message)
        permission_dialog.return_value.exec.assert_called_once_with()
        critical.assert_not_called()
        error_box(None, "İşlem başarısız", "Başka bir cihaz hatası")
        critical.assert_called_once_with(
            None, "İşlem başarısız", "Başka bir cihaz hatası"
        )

    dialog = _macos_permission_dialog(None, message)
    assert dialog.detailedText() == message
    assert "Girdi İzleme" in dialog.informativeText()
    assert dialog.defaultButton().text() == "Kapat"
    with patch(
        "yubiui.ui.widgets.QDesktopServices.openUrl", return_value=True
    ) as open_url:
        next(
            button
            for button in dialog.buttons()
            if button.text() == "Sistem Ayarları'nı aç"
        ).click()
        assert open_url.call_args.args[0].toString() == INPUT_MONITORING_SETTINGS_URL
    dialog.close()
    print("macOS HID izin açıklaması ve ayar bağlantısı: OK")


def check_openpgp_show() -> None:
    from yubikit.openpgp import KEY_REF, PIN_POLICY, PwStatus

    from yubiui.ui.pages.openpgp import OpenPgpPage

    page = OpenPgpPage()
    status = PwStatus(
        pin_policy_user=PIN_POLICY.ONCE,
        max_len_user=127,
        max_len_reset=127,
        max_len_admin=127,
        attempts_user=3,
        attempts_reset=3,
        attempts_admin=3,
    )
    row = {
        "ref": KEY_REF.SIG,
        "label": "İmza",
        "occupied": True,
        "status": "Cihazda üretilmiş",
        "algorithm": "Ed25519",
        "touch": "Her kullanımda",
        "fingerprint": "AB" * 20,
        "created": "2026-01-01",
    }
    page._show(((3, 4), status, 7, [row], {"name": "", "login": "", "url": ""}))
    assert page.signature_pin_v.text() == str(PIN_POLICY.ONCE)
    assert page.attempts_v.text() == "3 / 3 / 3"
    assert page.table.rowCount() == 1
    assert page.table.item(0, 2).text() == "Ed25519"
    assert page._occupied == {KEY_REF.SIG}
    print("OpenPGP durum görünümü: OK")


def check_fido_info_without_pin() -> None:
    from contextlib import nullcontext
    from unittest.mock import MagicMock, patch

    from yubiui.ui.pages.fido import FidoPage, _read_info

    info = {
        "versions": ["FIDO_2_0"],
        "options": {"clientPin": False, "rk": True},
    }
    session = MagicMock()
    session.__enter__.return_value = session
    session.get_info.return_value = info
    device = SimpleNamespace(open_connection=lambda _connection: nullcontext(object()))
    with (
        patch("yubiui.ui.pages.fido.Ctap2Session", return_value=session),
        patch(
            "yubiui.ui.pages.fido.ClientPin",
            side_effect=AssertionError("ClientPin must not open without a PIN"),
        ),
    ):
        result = _read_info(device)
    assert result == (info, (None, None))

    page = FidoPage()
    page._show(result)
    assert page.retries_v.text() == "—"
    assert page.pin_state_v.text() == "Ayarlı değil"
    page.close()
    print("FIDO2 without PIN avoids ClientPin and shows no retry count: OK")


def check_demo_screenshots() -> None:
    from unittest.mock import patch

    from PySide6.QtGui import QImage

    from screenshot import capture_demo
    from yubiui.core.i18n import install_translators

    app = QApplication.instance()
    with (
        tempfile.TemporaryDirectory() as directory,
        patch(
            "yubiui.core.worker.run_task",
            side_effect=AssertionError("demo capture must not access a device"),
        ),
    ):
        root = Path(directory)
        with patch.dict(os.environ, {"YUBIUI_LANGUAGE": "en", "YUBIUI_THEME": "light"}):
            paths = capture_demo(root, "en", "light")
        assert [path.name for path in paths] == [
            "yubiui-overview-light-en.png",
            "yubiui-authenticator-light-en.png",
            "yubiui-ssh-agent-light-en.png",
            "yubiui-file-signing-light-en.png",
            "yubiui-file-verification-light-en.png",
        ]
        with patch.dict(os.environ, {"YUBIUI_LANGUAGE": "tr", "YUBIUI_THEME": "dark"}):
            paths += capture_demo(root, "tr", "dark")
        assert paths[-1].name == "yubiui-file-verification-dark-tr.png"
        assert len(paths) == 10
        for path in paths:
            assert path.stat().st_size > 10_000
            image = QImage(str(path))
            assert not image.isNull()
            assert image.width() == (860 if "yubiui-file-" in path.name else 980)
            assert image.height() == (740 if "ssh-agent" in path.name else 640)
    install_translators(app, "tr")
    print("Sanitized demo screenshots without device I/O: OK")


def check_apple_passwords_csv() -> None:
    import csv
    import stat
    from unittest.mock import patch

    from tools import apple_passwords_piv as helper

    values = {
        "pin": "12345678",
        "puk": "87654321",
        "management_key": "ab" * 32,
    }
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "import.csv"
        helper.write_recovery_csv(path, values)
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        raw = path.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf")
        assert raw.count(b"\r\n") == 4
        with path.open(encoding="utf-8", newline="") as csv_file:
            reader = csv.DictReader(csv_file)
            assert reader.fieldnames == helper.CSV_FIELDS
            rows = list(reader)
        assert [row["Password"] for row in rows] == list(values.values())
        assert [row["Title"] for row in rows] == [
            "YubiKey - PIV PIN",
            "YubiKey - PIV PUK",
            "YubiKey - PIV yönetim anahtarı",
        ]
        assert all(not row["Title"].startswith("YubiKey 2") for row in rows)
        assert all(row["Username"].startswith("YubiKey-") for row in rows)
        assert len({row["Username"] for row in rows}) == 3
        assert all(row["URL"] == helper.PLACEHOLDER_URL for row in rows)
        assert all(row["OTPAuth"] == "" for row in rows)
        try:
            helper.write_recovery_csv(path, values)
        except FileExistsError:
            pass
        else:
            raise AssertionError("mevcut CSV'nin üzerine yazıldı")

    invalid = [
        {**values, "pin": "123"},
        {**values, "puk": values["pin"]},
        {**values, "management_key": "zz"},
        {**values, "management_key": "ab" * 24},
        {**values, "pin": "１２３４５６７８"},
    ]
    for values_to_reject in invalid:
        try:
            helper.validate_recovery_values(values_to_reject)
        except ValueError:
            pass
        else:
            raise AssertionError("geçersiz recovery değeri kabul edildi")

    with (
        patch.object(helper, "open_import") as open_mock,
        patch.object(helper, "install_translators", return_value="tr"),
        patch("getpass.getpass", side_effect=list(values.values())),
        patch("builtins.input", return_value=""),
        patch("sys.stdin.isatty", return_value=True),
        patch("sys.stdout.isatty", return_value=True),
    ):
        assert helper.main() == 0
        path = open_mock.call_args.args[0]
        assert not path.exists(), "geçici CSV silinmedi"
        assert not path.parent.exists(), "geçici CSV klasörü silinmedi"
    print("Apple Passwords CSV biçimi, izinler ve geçici dosya temizliği: OK")


def check_piv_recovery_values() -> None:
    from PySide6.QtWidgets import QLineEdit

    from tools.piv_recovery import RecoveryValuesWindow, generate_recovery_values

    values = generate_recovery_values()
    assert len(values["pin"]) == 8 and values["pin"].isdigit()
    assert len(values["puk"]) == 8 and values["puk"].isdigit()
    assert values["pin"] != values["puk"]
    assert len(bytes.fromhex(values["management_key"])) == 32
    window = RecoveryValuesWindow()
    try:
        for field in window.fields.values():
            assert field.echoMode() == QLineEdit.EchoMode.Password
        window.show_buttons["pin"].click()
        assert window.fields["pin"].echoMode() == QLineEdit.EchoMode.Normal
        window.show_buttons["pin"].click()
        assert window.fields["pin"].echoMode() == QLineEdit.EchoMode.Password
        window.copy_buttons["management_key"].click()
        app = QApplication.instance()
        assert app.clipboard().text() == window.fields["management_key"].text()
        window._regenerate()
        assert app.clipboard().text() == "", "yeni üretimde eski secret panoda kaldı"
        window.copy_buttons["pin"].click()
        assert app.clipboard().text() == window.fields["pin"].text()
        window.clear()
        assert app.clipboard().text() == ""
        assert all(not field.text() for field in window.fields.values())
    finally:
        window.clear()
        window.close()
    print("PIV recovery üretimi, gizleme ve pano temizliği: OK")


def check_confirmation_dialog() -> None:
    from unittest.mock import patch

    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QMessageBox

    from yubiui.ui.widgets import confirm

    original_exec = QMessageBox.exec
    for standard_button, expected in (
        (QMessageBox.StandardButton.Ok, True),
        (QMessageBox.StandardButton.Cancel, False),
    ):
        observed = []

        def click_and_observe(box):
            QTimer.singleShot(0, box.button(standard_button).click)
            result = original_exec(box)
            observed.append(result)
            return result

        with patch.object(QMessageBox, "exec", click_and_observe):
            accepted = confirm(
                None, "Onay testi", "Cihaz işlemi yapılmaz.", danger=True
            )
        assert accepted is expected
        assert observed == [standard_button]
    print("onay ve vazgeçme düğmelerinin diyalog sonucu: OK")


def check_management_key_dialog() -> None:
    from yubiui.ui.pages.piv import ManagementKeyDialog

    dialog = ManagementKeyDialog(None)
    clipboard = QApplication.instance().clipboard()
    original = dialog.key.text()
    assert len(original) == 64
    assert dialog.repeat.text() == original
    dialog.show_key.setChecked(True)
    assert dialog.key.echoMode() == dialog.key.EchoMode.Normal
    assert dialog.repeat.echoMode() == dialog.repeat.EchoMode.Normal
    dialog.show_key.setChecked(False)
    assert dialog.key.echoMode() == dialog.key.EchoMode.Password
    dialog._copy_key()
    assert clipboard.text() == original
    assert "60" in dialog.copy_status.text()
    dialog._generate()
    assert dialog.key.text() != original
    assert clipboard.text() == ""
    dialog._copy_key()
    clipboard.setText("kullanıcı içeriği")
    dialog._generate()
    assert clipboard.text() == "kullanıcı içeriği"
    assert dialog.repeat.text() == dialog.key.text()
    clipboard.clear()
    dialog.close()
    print("PIV yönetim anahtarı gösterme ve güvenli kopyalama: OK")


def check_oath_snapshot_touch() -> None:
    from yubikit.oath import OATH_TYPE, Credential

    from yubiui.ui.pages.oath import _snapshot

    credential = Credential(
        device_id="test",
        id=b"touch",
        issuer="yubiUI Test",
        name="geçici",
        oath_type=OATH_TYPE.TOTP,
        period=30,
        touch_required=True,
    )

    class FakeOath:
        device_id = "test"
        has_key = False
        locked = False

        def calculate_all(self):
            return {credential: None}

        def list_credentials(self):
            raise AssertionError("touch metadata için calculate_all kullanılmalı")

    state = _snapshot(FakeOath())
    assert state["credentials"][0]["touch"] is True
    assert state["credentials"][0]["code"] == ""
    print("OATH calculate_all dokunma metadata'sı: OK")


def check_oath_calculate_ui() -> None:
    import threading
    from unittest.mock import patch

    from PySide6.QtCore import Qt, QTimer
    from PySide6.QtGui import QGuiApplication
    from yubikit.oath import Code

    from yubiui.core.monitor import ConnectedDevice
    from yubiui.ui.pages.oath import OathPage

    app = QApplication.instance()
    page = OathPage()
    page._connected = ConnectedDevice("test", "Test")
    credential = {
        "id": b"touch",
        "issuer": "yubiUI Test",
        "name": "geçici",
        "type": "TOTP",
        "period": 30,
        "touch": True,
        "code": "",
        "valid_to": 0,
    }
    page._show(
        {
            "device_id": "test",
            "has_key": False,
            "locked": False,
            "credentials": [credential],
        }
    )
    release = threading.Event()

    class FakeOath:
        def calculate_code(self, hardware_credential):
            assert hardware_credential.touch_required is True
            release.wait(2)
            now = int(time.time())
            return Code("12345678", now - 10, now + 20)

    timeout = QTimer()
    timeout.setSingleShot(True)
    timeout.timeout.connect(app.quit)
    with (
        patch("yubiui.ui.pages.base.with_device", lambda _fp, fn: fn(object())),
        patch(
            "yubiui.ui.pages.oath._authorized",
            lambda _device, _key, fn: fn(FakeOath()),
        ),
    ):
        page.stateChanged.connect(app.quit)
        page._calculate(credential)
        assert page.calculate_btn.text() == "Dokunun…"
        assert QGuiApplication.overrideCursor() is None
        deadline = time.monotonic() + 1.5
        while page.touch_feedback.popup is None and time.monotonic() < deadline:
            app.processEvents()
            time.sleep(0.01)
        popup = page.touch_feedback.popup
        assert popup and popup.isVisible()
        assert popup.art.pulse.state() == popup.art.pulse.State.Running
        assert credential["name"] not in popup.detail.text()
        assert popup.testAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        popup.dismiss.click()
        assert (
            not popup.isVisible()
            and popup.art.pulse.state() == popup.art.pulse.State.Stopped
        )
        release.set()
        timeout.start(3000)
        app.exec()
    timeout.stop()
    assert page.touch_feedback.popup is None
    # Late worker notifications must not reopen a prompt after removal.
    previous = page.touch_feedback.generation
    page.touch_feedback.changed.emit(previous, "oath")
    page.touch_feedback.stop()
    app.processEvents()
    assert not page.touch_feedback.delay.isActive()
    assert page.table.item(0, 2).text() == "12345678"
    assert page.calculate_btn.text() == "Kod üret"
    assert page.calculate_btn.isEnabled()
    assert page.status.text() == "Kod üretildi."
    page._timer.stop()
    page.close()
    print("OATH dokunma mesajı ve imleçsiz bekleme: OK")


def check_oath_copy_validity() -> None:
    from unittest.mock import patch

    from PySide6.QtCore import Qt

    from yubiui.ui.pages.oath import OathPage

    page = OathPage()
    page._connected = ConnectedDevice("test", "Test")
    credential = {
        "id": b"expired",
        "issuer": "",
        "name": "test",
        "type": "TOTP",
        "period": 30,
        "touch": False,
        "code": "123456",
        "valid_to": int(time.time()) - 1,
    }
    page._show(
        {
            "device_id": "test",
            "has_key": False,
            "locked": False,
            "credentials": [credential],
        }
    )
    expired = page.table.item(0, 0).data(Qt.ItemDataRole.UserRole)
    expired["code"] = "123456"
    expired["valid_to"] = int(time.time()) - 1
    page.table.setCurrentCell(0, 0)
    with (
        patch("yubiui.ui.pages.oath.error_box") as error,
        patch("yubiui.ui.pages.oath.copy_one_time_code") as copy,
    ):
        page.copy_code()
        error.assert_called_once()
        copy.assert_not_called()

    hotp = {
        "id": b"hotp",
        "issuer": "",
        "name": "test",
        "type": "HOTP",
        "period": 30,
        "touch": False,
        "code": "123456",
        "valid_to": 0,
    }
    page._show(
        {
            "device_id": "test",
            "has_key": False,
            "locked": False,
            "credentials": [hotp],
        }
    )
    page.table.setCurrentCell(0, 0)
    with (
        patch("yubiui.ui.pages.oath.error_box") as error,
        patch("yubiui.ui.pages.oath.copy_one_time_code", return_value=30) as copy,
    ):
        page.copy_code()
        error.assert_not_called()
        copy.assert_called_once_with("123456", 0)
    page._timer.stop()
    page.close()
    print("OATH süresi dolmuş TOTP ve HOTP kopyalama kontrolü: OK")


def check_run_op_dialog_lifecycle() -> None:
    import threading
    from unittest.mock import patch

    from PySide6.QtCore import QTimer
    from PySide6.QtGui import QGuiApplication
    from PySide6.QtWidgets import QDialog, QPushButton

    from yubiui.core.monitor import ConnectedDevice
    from yubiui.ui.pages.oath import OathPage

    app = QApplication.instance()
    page = OathPage()
    page._connected = ConnectedDevice("test", "Test")
    dialog = QDialog(page)
    QPushButton("Tamam", dialog)
    release = threading.Event()
    results = []

    def operation(_device):
        release.wait(2)
        return "ok"

    timeout = QTimer()
    timeout.setSingleShot(True)
    timeout.timeout.connect(app.quit)
    with patch("yubiui.ui.pages.base.with_device", lambda _fp, fn: fn(object())):
        page.run_op(operation, results.append)
        dialog.deleteLater()
        app.processEvents()
        release.set()
        timeout.start(3000)
        app.exec()
    timeout.stop()
    assert results == ["ok"], "silinen diyalog düğmesi worker sonucunu bozdu"
    assert not page.is_busy
    assert QGuiApplication.overrideCursor() is None, "bekleme imleci geri alınmadı"
    page._timer.stop()
    page.close()
    print("silinen diyalog düğmeleri ve worker yaşam döngüsü: OK")


def check_write_state_guards() -> None:
    from unittest.mock import patch

    from yubikit.yubiotp import SLOT

    from yubiui.core.monitor import ConnectedDevice
    from yubiui.ui.pages.advanced import AdvancedPage
    from yubiui.ui.pages.otp import OtpPage
    from yubiui.ui.pages.piv import PivPage

    device = ConnectedDevice("device-b", "YubiKey B")
    otp = OtpPage()
    otp._configured = [False, False]
    otp.set_device(device)
    assert otp._configured is None
    with (
        patch.object(otp, "run_op") as run_op,
        patch("yubiui.ui.pages.otp.error_box") as error,
    ):
        otp._program(SLOT.ONE, 0, object(), "test")
        run_op.assert_not_called()
        error.assert_called_once()
    otp.close()

    advanced = AdvancedPage()
    advanced._management = {"version": "old"}
    advanced.set_device(device)
    assert advanced._management is None
    assert not advanced.fido_group.isEnabled()
    advanced.close()

    piv = PivPage()
    piv._certificates_ready = True
    piv.table.setRowCount(1)
    piv.set_device(device)
    assert not piv._certificates_ready
    assert piv.table.rowCount() == 0
    with (
        patch.object(piv, "run_op") as run_op,
        patch("yubiui.ui.pages.piv.error_box") as error,
    ):
        piv.clear_slot()
        run_op.assert_not_called()
        error.assert_called_once()
    piv.close()
    print("cihaz değişimi ve bayat yazma durumu korumaları: OK")


def check_otp_backup_dialog() -> None:
    from yubiui.ui.pages.otp import OtpBackupDialog

    private_id = "00" * 6
    aes_key = "11" * 16
    dialog = OtpBackupDialog(None, "cccccccccccc", private_id, aes_key)
    assert not dialog.write_button.isEnabled()
    dialog.saved.setChecked(True)
    assert dialog.write_button.isEnabled()
    dialog._copy_backup()
    clipboard = QApplication.instance().clipboard()
    assert private_id in clipboard.text()
    assert aes_key in clipboard.text()
    dialog.saved.setChecked(False)
    assert not dialog.write_button.isEnabled()
    clipboard.clear()
    dialog.close()
    print("Yubico OTP yedekleme ve yazma onayı: OK")


def check_piv_error_handling() -> None:
    from unittest.mock import patch

    from yubikit.core.smartcard import SW, ApduError
    from yubikit.piv import SLOT

    from yubiui.ui.pages.piv import PivPage, _delete_slot, _slot_is_empty

    class EmptySession:
        def get_slot_metadata(self, _slot):
            raise ApduError(b"", SW.REFERENCE_DATA_NOT_FOUND)

        def get_certificate(self, _slot):
            raise ApduError(b"", SW.FILE_NOT_FOUND)

    assert _slot_is_empty(EmptySession(), SLOT.AUTHENTICATION)
    for metadata_sw in (SW.FILE_NOT_FOUND, SW.REFERENCE_DATA_NOT_FOUND):
        for certificate_sw in (SW.FILE_NOT_FOUND, SW.REFERENCE_DATA_NOT_FOUND):

            class BothMissing:
                def get_slot_metadata(self, _slot):
                    raise ApduError(b"", metadata_sw)

                def get_certificate(self, _slot):
                    raise ApduError(b"", certificate_sw)

            assert _slot_is_empty(BothMissing(), SLOT.AUTHENTICATION)

    class KeyOnlySession:
        def get_slot_metadata(self, _slot):
            return object()

    assert not _slot_is_empty(KeyOnlySession(), SLOT.AUTHENTICATION)

    class FailingSession:
        generate_called = False

        def get_slot_metadata(self, _slot):
            raise RuntimeError("simulated metadata failure")

        def generate_key(self, *_args):
            self.generate_called = True

    session = FailingSession()
    values = {
        "slot": SLOT.AUTHENTICATION,
        "key_type": None,
        "pin_policy": None,
        "touch_policy": None,
    }
    with patch(
        "yubiui.ui.pages.piv._authenticated_op",
        lambda _device, _key, work: work(session),
    ):
        try:
            PivPage._generate_and_certify(None, None, b"", values, "test")
            raise AssertionError("metadata hatasında anahtar üretimi durmadı")
        except RuntimeError as exc:
            assert "doğrulanamadı" in str(exc)
    assert not session.generate_called

    class CertificateOnlySession(EmptySession):
        generate_called = False

        def get_certificate(self, _slot):
            return object()

        def generate_key(self, *_args):
            self.generate_called = True

    certificate_only = CertificateOnlySession()
    assert not _slot_is_empty(certificate_only, SLOT.AUTHENTICATION)
    with patch(
        "yubiui.ui.pages.piv._authenticated_op",
        lambda _device, _key, work: work(certificate_only),
    ):
        try:
            PivPage._generate_and_certify(None, None, b"", values, "test")
            raise AssertionError("sertifika-only slot boş kabul edildi")
        except RuntimeError as exc:
            assert "slot dolu" in str(exc)
    assert not certificate_only.generate_called

    class UnreadableCertificateSession(EmptySession):
        def get_certificate(self, _slot):
            raise RuntimeError("simulated certificate failure")

    try:
        _slot_is_empty(UnreadableCertificateSession(), SLOT.AUTHENTICATION)
        raise AssertionError("sertifika okuma hatası boş slot kabul edildi")
    except RuntimeError as exc:
        assert "doğrulanamadı" in str(exc)

    class UnknownMetadataError(EmptySession):
        def get_slot_metadata(self, _slot):
            raise ApduError(b"", 0x6982)

    class UnknownCertificateError(EmptySession):
        def get_certificate(self, _slot):
            raise ApduError(b"", 0x6982)

    for failing in (UnknownMetadataError(), UnknownCertificateError()):
        try:
            _slot_is_empty(failing, SLOT.AUTHENTICATION)
            raise AssertionError("bilinmeyen APDU hatası boş slot kabul edildi")
        except RuntimeError as exc:
            assert "doğrulanamadı" in str(exc)

    class PartialDeleteSession:
        def delete_certificate(self, _slot):
            raise RuntimeError("simulated delete failure")

        def delete_key(self, _slot):
            return None

    try:
        _delete_slot(PartialDeleteSession(), SLOT.AUTHENTICATION, "9A")
        raise AssertionError("kısmi silme başarı olarak raporlandı")
    except RuntimeError as exc:
        assert "sertifika silinemedi" in str(exc)
        assert "Yalnızca anahtar silindi" in str(exc)
    print("PIV doluluk ve kısmi silme hata korumaları: OK")


def check_piv_generation_rollback() -> None:
    from unittest.mock import patch

    from yubikit.core.smartcard import SW, ApduError
    from yubikit.piv import SLOT

    from yubiui.ui.pages.piv import PivPage

    class FakePiv:
        def __init__(self, fail_cleanup=False):
            self.has_key = False
            self.has_certificate = False
            self.fail_cleanup = fail_cleanup

        def get_slot_metadata(self, _slot):
            if not self.has_key:
                raise ApduError(b"", SW.REFERENCE_DATA_NOT_FOUND)
            return object()

        def get_certificate(self, _slot):
            if not self.has_certificate:
                raise ApduError(b"", SW.FILE_NOT_FOUND)
            return object()

        def generate_key(self, *_args):
            self.has_key = True
            return object()

        def put_certificate(self, *_args, **_kwargs):
            self.has_certificate = True
            raise RuntimeError("simulated certificate write failure")

        def delete_certificate(self, _slot):
            if not self.has_certificate:
                raise ApduError(b"", SW.FILE_NOT_FOUND)
            self.has_certificate = False

        def delete_key(self, _slot):
            if self.fail_cleanup:
                raise RuntimeError("simulated cleanup failure")
            if not self.has_key:
                raise ApduError(b"", SW.REFERENCE_DATA_NOT_FOUND)
            self.has_key = False

    values = {
        "slot": SLOT.AUTHENTICATION,
        "key_type": None,
        "pin_policy": None,
        "touch_policy": None,
        "days": 30,
    }
    for put_failure in (False, True):
        session = FakePiv()
        certificate_result = object() if put_failure else None
        with (
            patch(
                "yubiui.ui.pages.piv._authenticated_op",
                lambda _device, _key, work: work(session),
            ),
            patch(
                "yubiui.ui.pages.piv.generate_self_signed_certificate",
                return_value=certificate_result,
                side_effect=None
                if put_failure
                else RuntimeError("simulated signing failure"),
            ),
        ):
            try:
                PivPage._generate_and_certify(None, None, b"", values, "test")
                raise AssertionError("sertifika hatası başarı olarak döndü")
            except RuntimeError as exc:
                assert "temizlendi" in str(exc)
        assert not session.has_key and not session.has_certificate

    session = FakePiv(fail_cleanup=True)
    with (
        patch(
            "yubiui.ui.pages.piv._authenticated_op",
            lambda _device, _key, work: work(session),
        ),
        patch(
            "yubiui.ui.pages.piv.generate_self_signed_certificate",
            side_effect=RuntimeError("simulated signing failure"),
        ),
    ):
        try:
            PivPage._generate_and_certify(None, None, b"", values, "test")
            raise AssertionError("temizlik hatası kullanıcıya bildirilmedi")
        except RuntimeError as exc:
            assert "otomatik temizlik de başarısız" in str(exc)
    assert session.has_key, "başarısız temizlik testi yanlış durum raporluyor"
    print("PIV yarım üretim geri alma ve temizlik hatası: OK")


def check_run_op_preserves_disabled_buttons() -> None:
    from unittest.mock import patch

    from PySide6.QtWidgets import QPushButton

    from yubiui.core.monitor import ConnectedDevice
    from yubiui.ui.pages.base import BasePage

    class Page(BasePage):
        def build_ui(self, layout):
            self.button = QPushButton("Kapalı")
            self.button.setEnabled(False)
            layout.addWidget(self.button)

    page = Page()
    page._connected = ConnectedDevice("test", "Test")
    with patch("yubiui.ui.pages.base.run_task", lambda _fn, ok, _fail: ok(None)):
        page.run_op(lambda _device: None, lambda _result: None)
    assert not page.button.isEnabled()

    callbacks = {}
    results = []
    page._connected = ConnectedDevice("device-a", "YubiKey A")
    with patch(
        "yubiui.ui.pages.base.run_task",
        lambda _fn, ok, fail: callbacks.update(ok=ok, fail=fail),
    ):
        page.run_op(lambda _device: "eski", results.append)
    with patch.object(page, "refresh") as refresh:
        page.set_device(ConnectedDevice("device-b", "YubiKey B"))
        callbacks["ok"]("eski sonuç")
        refresh.assert_called_once()
    assert results == []
    page.close()
    print("buton durumu ve eski işlem sonrası güncel cihaz yenilemesi: OK")


def check_ssh_pin_transport() -> None:
    from unittest.mock import patch

    from yubiui.core.ssh import generate_fido_ssh_key

    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / ".ssh" / "id_test"
        values = {
            "key_type": "ed25519-sk",
            "path": str(path),
            "comment": "test",
            "application": "yubiui",
            "resident": False,
            "verify_required": False,
        }
        device = SimpleNamespace(fingerprint="expected")
        script = (
            'test -z "$YUBIUI_FIDO_PIN" && '
            'test "$("$SSH_ASKPASS")" = "test-pin" && '
            'printf "ssh-ed25519 AAA test\\n" > "$1.pub" && '
            'printf "test-hardware-reference\\n" > "$1"'
        )

        def fake_command(_key_type, target, *_args):
            return ["/bin/sh", "-c", script, "sh", str(target)]

        with (
            patch("yubiui.core.ssh.list_all_devices", return_value=[device]),
            patch("yubiui.core.ssh.build_sk_command", side_effect=fake_command),
        ):
            result = generate_fido_ssh_key(device, values, "test-pin")
        assert result["public_key"] == "ssh-ed25519 AAA test"
        assert path.read_text(encoding="utf-8").strip() == "test-hardware-reference"
        assert path.parent.stat().st_mode & 0o777 == 0o700
        assert path.stat().st_mode & 0o777 == 0o600
    print("SSH PIN FD aktarımı ve .ssh izinleri: OK")


def check_ssh_fd_error_cleanup() -> None:
    from unittest.mock import patch

    from yubiui.core.ssh import generate_fido_ssh_key

    device = SimpleNamespace(fingerprint="expected")
    read_fd, write_fd = os.pipe()
    with tempfile.TemporaryDirectory() as directory:
        values = {
            "key_type": "ed25519-sk",
            "path": str(Path(directory) / "id_test"),
            "comment": "test",
            "application": "yubiui",
            "resident": False,
            "verify_required": False,
        }
        with (
            patch("yubiui.core.ssh.list_all_devices", return_value=[device]),
            patch("yubiui.core.ssh.os.pipe", return_value=(read_fd, write_fd)),
            patch(
                "yubiui.core.ssh.os.write", side_effect=OSError("test write failure")
            ),
            patch("yubiui.core.ssh.subprocess.run") as run,
        ):
            try:
                generate_fido_ssh_key(device, values, "test-pin")
                raise AssertionError("PIN FD yazma hatası yok sayıldı")
            except OSError:
                pass
            run.assert_not_called()
    open_fds = []
    for fd in (read_fd, write_fd):
        try:
            os.fstat(fd)
        except OSError:
            continue
        open_fds.append(fd)
        os.close(fd)
    assert not open_fds, "PIN FD yazma hatasında dosya tanıtıcıları kapanmadı"
    print("SSH PIN FD hata temizliği: OK")


def check_ssh_device_and_publish_guards() -> None:
    from unittest.mock import patch

    from yubiui.core.ssh import generate_fido_ssh_key

    device = SimpleNamespace(fingerprint="expected")
    other = SimpleNamespace(fingerprint="other")
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / ".ssh" / "id_test"
        values = {
            "key_type": "ed25519-sk",
            "path": str(path),
            "comment": "test",
            "application": "yubiui",
            "resident": False,
            "verify_required": False,
        }
        with (
            patch("yubiui.core.ssh.list_all_devices", return_value=[other]),
            patch("yubiui.core.ssh.subprocess.run") as run,
        ):
            try:
                generate_fido_ssh_key(device, values, "test-pin")
                raise AssertionError("yanlış cihazla SSH üretimi başlatıldı")
            except RuntimeError as exc:
                assert "cihaz değişti" in str(exc)
            run.assert_not_called()
        assert not path.parent.exists(), "cihaz doğrulanmadan hedef dizin oluşturuldu"

        connected = [device]

        def change_device(command, **_kwargs):
            target = Path(command[command.index("-f") + 1])
            target.write_text("test-reference", encoding="utf-8")
            Path(str(target) + ".pub").write_text(
                "ssh-ed25519 AAA test\n", encoding="utf-8"
            )
            connected[0] = other
            return SimpleNamespace(returncode=0, stdout="")

        with (
            patch("yubiui.core.ssh.list_all_devices", side_effect=lambda: connected),
            patch("yubiui.core.ssh.subprocess.run", side_effect=change_device),
        ):
            try:
                generate_fido_ssh_key(device, values, "test-pin")
                raise AssertionError("komut sırasındaki cihaz değişimi kabul edildi")
            except RuntimeError as exc:
                assert "cihaz değişti" in str(exc)
        assert not path.exists() and not Path(str(path) + ".pub").exists()
        assert not list(path.parent.glob(".yubiui-ssh-*")), (
            "geçici anahtar dizini kaldı"
        )

        connected[0] = device

        def create_destination_race(command, **kwargs):
            change_device(command, **kwargs)
            connected[0] = device
            path.write_text("kullanıcıya ait dosya", encoding="utf-8")
            return SimpleNamespace(returncode=0, stdout="")

        with (
            patch("yubiui.core.ssh.list_all_devices", side_effect=lambda: connected),
            patch(
                "yubiui.core.ssh.subprocess.run", side_effect=create_destination_race
            ),
        ):
            try:
                generate_fido_ssh_key(device, values, "test-pin")
                raise AssertionError("yarışta oluşturulan kullanıcı dosyası ezildi")
            except RuntimeError as exc:
                assert "üzerine yazılmadı" in str(exc)
        assert path.read_text(encoding="utf-8") == "kullanıcıya ait dosya"
        assert not Path(str(path) + ".pub").exists()

        cleanup_path = path.with_name("id_cleanup")
        cleanup_public = Path(str(cleanup_path) + ".pub")
        cleanup_values = {**values, "path": str(cleanup_path)}

        def create_cleanup_failure(command, **_kwargs):
            target = Path(command[command.index("-f") + 1])
            target.write_text("test-reference", encoding="utf-8")
            Path(str(target) + ".pub").write_text(
                "ssh-ed25519 AAA test\n", encoding="utf-8"
            )
            cleanup_path.write_text("kullanıcıya ait dosya", encoding="utf-8")
            return SimpleNamespace(returncode=0, stdout="")

        original_link = os.link
        original_unlink = Path.unlink

        def fail_private_link(source, destination):
            if Path(destination) == cleanup_path:
                raise OSError("simulated private publish failure")
            return original_link(source, destination)

        def fail_public_unlink(file, *args, **kwargs):
            if file == cleanup_public:
                raise OSError("simulated cleanup failure")
            return original_unlink(file, *args, **kwargs)

        with (
            patch("yubiui.core.ssh.list_all_devices", return_value=[device]),
            patch("yubiui.core.ssh.subprocess.run", side_effect=create_cleanup_failure),
            patch("yubiui.core.ssh.os.link", side_effect=fail_private_link),
            patch.object(Path, "unlink", fail_public_unlink),
        ):
            try:
                generate_fido_ssh_key(device, cleanup_values, "test-pin")
                raise AssertionError("yayınlama hatası yok sayıldı")
            except RuntimeError as exc:
                assert "temizlenemedi" in str(exc)
            assert cleanup_public.exists(), "temizlik hatası kullanıcıya bildirilmeli"
            assert cleanup_path.read_text(encoding="utf-8") == "kullanıcıya ait dosya"
    print("SSH cihaz eşleşmesi ve güvenli dosya yayınlama: OK")


def check_quick_totp_palette() -> None:
    from PySide6.QtWidgets import QDialog

    from yubiui.core.clipboard import clear_pending
    from yubiui.core.monitor import ConnectedDevice
    from yubiui.ui.pages.oath import OathPage
    from yubiui.ui.quick_totp import CREDENTIAL_ROLE, QuickTotpDialog

    oath = OathPage()
    oath._connected = ConnectedDevice("test", "Test")
    favorite = {
        "id": b"favorite",
        "issuer": "Favori",
        "name": "Hesap",
        "type": "TOTP",
        "period": 30,
        "touch": False,
        "code": "123456",
        "valid_to": int(time.time()) + 60,
    }
    other = {
        "id": b"other",
        "issuer": "Diğer",
        "name": "Hesap",
        "type": "TOTP",
        "period": 30,
        "touch": False,
        "code": "654321",
        "valid_to": int(time.time()) + 60,
    }
    oath._favorites = {oath._credential_id(favorite)}
    oath._show(
        {
            "device_id": "test",
            "has_key": False,
            "locked": False,
            "credentials": [other, favorite],
        }
    )
    dialog = QuickTotpDialog(None, oath)
    assert dialog.list.count() == 2
    assert dialog.list.item(0).data(CREDENTIAL_ROLE)["id"] == b"favorite"
    dialog.search.setText("Diğer")
    assert dialog.list.currentItem().data(CREDENTIAL_ROLE)["id"] == b"other"
    dialog._copy_selected()
    assert QApplication.instance().clipboard().text() == "654321"
    assert dialog.result() == QDialog.DialogCode.Accepted
    dialog._timer.stop()
    oath._timer.stop()
    clear_pending()
    dialog.close()
    oath.close()
    print("hızlı TOTP paleti, favori, arama ve kopyalama: OK")


def check_key_switcher(window, first, second) -> None:
    from unittest.mock import patch

    monitor = window.monitor
    changes = []
    monitor.changed.connect(changes.append)
    switcher = window.key_switcher
    monitor._on_result((first,))
    assert switcher.isHidden()
    monitor._on_result((second, first))
    assert not switcher.isHidden() and switcher.currentRow() == 0
    assert "0002" in switcher.item(1).text()
    assert "••0001" in window.device_status.text()
    assert "••0001" in window.menu_bar.status_action.text()
    assert window.alias_action.isEnabled()
    with (
        patch("yubiui.ui.main_window.QInputDialog.exec", return_value=1),
        patch(
            "yubiui.ui.main_window.QInputDialog.textValue", return_value="  Günlük  "
        ),
    ):
        window.alias_action.trigger()
    assert switcher.item(0).text() == "Günlük  ••0001"
    assert "Günlük" in window.device_status.text()
    assert "Günlük" in window.menu_bar.status_action.text()
    assert window._settings.allKeys() == [f"aliases/{first.fingerprint}"]
    window.pages[0].serial_v.setText("10000001")
    switcher.setCurrentRow(1)
    assert window.pages[0].serial_v.text() == "—"
    assert "••0002" in window.device_status.text()
    assert "••0002" in window.menu_bar.status_action.text()
    assert "Günlük" not in window.device_status.text()
    assert all(page._connected == second for page in window.pages)
    monitor._on_result((second, first))
    assert monitor.device == second and switcher.currentRow() == 1
    monitor._on_result((first,))
    assert switcher.isHidden() and monitor.device == first
    assert "Günlük" in window.device_status.text()
    with (
        patch("yubiui.ui.main_window.QInputDialog.exec", return_value=1),
        patch("yubiui.ui.main_window.QInputDialog.textValue", return_value=" "),
    ):
        window.pages[0].alias_button.click()
    assert not window._settings.allKeys()
    assert "Günlük" not in window.menu_bar.status_action.text()
    monitor.select(second.fingerprint)
    monitor._on_result(())
    assert changes == [first, second, first, None]
    assert not window.alias_action.isEnabled()

    from PySide6.QtCore import Qt
    from PySide6.QtGui import QTextDocument

    anonymous = ConnectedDevice("path:test", "Same Model")
    monitor._on_result((first, anonymous))
    with (
        patch("yubiui.ui.main_window.QInputDialog.exec", return_value=1),
        patch("yubiui.ui.main_window.QInputDialog.textValue", return_value="R&D <A>"),
    ):
        switcher.itemDoubleClicked.emit(switcher.item(0))
    tooltip = QTextDocument()
    tooltip.setHtml(switcher.item(0).toolTip())
    assert tooltip.toPlainText().startswith("R&D <A>")
    switcher.setCurrentRow(1)
    assert "#2" in window.menu_bar.status_action.text()
    assert not window.alias_action.isEnabled()
    with patch("yubiui.ui.main_window.info_box") as message:
        switcher.itemDoubleClicked.emit(switcher.item(1))
        message.assert_called_once()
        assert "Seri numarası" in message.call_args.args[2]

    monitor._on_result((first,))
    assert "••" not in window.menu_bar.status_action.text()

    def connect_duplicate_during_edit() -> int:
        monitor._on_result((first, first))
        return 1

    with (
        patch(
            "yubiui.ui.main_window.QInputDialog.exec",
            side_effect=connect_duplicate_during_edit,
        ),
        patch("yubiui.ui.main_window.QInputDialog.textValue", return_value="Conflict"),
    ):
        window.edit_alias()
    assert monitor.device is None and not window.alias_action.isEnabled()
    assert "çakışıyor" in window.menu_bar.status_action.text()
    assert "yalnızca birini" in window.dashboard.placeholder.text()
    for index in range(2):
        assert not switcher.item(index).flags() & Qt.ItemFlag.ItemIsEnabled
        assert "R&D" not in switcher.item(index).text()
    monitor._on_result((first, first, second))
    monitor.select(first.fingerprint)
    assert monitor.device == second and switcher.currentRow() == 2
    monitor._on_result((first, second))
    assert monitor.device == second
    switcher.setCurrentRow(0)
    assert monitor.device == first and "R&D" in switcher.item(0).text()
    monitor._on_result((anonymous, anonymous))
    assert monitor.device is None
    monitor._on_result(())
    assert window.dashboard.placeholder.text() == window.dashboard.disconnected_text
    assert "çakışıyor" not in window.device_status.text()


def check_switcher_operations(window, first, second) -> None:
    from unittest.mock import Mock, patch

    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest

    monitor = window.monitor
    switcher = window.key_switcher
    page = window.dashboard
    duplicate = ConnectedDevice("path:duplicate", "Same Model")
    newer = ConnectedDevice("newer", "New Key", "1234")
    monitor._on_result((first, duplicate, duplicate, second))
    monitor._on_result((newer, second, duplicate, duplicate))
    assert monitor.devices == (duplicate, duplicate, second, newer)
    assert monitor.device == second
    monitor._on_result(())
    page.history = HistoryStore(window._settings)
    with (
        patch.object(page, "refresh"),
        patch("yubiui.ui.pages.base.run_task") as worker,
        patch("yubiui.ui.pages.base.error_box") as error,
        patch("yubiui.ui.pages.base.info_box") as info,
    ):
        monitor._on_result((first, second))
        window.show()
        QApplication.processEvents()
        monitor.select(second.fingerprint)
        assert switcher.selectedItems() == [switcher.item(1)]
        QTest.mouseClick(
            switcher.viewport(),
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.ControlModifier,
            switcher.visualItemRect(switcher.item(1)).center(),
        )
        assert switcher.selectedItems() == [switcher.item(1)]
        assert monitor.device == second

        stale_result = Mock()
        page.run_op(lambda _: None, stale_result, history_action="Test A")
        assert not switcher.isEnabled()
        QTest.mouseClick(
            switcher.viewport(),
            Qt.MouseButton.LeftButton,
            pos=switcher.visualItemRect(switcher.item(0)).center(),
        )
        assert monitor.device == second
        monitor._on_result((first,))
        worker.call_args.args[2]("test error")
        error.assert_called_once()
        assert "Test A" in error.call_args.args[2]
        assert page.history.events()[-1]["status"] == "failure"
        assert switcher.isEnabled()

        page.run_op(lambda _: None, stale_result, history_action="Test B")
        monitor._on_result(())
        monitor._on_result((first, second))
        worker.call_args.args[1]("old data")
        stale_result.assert_not_called()
        info.assert_called_once()
        assert "Test B" in info.call_args.args[2]
        assert [e["status"] for e in page.history.events()] == ["failure", "success"]
        assert switcher.isEnabled()
        monitor._on_result(())
        window.hide()


def check_discovery_retry() -> None:
    from unittest.mock import Mock, patch

    from yubiui.core.ops import device_fingerprint, with_device

    selected = SimpleNamespace(info=SimpleNamespace(serial=1))
    other = SimpleNamespace(info=SimpleNamespace(serial=2))
    fingerprint = device_fingerprint(selected)
    for message in ("Command rejected: No data", "Bad response: Incomplete transfer"):
        error = RuntimeError(f"Management error: Connection error: {message}")
        with (
            patch("yubiui.core.ops.list_all_devices") as scan,
            patch("yubiui.core.ops.time.sleep"),
        ):
            operation = Mock()
            scan.side_effect = [error, [other, selected]]
            with_device(fingerprint, operation)
            operation.assert_called_once_with(selected)
            for results in (
                [error, [other]],
                [error, error],
                [RuntimeError("unrelated")],
            ):
                scan.reset_mock()
                operation.reset_mock()
                scan.side_effect = results
                try:
                    with_device(fingerprint, operation)
                except RuntimeError:
                    pass
                else:
                    raise AssertionError("Discovery should have failed")
                assert scan.call_count == len(results)
                operation.assert_not_called()
            scan.reset_mock()
            scan.side_effect = [[selected]]
            operation.side_effect = error
            try:
                with_device(fingerprint, operation)
            except RuntimeError as exc:
                assert exc is error
            else:
                raise AssertionError("Operation error was swallowed")
            operation.assert_called_once_with(selected)
            scan.assert_called_once()


def check_device_identity() -> None:
    from unittest.mock import patch

    from yubiui.core.monitor import _poll_devices
    from yubiui.core.ops import device_fingerprint, with_device
    from yubiui.core.ssh import _require_selected_device

    source = SimpleNamespace(
        fingerprint="Yubico YubiKey OTP FIDO CCID",
        info=SimpleNamespace(serial=10000001),
        name="Same Model",
    )
    target = SimpleNamespace(
        fingerprint="Yubico YubiKey OTP FIDO CCID",
        info=SimpleNamespace(serial=10000002),
        name="Same Model",
    )
    source_id = device_fingerprint(source)
    target_id = device_fingerprint(target)
    assert source_id != target_id
    assert "10000001" not in source_id and "10000002" not in target_id
    with patch("yubiui.core.ops.list_all_devices", return_value=[source, target]):
        assert with_device(source_id, lambda device: device) is source
        assert with_device(target_id, lambda device: device) is target
    with patch("yubiui.core.monitor.list_all_devices", return_value=[source, target]):
        first, second = _poll_devices()
        assert (first.fingerprint, second.fingerprint) == (source_id, target_id)
        assert (first.suffix, second.suffix) == ("0001", "0002")

    similar = SimpleNamespace(info=SimpleNamespace(serial=10010001), name=source.name)
    with patch("yubiui.core.monitor.list_all_devices", return_value=[source, similar]):
        assert [d.suffix for d in _poll_devices()] == ["00001", "10001"]

    with patch("yubiui.core.monitor.DeviceMonitor.start"):
        window = MainWindow()
    with tempfile.TemporaryDirectory() as directory:
        window._settings = QSettings(
            str(Path(directory) / "aliases.ini"), QSettings.Format.IniFormat
        )
        check_key_switcher(window, first, second)
        check_switcher_operations(window, first, second)
    window.deleteLater()
    with patch("yubiui.core.ssh.list_all_devices", return_value=[target]):
        _require_selected_device(target_id)
    with patch("yubiui.core.ssh.list_all_devices", return_value=[source]):
        try:
            _require_selected_device(target_id)
        except RuntimeError:
            pass
        else:
            raise AssertionError("SSH eski cihaz fingerprint'ini kabul etti")

    anonymous = [
        SimpleNamespace(fingerprint="same-path", info=SimpleNamespace(serial=None)),
        SimpleNamespace(fingerprint="same-path", info=SimpleNamespace(serial=None)),
    ]
    with patch("yubiui.core.ops.list_all_devices", return_value=anonymous):
        try:
            with_device("path:same-path", lambda _device: None)
        except RuntimeError:
            pass
        else:
            raise AssertionError("belirsiz cihaz kimliğiyle işlem kabul edildi")
    print("aynı reader adı, farklı seri kimliği ve belirsiz eşleşme reddi: OK")


def _recovery_profile(device_id: str, count: int = 1, locked: bool = False) -> dict:
    return {
        "device_id": device_id,
        "name": "Günlük Test" if device_id.startswith("source") else "Yedek Test",
        "firmware": "5.8.0",
        "capabilities": {"USB": ["OTP", "OATH", "PIV", "FIDO2"]},
        "oath_available": True,
        "oath_locked": locked,
        "oath_count": None if locked else count,
        "piv_available": True,
        "piv_slots": {
            "9A": "Anahtar + sertifika",
            "9C": "Yalnızca anahtar",
            "9D": "Yalnızca sertifika",
            "9E": "Boş",
        },
        "fido_available": True,
        "fido_pin_set": True,
    }


def check_recovery_profile() -> None:
    from contextlib import nullcontext
    from unittest.mock import patch

    from yubikit.core import TRANSPORT
    from yubikit.core.smartcard import SW, ApduError
    from yubikit.management import CAPABILITY
    from yubikit.piv import SLOT

    from yubiui.core.ops import device_fingerprint
    from yubiui.core.recovery import _slot_state, read_recovery_profile, recovery_plan

    class Session:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    class Management(Session):
        def read_device_info(self):
            return SimpleNamespace(
                version_name="5.8.0",
                config=SimpleNamespace(
                    enabled_capabilities={
                        TRANSPORT.USB: (
                            CAPABILITY.OTP
                            | CAPABILITY.OATH
                            | CAPABILITY.PIV
                            | CAPABILITY.FIDO2
                        )
                    }
                ),
            )

    class Oath(Session):
        locked = True

        def list_credentials(self):
            if self.locked:
                raise AssertionError("kilitli OATH hesapları okunmamalı")
            return [SimpleNamespace(name="private-account", id=b"private-id")]

    class Piv(Session):
        def get_slot_metadata(self, slot):
            if slot in (SLOT.AUTHENTICATION, SLOT.SIGNATURE):
                return object()
            raise ApduError(b"", SW.REFERENCE_DATA_NOT_FOUND)

        def get_certificate(self, slot):
            if slot in (SLOT.AUTHENTICATION, SLOT.KEY_MANAGEMENT):
                return object()
            raise ApduError(b"", SW.FILE_NOT_FOUND)

    class Ctap(Session):
        def get_info(self):
            return {"options": {"clientPin": True}}

    oath = Oath()
    device = SimpleNamespace(
        fingerprint="test-fingerprint",
        info=SimpleNamespace(serial=10000001),
        name="Test Key",
        open_connection=lambda _kind: nullcontext(object()),
    )
    with (
        patch("yubiui.core.recovery.ManagementSession", return_value=Management()),
        patch("yubiui.core.recovery.OathSession", return_value=oath),
        patch("yubiui.core.recovery.PivSession", return_value=Piv()),
        patch("yubiui.core.recovery.Ctap2Session", return_value=Ctap()),
    ):
        profile = read_recovery_profile(device)
        assert profile["device_id"] == device_fingerprint(device)
        assert profile["oath_locked"] is True
        assert profile["oath_count"] is None
        assert profile["fido_pin_set"] is True
        assert profile["piv_slots"] == {
            "9A": "Anahtar + sertifika",
            "9C": "Yalnızca anahtar",
            "9D": "Yalnızca sertifika",
            "9E": "Boş",
        }
        oath.locked = False
        unlocked = read_recovery_profile(device)
        assert unlocked["oath_count"] == 1
        assert "private-account" not in str(unlocked)
        assert "private-id" not in str(unlocked)
        json.dumps(unlocked)

    class UnknownPiv(Piv):
        def get_slot_metadata(self, _slot):
            raise ApduError(b"", 0x6982)

    try:
        _slot_state(UnknownPiv(), SLOT.AUTHENTICATION)
    except ApduError as exc:
        assert exc.sw == 0x6982
    else:
        raise AssertionError("bilinmeyen PIV hatası boş slot kabul edildi")

    source = _recovery_profile("source-fingerprint")
    target = _recovery_profile("target-fingerprint", count=2)
    plan = recovery_plan(source, target)
    assert "OATH hesap sayıları farklı" in plan
    assert "Günlük Test" in plan and "Yedek Test" in plan
    assert "source-fingerprint" not in plan and "target-fingerprint" not in plan
    try:
        recovery_plan(source, source)
    except ValueError:
        pass
    else:
        raise AssertionError("aynı fiziksel cihaz iki rolde kabul edildi")
    print("kurtarma profili, PIV doluluk türleri ve secret içermeyen plan: OK")


def check_recovery_wizard() -> None:
    import threading
    from unittest.mock import patch

    from PySide6.QtCore import QEventLoop, QObject, QTimer, Signal
    from PySide6.QtWidgets import QPushButton

    from yubiui.ui.recovery import RecoveryWizard

    class Monitor(QObject):
        changed = Signal(object)

        def __init__(self, device):
            super().__init__()
            self.device = device

        def set_device(self, device):
            self.device = device
            self.changed.emit(device)

    def wait_for(predicate) -> None:
        if predicate():
            return
        loop = QEventLoop()
        poll = QTimer()
        poll.setInterval(10)
        poll.timeout.connect(lambda: loop.quit() if predicate() else None)
        poll.start()
        QTimer.singleShot(3000, loop.quit)
        loop.exec()
        poll.stop()
        assert predicate(), "sihirbaz sonucu zamanında ulaşmadı"

    def fake_read(fingerprint, _operation):
        return _recovery_profile(
            fingerprint,
            count=2 if fingerprint.startswith("target") else 1,
        )

    monitor = Monitor(ConnectedDevice("source-fingerprint", "Günlük Test"))
    with patch("yubiui.ui.recovery.with_device", side_effect=fake_read):
        wizard = RecoveryWizard(None, monitor)
        assert wizard.wizardStyle() == wizard.WizardStyle.ClassicStyle
        assert wizard.testOption(wizard.WizardOption.NoCancelButtonOnLastPage)
        assert wizard.summary_page.text.objectName() == "recoveryPlan"
        wizard.show()
        wizard.capture("source")
        wait_for(lambda: "source" in wizard.profiles)
        wizard.next()
        QApplication.instance().processEvents()
        assert wizard.currentPage() is wizard.target_page
        with patch("yubiui.ui.recovery.error_box") as error:
            wizard.capture("target")
            wait_for(lambda: not wizard.busy)
            assert "target" not in wizard.profiles
            error.assert_called_once()
        monitor.set_device(ConnectedDevice("target-fingerprint", "Yedek Test"))
        wizard.capture("target")
        wait_for(lambda: "target" in wizard.profiles)
        wizard.next()
        QApplication.instance().processEvents()
        assert wizard.currentPage() is wizard.summary_page
        report = wizard.summary_page.text.toPlainText()
        assert "Günlük Test" in report and "Yedek Test" in report
        assert "source-fingerprint" not in report
        assert "target-fingerprint" not in report
        wizard.close()
        assert wizard.profiles == {}
        assert wizard._closing

    started = threading.Event()
    release = threading.Event()

    def stale_read(fingerprint, _operation):
        started.set()
        release.wait(2)
        return _recovery_profile(fingerprint)

    monitor.set_device(ConnectedDevice("source-fingerprint", "Günlük Test"))
    wizard = RecoveryWizard(None, monitor)
    with patch("yubiui.ui.recovery.with_device", side_effect=stale_read):
        try:
            wizard.capture("source")
            assert started.wait(2)
            monitor.set_device(ConnectedDevice("target-fingerprint", "Yedek Test"))
            with patch("yubiui.ui.recovery.error_box") as error:
                release.set()
                wait_for(lambda: not wizard.busy)
                assert "source" not in wizard.profiles
                error.assert_called_once()
        finally:
            release.set()
            wizard.close()

    window = MainWindow()
    try:
        button = window.pages[0].findChild(QPushButton, "recoveryWizardButton")
        assert button is not None
        with patch.object(window, "show_recovery_wizard") as open_wizard:
            button.click()
            open_wizard.assert_called_once()
    finally:
        window.shutdown()
    print("iki cihaz sihirbazı, aynı cihaz reddi ve bayat sonuç koruması: OK")


def check_clipboard_pending_cleanup() -> None:
    from yubiui.core.clipboard import _pending, clear_pending, copy_sensitive

    clipboard = QApplication.instance().clipboard()
    original = clipboard.text()
    copy_sensitive("test-sensitive", 30)
    copy_sensitive("test-sensitive", 30)
    clear_pending()
    assert clipboard.text() == ""
    assert not _pending, "tekrarlanan kopyaların tüm kayıtları temizlenmeli"
    copy_sensitive("test-sensitive", 30)
    clipboard.setText("sonraki kullanıcı içeriği")
    clear_pending()
    assert clipboard.text() == "sonraki kullanıcı içeriği"
    assert not _pending
    clipboard.setText(original)
    print("çıkışta hassas pano ve kullanıcı içeriği koruması: OK")


def check_history_store() -> None:
    with tempfile.TemporaryDirectory() as directory:
        settings = QSettings(
            os.path.join(directory, "history.ini"), QSettings.Format.IniFormat
        )
        store = HistoryStore(settings, limit=2)
        store.record("PIV", "PIV PIN değiştir", True)
        store.record("OATH", "OATH hesabı sil", False)
        store.record("FIDO2", "FIDO2 PIN ayarla", True)
        events = store.events()
        assert len(events) == 2
        assert events[0]["action"] == "OATH hesabı sil"
        assert events[0]["status"] == "failure"
        assert events[1]["status"] == "success"
        assert all(
            set(event) == {"timestamp", "page", "action", "status"} for event in events
        )
        store.clear()
        assert store.events() == []
    print("sınırlı ve secret içermeyen işlem geçmişi: OK")


def check_diagnostics() -> None:
    report = system_diagnostics()
    assert report["application"]["name"] == "yubiUI"
    assert report["application"]["pyside6"]
    assert report["device"] == {"connected": False}
    assert "serial" not in report["device"]
    json.dumps(report)
    print("kimlik bilgisiz çevrimdışı tanılama: OK")


def check_worker_shutdown() -> None:
    import threading
    from unittest.mock import patch

    from PySide6.QtCore import QEventLoop, QTimer

    from yubiui.core import worker

    app = QApplication.instance()
    started = threading.Event()
    release = threading.Event()

    def operation() -> None:
        started.set()
        release.wait(2)

    completed = []
    with patch.object(
        worker._pool,
        "waitForDone",
        side_effect=AssertionError("GUI thread'i cihaz işini beklememeli"),
    ):
        try:
            worker.run_task(operation)
            assert started.wait(2)
            worker.shutdown(timeout_ms=0, on_complete=completed.append)
            assert completed == [False]
            worker.shutdown(timeout_ms=2000, on_complete=completed.append)
            app.processEvents()
            assert completed == [False], "kapanış aktif işi beklememeli"
        finally:
            release.set()
        deadline = QTimer()
        deadline.setSingleShot(True)
        loop = QEventLoop()
        deadline.timeout.connect(loop.quit)
        poll = QTimer()
        poll.timeout.connect(lambda: loop.quit() if len(completed) == 2 else None)
        poll.start(25)
        deadline.start(3000)
        loop.exec()
        poll.stop()
        deadline.stop()
    assert completed == [False, True]
    print("asenkron worker kapanışı ve zaman aşımı: OK")


def check_qr_import() -> None:
    import zxingcpp
    from PySide6.QtGui import QImage

    from yubiui.ui.pages.oath import decode_otpauth_qr

    uri = "otpauth://totp/Demo%3Atest?secret=JBSWY3DPEHPK3PXP&issuer=Demo"
    with tempfile.TemporaryDirectory() as directory:
        path = str(Path(directory) / "qr.png")
        for payload in (uri, "https://example.invalid/"):
            code = zxingcpp.create_barcode(payload, zxingcpp.BarcodeFormat.QRCode)
            pixels = memoryview(zxingcpp.write_barcode_to_image(code, scale=3))
            height, width = pixels.shape
            # An odd width forces Qt to pad the decoded grayscale scanlines.
            assert width % 2
            image = QImage(
                bytes(pixels), width, height, width, QImage.Format.Format_Grayscale8
            )
            assert image.save(path)
            if payload == uri:
                assert decode_otpauth_qr(path) == uri
            else:
                try:
                    decode_otpauth_qr(path)
                except ValueError:
                    pass
                else:
                    raise AssertionError("Non-otpauth QR accepted")
    print("QR import and rejection of unrelated QR codes: OK")


def check_legal_notices() -> None:
    from unittest.mock import patch

    from PySide6.QtWidgets import QDialog, QPlainTextEdit

    from yubiui.core.notices import collect

    report_path = collect()
    report = report_path.read_text(encoding="utf-8")
    for expected in (
        "===== ZXing-Cpp-3.2.2.txt =====",
        "zxing-cpp 3.2.2",
        "GNU LESSER GENERAL PUBLIC LICENSE",
        "BSD-3-Clause",
        "Yubico AB",
        "yubikit-pyo3 1.0.0-beta.1",
        "5af1a37e31a869cd6eb8a73d82e2c71a450e6634",
    ):
        assert expected in report, expected
    if sys.platform == "darwin":
        sbom_path = report_path.parent / "yubikit-1.0.0b1/yubikit-pyo3.cyclonedx.json"
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
        native = (report_path.parent / "YubiKit-Native.txt").read_text(encoding="utf-8")
        entries = {
            line.split(" — ")[0]
            for line in native.splitlines()
            if line.startswith("- ")
        }
        for component in [sbom["metadata"]["component"], *sbom["components"]]:
            entry = f"- {component['name']} {component['version']}"
            assert entry in entries, entry
    assert list(report_path.parent.glob("PySide6-Essentials-6.12.1/*.spdx.json"))
    window = MainWindow()
    try:
        shown = []

        def inspect(dialog: QDialog) -> int:
            text = dialog.findChild(QPlainTextEdit).toPlainText()
            assert "GNU LESSER GENERAL PUBLIC LICENSE" in text
            assert "BSD-3-Clause" in text
            shown.append(True)
            return 0

        with patch("yubiui.ui.main_window.QDialog.exec", new=inspect):
            window.show_licenses()
        assert shown == [True]
    finally:
        window.shutdown()
    print("paket lisansları ve uygulama içi lisans görüntüleyici: OK")


def check_login_item_ui() -> None:
    from unittest.mock import patch

    with patch("yubiui.ui.main_window.sys.platform", "darwin"):
        window = MainWindow()
        try:
            with (
                patch.object(window.login_item, "set_enabled") as set_enabled,
                patch("yubiui.ui.main_window.worker.run_task") as run_task,
            ):
                window.toggle_login_item(True)
                assert not window._login_action.isEnabled()
                set_enabled.assert_not_called()
                operation, done, _fail = run_task.call_args.args
                operation()
                set_enabled.assert_called_once_with(True)
                done(None)
                assert window._login_action.isEnabled()
            with patch("yubiui.ui.main_window.worker.run_task") as run_task:
                with patch("yubiui.ui.main_window.error_box") as error:
                    window.toggle_login_item(True)
                    _operation, _done, fail = run_task.call_args.args
                    fail("izole launchctl hatası")
                    assert window._login_action.isEnabled()
                    error.assert_called_once()
        finally:
            window.shutdown()

    with patch("yubiui.ui.main_window.sys.platform", "linux"):
        window = MainWindow()
        try:
            with patch("yubiui.ui.main_window.worker.run_task") as run_task:
                window.toggle_login_item(True)
                run_task.assert_not_called()
                assert not hasattr(window, "_login_action")
        finally:
            window.shutdown()
    print("asenkron başlangıç ayarı, hata geri alma ve non-mac koruması: OK")


def check_bundle_validation() -> None:
    import hashlib
    import importlib.util
    import subprocess
    from unittest.mock import call, patch
    from uuid import UUID

    spec = importlib.util.spec_from_file_location(
        "_yubiui_build_macos", Path(__file__).parent / "packaging/build_macos.py"
    )
    build = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build)

    with (
        patch.object(sys, "platform", "darwin"),
        patch.object(
            sys,
            "argv",
            ["build_macos.py", "--notarize-only", "--notary-mode", "direct"],
        ),
        patch.dict(os.environ, {"NOTARY_PROFILE": "test-profile"}),
        patch.object(build, "notarize") as submit,
        patch.object(build, "run") as commands,
    ):
        assert build.main() == 0
        commands.assert_not_called()
        submit.assert_called_once_with(
            build.DIST / f"yubiUI-{build.__version__}.dmg",
            "test-profile",
            "direct",
            resume=None,
        )

    profile = "test-profile"
    submission = str(UUID(int=1))
    accepted = {"status": "Accepted"}
    with tempfile.TemporaryDirectory() as directory:
        dmg = Path(directory) / "test.dmg"
        with (
            patch.object(build, "run") as run,
            patch.object(build, "notary_json") as request,
        ):
            try:
                build.notarize(dmg, profile, "default")
            except FileNotFoundError as exc:
                assert str(dmg) in str(exc) and "CODESIGN_IDENTITY" in str(exc)
            else:
                raise AssertionError("Missing signed DMG accepted")
            run.assert_not_called()
            request.assert_not_called()

        dmg.write_bytes(b"test image")
        verify = call(["codesign", "--verify", "--strict", dmg])
        staple = call(["xcrun", "stapler", "staple", dmg])
        validate = call(["xcrun", "stapler", "validate", dmg])
        wait = call(profile, "wait", submission, "--timeout", "20m")
        for mode, options in (
            ("default", []),
            ("direct", ["--no-s3-acceleration"]),
            ("preflight-fallback", ["--no-s3-acceleration", "--force"]),
        ):
            with (
                patch.object(build, "run") as run,
                patch.object(
                    build, "notary_json", side_effect=[{"id": submission}, accepted]
                ) as request,
            ):
                build.notarize(dmg, profile, mode)
                assert request.call_args_list == [
                    call(profile, "submit", str(dmg), *options, "--no-wait"),
                    wait,
                ]
                assert run.call_args_list == [verify, staple, validate]

        digest = hashlib.sha256(dmg.read_bytes()).hexdigest()
        resume = UUID(submission)
        with (
            patch.object(build, "run") as run,
            patch.object(
                build, "notary_json", side_effect=[accepted, {"sha256": digest}]
            ) as request,
        ):
            build.notarize(dmg, profile, "default", resume=resume)
            assert request.call_args_list == [wait, call(profile, "log", submission)]
            assert run.call_args_list == [verify, staple, validate]

        failed_wait = subprocess.CalledProcessError(1, "wait")
        for responses, expected in (
            ([accepted, {"sha256": "different"}], "original unstapled"),
            ([failed_wait, {"status": "In Progress"}], "In Progress"),
            ([failed_wait, {"status": "Invalid"}], "rejected"),
            ([{"status": "Rejected"}], "rejected"),
        ):
            with (
                patch.object(build, "run") as run,
                patch.object(build, "notary_json", side_effect=responses) as request,
            ):
                try:
                    build.notarize(dmg, profile, "default", resume=resume)
                except RuntimeError as exc:
                    assert expected in str(exc)
                else:
                    raise AssertionError("Unexpected notary success")
                assert not any(c.args[1] == "submit" for c in request.call_args_list)
                commands = [verify]
                if expected == "rejected":
                    commands.append(
                        call(
                            [
                                "xcrun",
                                "notarytool",
                                "log",
                                submission,
                                "--keychain-profile",
                                profile,
                            ]
                        )
                    )
                assert run.call_args_list == commands

        with (
            patch.object(build, "run") as run,
            patch.object(build, "notary_json", side_effect=TimeoutError()) as request,
        ):
            try:
                build.notarize(dmg, profile, "default")
            except TimeoutError:
                request.assert_called_once()
                assert run.call_args_list == [verify]
            else:
                raise AssertionError("Submission timeout was ignored")

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        notices = root / "Contents/Resources/licenses/THIRD_PARTY_NOTICES.txt"
        notices.parent.mkdir(parents=True)
        notices.write_text("test", encoding="utf-8")
        target = root / "target"
        target.touch()
        (root / "valid").symlink_to(target)
        (root / "broken").symlink_to(root / "missing")
        with patch.object(build, "APP", root):
            try:
                build.validate_bundle()
            except RuntimeError as exc:
                assert "broken" in str(exc)
            else:
                raise AssertionError("hedefsiz sembolik bağ kabul edildi")
        (root / "broken").unlink()
        with patch.object(build, "APP", root):
            build.validate_bundle()
    print("paket sembolik bağ ve lisans dosyası kontrolü: OK")


def check_login_item() -> None:
    from unittest.mock import patch

    calls = []

    def runner(arguments, **_kwargs):
        calls.append(arguments)
        return SimpleNamespace(returncode=0, stderr="")

    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "LaunchAgents" / "test.plist"
        bundle = Path(directory).resolve() / "Test App.app"
        binary = bundle / "Contents" / "MacOS" / "Test App"
        with (
            patch.object(sys, "frozen", True, create=True),
            patch.object(sys, "executable", str(binary)),
        ):
            packaged = LoginItemManager(plist_path=path, runner=runner, user_id=501)
            packaged.set_enabled(True)
            agent = plistlib.loads(path.read_bytes())
            assert agent["ProgramArguments"] == ["/usr/bin/open", "-g", str(bundle)]
            assert agent["RunAtLoad"] and not agent["KeepAlive"]
            packaged.set_enabled(False)
            assert not path.exists()
            assert [args[1] for args in calls] == ["bootstrap", "bootout"]
            calls.clear()

        with (
            patch.object(sys, "frozen", True, create=True),
            patch.object(sys, "executable", str(bundle.parent / "standalone")),
        ):
            assert LoginItemManager(
                plist_path=path, runner=runner
            ).program_arguments == [str(bundle.parent / "standalone")]

        manager = LoginItemManager(
            plist_path=path,
            program_arguments=["/python", "/app/main.py"],
            runner=runner,
            user_id=501,
        )
        manager.set_enabled(True)
        assert manager.is_enabled()
        with path.open("rb") as plist_file:
            payload = plistlib.load(plist_file)
        assert payload["Label"] == LABEL
        assert payload["ProgramArguments"] == ["/python", "/app/main.py"]
        assert payload["RunAtLoad"] is True
        assert payload["KeepAlive"] is False
        assert "StandardOutPath" not in payload
        assert "StandardErrorPath" not in payload
        assert calls[0][:2] == ["launchctl", "bootstrap"]
        manager.set_enabled(False)
        assert not manager.is_enabled()
        assert calls[1][:2] == ["launchctl", "bootout"]
    print("başlangıç LaunchAgent yapılandırması: OK")


def check_english_ui() -> None:
    import re
    import xml.etree.ElementTree as ET
    from collections import Counter
    from unittest.mock import patch

    from PySide6.QtCore import QCoreApplication, QObject, Signal
    from PySide6.QtWidgets import QDialog, QPlainTextEdit, QPushButton
    from yubikit.core import TRANSPORT
    from yubikit.management import CAPABILITY
    from yubikit.yubiotp import SLOT

    from yubiui.core.i18n import (
        LANGUAGE_SETTING,
        install_translators,
        resolve_language,
        selected_language,
        translation_directory,
    )
    from yubiui.ui.pages.advanced import AdvancedPage
    from yubiui.ui.pages.fido import FidoSshResultDialog
    from yubiui.ui.pages.otp import OtpPage
    from yubiui.ui.pages.piv import show_certificate_details
    from yubiui.ui.quick_totp import QuickTotpDialog
    from yubiui.ui.widgets import parse_hex_key

    catalog = translation_directory().parents[2] / "translations" / "yubiui_en.ts"
    root = ET.parse(catalog).getroot()
    assert root.get("language") == "en"
    assert root.get("sourcelanguage") == "tr"
    messages = root.findall(".//message")
    assert messages
    for message in messages:
        source = message.findtext("source", "")
        translation = message.find("translation")
        text = translation.text or ""
        assert text and translation.get("type") != "unfinished", source
        pattern = r"\{\d+(?:![rsa])?(?::[^{}]*)?\}"
        assert Counter(re.findall(pattern, source)) == Counter(
            re.findall(pattern, text)
        ), source
        assert not re.search(r"[İıŞşĞğÜüÖöÇç]", text), source
    assert (translation_directory() / "yubiui_en.qm").stat().st_size > 0

    with (
        tempfile.TemporaryDirectory() as directory,
        patch.dict(os.environ) as environment,
    ):
        environment.pop("YUBIUI_LANGUAGE", None)
        settings = QSettings(str(Path(directory) / "settings.ini"), QSettings.IniFormat)
        assert selected_language(settings) == "system"
        settings.setValue(LANGUAGE_SETTING, "en")
        assert selected_language(settings) == "en"
        settings.setValue(LANGUAGE_SETTING, "invalid")
        assert selected_language(settings) == "system"
    assert resolve_language("tr") == "tr"
    assert resolve_language("unsupported") == "en"
    with patch.dict(os.environ, {"YUBIUI_LANGUAGE": "en"}):
        assert selected_language() == "en"

    app = QApplication.instance()
    try:
        assert install_translators(app, "en") == "en"
        with patch("yubiui.ui.main_window.DeviceMonitor.start", lambda self: None):
            window = MainWindow()
        assert window.windowTitle() == "yubiUI — YubiKey Management"
        expected = [
            "Overview",
            "Security Audit",
            "Authenticator",
            "PIV",
            "OTP",
            "FIDO2",
            "OpenPGP",
            "Advanced",
            "SSH & PQ",
        ]
        assert [page.title for page in window.pages] == expected
        assert [
            window.sidebar.item(i).text() for i in range(window.sidebar.count())
        ] == expected
        assert window.menu_bar.status_action.text() == "No YubiKey connected"
        assert set(window._language_actions) == {"system", "en", "tr"}
        with (
            tempfile.TemporaryDirectory() as directory,
            patch("yubiui.ui.main_window.info_box") as language_notice,
            patch.dict(os.environ) as environment,
        ):
            environment.pop("YUBIUI_LANGUAGE", None)
            window._settings = QSettings(
                str(Path(directory) / "language.ini"), QSettings.IniFormat
            )
            window._set_language("en")
            assert window._settings.value(LANGUAGE_SETTING) == "en"
            language_notice.assert_called_once()
            window._set_language("en")
            language_notice.assert_called_once()
        window.shutdown()
        window.close()

        advanced = AdvancedPage()
        advanced._show(
            (
                {
                    "version": "5.8.0",
                    "locked": False,
                    "supported": {TRANSPORT.USB.name: int(CAPABILITY.OTP)},
                    "enabled": {TRANSPORT.USB.name: int(CAPABILITY.OTP)},
                },
                {"options": {}, "min_pin_length": 4},
            )
        )
        assert advanced.lock_v.text() == "Unlocked"
        advanced.close()

        result = {
            "public_key": "ssh-ed25519-test",
            "config": "Host example",
            "path": "/tmp/test",
            "public_path": "/tmp/test.pub",
            "resident": True,
        }
        dialog = FidoSshResultDialog(None, result)
        for button in dialog.findChildren(QPushButton):
            if button.text() == "Copy public key":
                button.click()
                assert app.clipboard().text() == result["public_key"]
            if button.text() == "Copy configuration":
                button.click()
                assert app.clipboard().text() == result["config"]
        dialog.close()

        otp = OtpPage()
        with (
            patch.object(otp, "_ready", return_value=True),
            patch.object(otp, "_choose_slot", return_value=(SLOT.ONE, 0)),
            patch("yubiui.ui.pages.otp.QInputDialog.getItem") as get_item,
            patch(
                "yubiui.ui.pages.otp.OtpBackupDialog.exec",
                return_value=QDialog.DialogCode.Rejected,
            ),
        ):
            get_item.side_effect = lambda _parent, _title, _label, items, *_args: (
                items[0],
                True,
            )
            otp.configure_slot()
            items = get_item.call_args.args[3]
            assert items[0] == "Yubico OTP (generate randomly)"
        otp.close()

        class OathStub(QObject):
            stateChanged = Signal()
            codeCopied = Signal()
            is_connected = True
            is_busy = False
            _locked = False
            _favorites = set()

            def quick_credentials(self):
                return [
                    {
                        "id": b"test",
                        "issuer": "Example",
                        "name": "Test",
                        "code": "",
                        "touch": True,
                        "valid_to": int(time.time()) + 20,
                    }
                ]

            def _credential_id(self, _credential):
                return "test"

            def quick_totp(self, _credential):
                return None

        quick = QuickTotpDialog(None, OathStub())
        text = quick.list.item(0).text()
        assert "touch required" in text and "sn" not in text
        quick._timer.stop()
        quick.close()

        try:
            parse_hex_key("zz")
        except ValueError as exc:
            assert str(exc).startswith("Key:"), str(exc)
        else:
            raise AssertionError("invalid key accepted")

        name = SimpleNamespace(rfc4514_string=lambda: "CN=Test")
        cert = SimpleNamespace(
            subject=name,
            issuer=name,
            serial_number=0xAB,
            not_valid_before_utc=SimpleNamespace(
                isoformat=lambda: "2026-01-01T00:00:00+00:00"
            ),
            not_valid_after_utc=SimpleNamespace(
                isoformat=lambda: "2027-01-01T00:00:00+00:00"
            ),
            fingerprint=lambda _hash: b"\xab" * 32,
            extensions=[],
            public_key=lambda: object(),
        )
        metadata = SimpleNamespace(
            key_type=SimpleNamespace(name="Ed25519"),
            pin_policy=SimpleNamespace(name="DEFAULT"),
            touch_policy=SimpleNamespace(name="NEVER"),
        )
        created = []
        with patch.object(QDialog, "exec", lambda self: created.append(self) or 0):
            show_certificate_details(None, "9A", cert, metadata)
        text = created[0].findChild(QPlainTextEdit).toPlainText()
        assert "Serial: AB" in text, text
        created[0].close()
        assert (
            QCoreApplication.translate("RecoveryWizard", "KURTARMA PLANI")
            == "RECOVERY PLAN"
        )
    finally:
        install_translators(app, "tr")
        app.clipboard().clear()
    print("English catalog, runtime UI, dynamic messages, and language settings: OK")


def check_ssh_agent() -> None:
    import base64
    import hashlib
    import socket
    from unittest.mock import patch

    from PySide6.QtCore import QCoreApplication, QEvent, QTimer
    from PySide6.QtWidgets import QPlainTextEdit
    from yubikit.core import TRANSPORT
    from yubikit.management import CAPABILITY

    from yubiui.core import ssh_agent as agent
    from yubiui.ui.pages import ssh_agent as ui

    assert agent.candidates("5.6.9", True) == (agent.EC,)
    assert agent.candidates("5.7.0", True) == (agent.EC, agent.ED)
    assert agent.candidates("6.0.0", True) == (agent.ED,)
    assert not agent.candidates("unknown", True)
    assert not agent.candidates("5.8.0", False)
    assert not agent.supports_setup("0.1.6")
    assert not agent.supports_setup("?")
    assert agent.supports_setup("0.2.0_1")

    blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(range(32))
    line = "ssh-ed25519 " + base64.b64encode(blob).decode()
    comment = "YubiKey #1234 PIV Slot 9a"
    output = "\n".join(
        [
            line + " " + comment,
            line + " YubiKey #12345 PIV Slot 9a",
            "ssh-ed25519 !!! " + comment,
            line + " other",
        ]
    )
    keys = agent.selected_keys(output, 1234)
    assert len(keys) == 1 and keys[0].line == line
    assert keys[0].fingerprint == "SHA256:" + base64.b64encode(
        hashlib.sha256(blob).digest()
    ).decode().rstrip("=")
    assert not agent.selected_keys(output, None)
    assert not agent.selected_keys(output, 123)
    mixed = [output]
    for name in (agent.ED, agent.EC):
        payload = len(name).to_bytes(4) + name.encode() + bytes(32)
        mixed.append(f"{name} {base64.b64encode(payload).decode()} {comment}")
    assert [k.algorithm for k in agent.selected_keys("\n".join(mixed), 1234)] == [
        agent.EC,
        agent.ED,
        "ssh-ed25519",
    ]

    config = SimpleNamespace(enabled_capabilities={TRANSPORT.USB: CAPABILITY.PIV})
    device = SimpleNamespace(
        info=SimpleNamespace(version_name="5.8.0", config=config, serial=1234)
    )
    with (
        tempfile.TemporaryDirectory() as directory,
        socket.socket(socket.AF_UNIX) as sock,
    ):
        path = Path(directory) / "agent"
        sock.bind(str(path))
        with (
            patch.object(agent, "SOCKET", path),
            patch.object(agent, "agent_version", return_value="0.2.0"),
            patch.object(agent, "run_probe") as probe,
        ):
            version = (0, "OpenSSH_10.5, LibreSSL")
            names = (0, agent.ED + "@openssh.com")
            probe.side_effect = [
                version,
                names,
                version,
                (0, agent.ED),
                (0, output),
                version,
                names,
                (-1, ""),
                version,
                names,
                (1, "The agent has no identities.\n"),
                version,
                names,
                (1, ""),
            ]
            assert not agent.inspect_agent(device).supported
            assert probe.call_count == 2
            report = agent.inspect_agent(device, list_keys=True)
            assert report.keys == keys and report.supported == (agent.ED,)
            assert probe.call_args.kwargs == {"SSH_AUTH_SOCK": str(path)}
            assert probe.call_args.args[-1] == "-L"
            assert agent.inspect_agent(device, list_keys=True).read_failed
            empty = agent.inspect_agent(device, list_keys=True)
            assert empty.keys == () and not empty.read_failed
            assert agent.inspect_agent(device, list_keys=True).read_failed
    with patch.object(agent, "list_all_devices", return_value=[device]) as scan:
        assert agent.only_selected(device)
        scan.return_value = [device, device]
        assert not agent.only_selected(device)
        scan.return_value = []
        assert not agent.only_selected(device)
    with (
        patch.object(agent, "socket_identity", side_effect=[(1, 2), (1, 3)]),
        patch.object(agent, "run_probe", side_effect=[version, names, (0, output)]),
    ):
        changed = agent.inspect_agent(device, list_keys=True)
        assert changed.keys is None and changed.read_failed and not changed.socket
    with patch.object(
        agent.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="")
    ) as run:
        agent.run_probe("/usr/bin/ssh", "-V")
        assert set(run.call_args.kwargs["env"]) == {"PATH", "LC_ALL"}
    page = ui.SshAgentPage()
    page.set_device(ConnectedDevice("one", "Demo"))
    page._show(report)
    assert page.setup.isEnabled() and page.export.isEnabled()
    assert page.keys.currentData() == keys[0]
    with (
        patch.object(ui, "confirm", return_value=False),
        patch.object(page, "_copy") as copy,
        patch.object(page.process, "start") as start,
    ):
        page.setup.click()
        page.start.click()
        copy.assert_not_called()
        start.assert_not_called()

    def inspect_wizard(wizard):
        assert len(wizard.pageIds()) == 3
        wizard.restart()
        assert not wizard.currentPage().isComplete()
        wizard.currentPage().findChild(ui.QCheckBox).click()
        assert wizard.currentPage().isComplete()
        wizard.next()
        assert not wizard.currentPage().isComplete()
        return 0

    with patch.object(ui.QWizard, "exec", inspect_wizard):
        page._migrate()
    with (
        patch.object(ui, "confirm", return_value=True),
        patch.object(page.process, "start") as start,
    ):
        page.start.click()
        start.assert_called_once_with(
            str(agent.BREW), ["services", "start", "yubikey-agent"]
        )
        assert page.tracked_operation_pending and not page.setup.isEnabled()
        with patch.object(page, "refresh"):
            page._finished(0, ui.QProcess.ExitStatus.NormalExit)
        assert not page.tracked_operation_pending
    page._show(report)
    for _ in range(3):
        QTimer.singleShot(0, lambda: QApplication.activeModalWidget().reject())
        page._export()
    QTimer.singleShot(0, lambda: page.set_device(ConnectedDevice("two", "Demo")))
    page._export()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    assert not page.findChildren(QPlainTextEdit)
    assert not page.keys.count() and not page.export.isEnabled()
    assert not page.setup.isEnabled() and page.report is None
    page.close()
    with patch("yubiui.ui.main_window.DeviceMonitor.start"):
        window = MainWindow()
    service = window.ssh_agent
    service.tracked_operation_pending = True
    completed = []
    with (
        patch.object(service, "refresh") as refresh,
        patch.object(ui, "error_box") as error,
    ):
        window.shutdown(completed.append)
        assert not completed
        service._finished(-1, ui.QProcess.ExitStatus.CrashExit)
        assert completed == [True]
        refresh.assert_not_called()
        error.assert_not_called()
    window.close()
    print("SSH agent compatibility, socket isolation, selection and cancellation: OK")


def check_git_signing() -> None:
    import subprocess
    from threading import Event
    from unittest.mock import patch

    from yubiui.core import git_signing as git
    from yubiui.core.touch import touch_phase

    def wait_for(condition):
        deadline = time.monotonic() + 8
        while not condition() and time.monotonic() < deadline:
            QApplication.processEvents()
            time.sleep(0.01)
        assert condition()

    def expect(code, work):
        try:
            work()
        except git.SigningError as exc:
            assert str(exc) == code, str(exc)
        else:
            raise AssertionError(code)

    with (
        tempfile.TemporaryDirectory() as tmp,
        patch("yubiui.ui.main_window.DeviceMonitor.start"),
    ):
        folder = Path(tmp)
        repo = folder / "Örnek repo"
        repo.mkdir()
        env = git._environment(folder)

        def command(*args):
            return subprocess.check_output(args, cwd=repo, env=env)

        command(git.GIT, "init", "--quiet", "--template=")
        command(git.GIT, "config", "user.signingkey", "old")
        command(git.GIT, "config", "gpg.format", "openpgp")
        config = repo / ".git/config"
        lock = repo / ".git/config.lock"
        original = config.read_bytes()
        command(
            "/usr/bin/ssh-keygen",
            "-q",
            "-t",
            "ecdsa",
            "-b",
            "384",
            "-N",
            "",
            "-f",
            folder / "test",
        )
        key = git.agent.public_key((folder / "test.pub").read_text())
        sock = folder / "git-agent.sock"
        process = subprocess.Popen(
            ["/usr/bin/ssh-agent", "-D", "-a", sock],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        window = None
        try:
            window = MainWindow()
            wait_for(sock.is_socket)
            env["SSH_AUTH_SOCK"] = str(sock)
            subprocess.run(
                ["/usr/bin/ssh-add", folder / "test"],
                env=env,
                check=True,
                capture_output=True,
            )
            (folder / "test").unlink()
            window.monitor._device = ConnectedDevice("demo", "Demo")
            report = SimpleNamespace(client="/usr/bin/ssh")
            opts = git.Options(key, Path("/usr/bin/ssh-keygen"), True, True)
            cancel = Event()
            with (
                patch.object(git.agent, "SOCKET", sock),
                patch.object(
                    git.agent, "openssh_directory", return_value=Path("/usr/bin")
                ),
                patch.object(
                    git.files, "signing_options", return_value=("token", (key,), report)
                ),
            ):
                # Interrupt a real Git signing subprocess while its dummy
                # signer waits. Git's temporary payload must stay in the lab.
                from threading import Thread

                marker = folder / "started"
                dummy = folder / "signer"
                dummy.write_text(
                    '#!/bin/sh\nprintf "%s" "$TMPDIR" > "'
                    + str(marker)
                    + '"\nexec sleep 15\n'
                )
                dummy.chmod(0o700)
                with tempfile.TemporaryDirectory(dir=folder) as lab:
                    isolated = Path(lab)
                    git._demo_command(
                        isolated, ["init", "--quiet", "--template="], cancel
                    )

                    def stop_signer():
                        deadline = time.monotonic() + 5
                        while not marker.exists() and time.monotonic() < deadline:
                            time.sleep(0.02)
                        cancel.set()

                    watcher = Thread(target=stop_signer)
                    watcher.start()
                    try:
                        expect(
                            "cancelled",
                            lambda: git._demo_command(
                                isolated,
                                [
                                    "-c",
                                    "user.name=Test",
                                    "-c",
                                    "user.email=test@example.invalid",
                                    "-c",
                                    "gpg.format=ssh",
                                    "-c",
                                    f"gpg.ssh.program={dummy}",
                                    "-c",
                                    "user.signingkey=key::" + key.line,
                                    "commit",
                                    "-S",
                                    "--allow-empty",
                                    "-m",
                                    "test",
                                ],
                                cancel,
                                "commit",
                            ),
                        )
                    finally:
                        watcher.join()
                    assert Path(marker.read_text()) == isolated
                    cancel.clear()
                assert not isolated.exists()
                snapshot = git.inspect(repo)

                def apply():
                    git.update(snapshot, opts, "demo", "token", cancel)

                lock.write_bytes(b"other")
                expect("locked", apply)
                assert lock.read_bytes() == b"other"
                lock.unlink()
                cancel.set()
                expect("cancelled", apply)
                cancel.clear()
                assert not lock.exists() and config.read_bytes() == original
                config.write_bytes(original + b"\n# changed\n")
                expect("changed", apply)
                assert config.read_bytes().endswith(b"# changed\n")
                config.write_bytes(original)
                expect(
                    "device",
                    lambda: git.update(snapshot, opts, "demo", "wrong", cancel),
                )
                apply()
                managed = config.read_bytes()
                assert (
                    command(git.GIT, "config", "--local", "--get", "gpg.format")
                    == b"ssh\n"
                )
                assert (
                    command(git.GIT, "config", "--local", "--get", "user.signingkey")
                    .decode()
                    .strip()
                    == "key::" + key.line
                )
                config.write_bytes(
                    managed.replace(b"gpgSign = true", b"gpgSign = false")
                )
                expect("edited", lambda: git.inspect(repo))
                config.write_bytes(managed)
                git.update(git.inspect(repo), None, None, None, cancel)
                assert config.read_bytes() == original
                window.git_action.trigger()
                dialog = window.signing_dialog

                def wait():
                    wait_for(lambda: not dialog.busy)

                dialog.load_keys.click()
                wait()
                assert dialog.keys.currentIndex() == -1
                dialog.keys.setCurrentIndex(0)
                dialog.approve.click()
                dialog.commits.click()
                assert not dialog.apply.isEnabled()
                dialog.approve.click()
                dialog.test.click()
                wait()
                assert "doğrulandı" in dialog.status.text(), dialog.status.text()
                assert (
                    config.read_bytes() == original and not dialog.approve.isChecked()
                )
                dialog.approve.click()
                dialog.open_repo(repo)
                wait()
                assert dialog.options.key == key and dialog.commits.isChecked()
                assert not dialog.approve.isChecked()
                dialog.approve.click()
                dialog.apply.click()
                wait()
                assert dialog.removing and not dialog.apply.isEnabled(), (
                    dialog.status.text()
                )
                assert (
                    b"[commit]" in config.read_bytes()
                    and b"[tag]" not in config.read_bytes()
                )
                window.monitor._device = None
                dialog._device_changed()
                dialog.approve.click()
                before = git.inspect(repo)
                with patch.object(
                    git, "inspect", side_effect=[before, OSError("refresh")]
                ):
                    dialog.apply.click()
                    wait()
                assert "kaydedildi" in dialog.status.text(), dialog.status.text()
                assert not dialog.repo and not dialog.apply.isEnabled()
                assert not dialog.preview.toPlainText()
                assert config.read_bytes() == original and not lock.exists()

                feedback = dialog.touch_feedback

                def prompt():
                    with touch_phase("commit"):
                        wait_for(lambda: feedback.popup is not None)
                    QApplication.processEvents()
                    popup = feedback.popup
                    assert popup.art.state == "checking" and popup.isVisible()
                    with touch_phase("tag"):
                        QApplication.processEvents()
                        assert feedback.popup is popup and "2/2" in popup.context.text()
                        assert popup.art.state == "touch"
                    QApplication.processEvents()
                    assert popup.art.state == "checking"

                feedback.watch(prompt)()
                feedback.finish_signing(True)
                assert (
                    feedback.popup.art.state == "done"
                    and feedback.linger.interval() >= 2000
                )
                wait_for(lambda: feedback.popup is None)
                dialog.reject()
                assert window.signing_dialog is None
        finally:
            try:
                if window is not None:
                    window.shutdown()
                    window.close()
            finally:
                process.terminate()
                process.wait(timeout=5)
    print(
        "Git signing, approval, temporary commit and tag, rollback and touch phases: OK"
    )


def check_finder_services() -> None:
    from unittest.mock import patch

    from yubiui.ui.finder import FinderServices

    with (
        tempfile.TemporaryDirectory() as temp,
        patch("yubiui.ui.main_window.DeviceMonitor.start"),
        patch("yubiui.ui.finder.ctypes.CDLL"),
        patch("yubiui.ui.file_signing.files.sign") as sign,
    ):
        folder = Path(temp)
        files = [folder / "bir dosya.txt", folder / "Örnek 🚀.txt"]
        for path in files:
            path.write_bytes(b"test")
        payload = json.dumps(list(map(str, files))).encode()
        window = MainWindow()
        window._settings = QSettings(str(folder / "finder.ini"), QSettings.IniFormat)
        provider = FinderServices(window, folder / "test.dylib")
        try:
            for malformed in (
                b"{}",
                b"[]",
                b'["relative"]',
                b'["https://example.org"]',
                b"bad",
            ):
                assert not provider.callback(0, malformed)
            assert not provider.callback(2, payload)
            assert window.signing_dialog is None
            for mode in (1, 0):
                assert provider.callback(mode, payload)
                dialog = window.signing_dialog
                assert dialog.isVisible() and dialog.signing == bool(mode)
                assert not provider.callback(1 - mode, payload)
                if mode:
                    # Initial device discovery can finish after Finder opens the files.
                    dialog._device_changed()
                    assert not dialog.cancel.is_set()
                deadline = time.monotonic() + 5
                while dialog.busy and time.monotonic() < deadline:
                    QApplication.processEvents()
                    time.sleep(0.01)
                assert [doc.path for doc in dialog.documents] == files
                assert not dialog.action.isEnabled() and not dialog.approve.isChecked()
                assert not dialog.signer and not dialog.keys.count()
                assert not any(doc.destination.exists() for doc in dialog.documents)
                dialog.reject()
                QApplication.processEvents()
                assert window.signing_dialog is None
            sign.assert_not_called()
            window.shutdown()
            assert not provider.callback(0, payload)
        finally:
            provider.close()
            window.shutdown()
            window.close()
    print("Finder review, busy rejection and explicit approval: OK")


def check_file_signing() -> None:
    import subprocess
    from dataclasses import replace
    from threading import Event
    from unittest.mock import patch

    from yubiui.core import file_signing as files
    from yubiui.ui.file_signing import FileSigningDialog

    def expect(reason, fn):
        try:
            fn()
        except files.SigningError as exc:
            assert str(exc) == reason, str(exc)
        else:
            raise AssertionError(f"Expected {reason}")

    def wait_for_task(dialog):
        deadline = time.monotonic() + 10
        while dialog.busy and time.monotonic() < deadline:
            QApplication.processEvents()
            time.sleep(0.01)
        assert not dialog.busy

    cancel = Event()
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        sample = folder / "Örnek 1.dmg"
        sample.write_bytes(b"abc" * 400000)
        doc = files.inspect_file(sample, cancel)
        symlink = folder / "link"
        symlink.symlink_to(sample)
        expect("file", lambda: files.inspect_file(symlink, cancel))
        expect("file", lambda: files.inspect_file(folder, cancel))
        cancel.set()
        expect("cancelled", lambda: files.inspect_file(sample, cancel))
        cancel.clear()
        # Keep the write end open until the child is reaped on every abort.
        short = folder / "short"
        short.write_bytes(b"preview")
        short_doc = files.inspect_file(short, cancel)
        for reason in ("changed", "cancelled", "timeout"):
            read_fd, write_fd = os.pipe()
            with (
                os.fdopen(read_fd, "rb"),
                os.fdopen(write_fd, "wb") as writer,
                patch.object(files.subprocess, "Popen") as launch,
            ):
                child = launch.return_value
                child.stdin = writer
                child.poll.return_value = None
                order = []
                child.kill.side_effect = lambda: order.append(("kill", writer.closed))
                child.wait.side_effect = lambda: order.append(("wait", writer.closed))
                if reason == "cancelled":
                    launch.side_effect = lambda *a, **kw: (cancel.set(), child)[1]
                target = (
                    replace(short_doc, digest="bad")
                    if reason == "changed"
                    else short_doc
                )
                with patch.object(files, "TIMEOUT", 0 if reason == "timeout" else 5):
                    expect(
                        reason, lambda: files._stream(target, [], cancel, signing=True)
                    )
                assert order == [("kill", False), ("wait", False)] and writer.closed
                cancel.clear()
        kg = files.agent.openssh_directory() / "ssh-keygen"
        for name in ("one", "two"):
            subprocess.run(
                [
                    kg,
                    "-q",
                    "-t",
                    "ecdsa",
                    "-b",
                    "384",
                    "-N",
                    "",
                    "-C",
                    "test",
                    "-f",
                    folder / name,
                ],
                check=True,
            )
        # Exercise actual OpenSSH support, excluding vendor-suffixed variants.
        status, types = files.agent.run_probe(str(kg.parent / "ssh"), "-Q", "key")
        if status == 0 and files.agent.ED in types.splitlines():
            pq = folder / "hybrid"
            subprocess.run(
                [kg, "-q", "-t", "mldsa44-ed25519", "-N", "", "-f", pq], check=True
            )
            pq_signer = files.read_signer(pq.with_suffix(".pub"), "local")
            assert pq_signer.key.algorithm == files.agent.ED
            pq_sig = folder / "hybrid.sig"
            pq_sig.write_bytes(
                subprocess.run(
                    [kg, "-Y", "sign", "-n", "file", "-f", pq],
                    input=short.read_bytes(),
                    capture_output=True,
                    check=True,
                ).stdout
            )
            files.verify(short_doc, pq_sig, pq_signer, cancel)
            expect("verify", lambda: files.verify(doc, pq_sig, pq_signer, cancel))
            print("Hybrid OpenSSH verification: OK")
        else:
            if os.environ.get("YUBIUI_TEST_OPENSSH_BIN"):
                raise AssertionError("Required hybrid algorithm unavailable")
            print("Hybrid OpenSSH verification skipped (algorithm unavailable)")
        pub = folder / "one.pub"
        signer = files.read_signer(pub, "local")
        key = signer.key
        record = folder / "trust"
        record.write_text("demo@example.org " + key.line + "\n")
        named = files.read_signer(record, "demo@example.org")
        expect("identity", lambda: files.read_signer(record, "other"))
        expect("identity", lambda: files.read_signer(pub, "*"))
        expect("key", lambda: files.read_signer(folder / "one", "local"))
        wrong = files.read_signer(folder / "two.pub", "local")
        sig = folder / "test.sig"

        def reference_sign(namespace):
            sig.write_bytes(
                subprocess.run(
                    [kg, "-Y", "sign", "-n", namespace, "-f", folder / "one"],
                    input=sample.read_bytes(),
                    capture_output=True,
                    check=True,
                ).stdout
            )

        reference_sign("git")
        expect("verify", lambda: files.verify(doc, sig, signer, cancel))
        sig.write_text("bad signature")
        expect("verify", lambda: files.verify(doc, sig, signer, cancel))
        reference_sign("file")
        files.verify(doc, sig, named, cancel)
        expect("verify", lambda: files.verify(doc, sig, wrong, cancel))
        with patch.object(files.agent, "run_probe", return_value=(1, "")):
            expect("unsupported", lambda: files.verify(doc, sig, signer, cancel))
        with patch.object(files, "TIMEOUT", 0):
            expect("timeout", lambda: files.verify(doc, sig, signer, cancel))
        sample.write_bytes(b"changed")
        expect("changed", lambda: files.verify(doc, sig, signer, cancel))
        expect(
            "verify",
            lambda: files.verify(
                files.inspect_file(sample, cancel), sig, signer, cancel
            ),
        )
        sample.write_bytes(b"abc" * 400000)

        with patch("yubiui.ui.main_window.DeviceMonitor.start"):
            window = MainWindow()
        window._settings = QSettings(str(folder / "signers.ini"), QSettings.IniFormat)
        dialog = FileSigningDialog(window)
        long_path = folder / ("a" * 240)
        dialog._loaded([replace(doc, path=long_path)])
        dialog.show()
        QApplication.processEvents()
        assert dialog.path_display.text() == str(long_path)
        assert dialog.minimumSizeHint().width() <= 800
        dialog.load([sample])
        wait_for_task(dialog)
        assert not dialog.signature.text()
        assert dialog.status.objectName() == "signing-warning"
        dialog.trusted.setText(str(pub))
        assert not dialog.prepare.isEnabled() and not dialog.action.isEnabled()
        dialog.signature.setText(str(sig))
        dialog.trusted.setText(str(pub))
        dialog.prepare.click()
        wait_for_task(dialog)
        assert not dialog.action.isEnabled()
        dialog.approve.click()
        assert dialog.action.isEnabled()
        with patch("yubiui.ui.file_signing.confirm", return_value=False):
            dialog.save_key.click()
        assert not dialog.directory.entries()
        with patch("yubiui.ui.file_signing.confirm", return_value=True):
            dialog.save_key.click()
        assert dialog.directory.entries() == [signer]
        assert str(pub) not in window._settings.value(dialog.directory.SETTING)
        dialog.saved.setCurrentIndex(1)
        assert not dialog.action.isEnabled() and not dialog.approve.isChecked()
        assert not dialog.trusted.text() and dialog.identity.isReadOnly()
        dialog.prepare.click()
        wait_for_task(dialog)
        assert dialog.signer == signer
        dialog.approve.click()
        dialog.directory.update(signer, remove=True)
        dialog.action.click()
        assert not dialog.busy and not dialog.signer and not dialog.approve.isChecked()
        assert dialog.status.objectName() == "signing-error"
        dialog.directory.update(signer)
        dialog._reload_directory()
        dialog.saved.setCurrentIndex(1)
        dialog.prepare.click()
        wait_for_task(dialog)
        dialog.approve.click()
        dialog.action.click()
        wait_for_task(dialog)
        assert dialog.table.item(0, 2).text() == "Doğrulandı", dialog.status.text()
        assert dialog.status.objectName() == "signing-success"
        dialog.load([short, sig])
        wait_for_task(dialog)
        assert ".sig" in dialog.status.text()
        assert not dialog.documents and not dialog.table.rowCount()
        dialog.saved.setCurrentIndex(1)
        with patch("yubiui.ui.file_signing.confirm", return_value=True):
            dialog.remove_key.click()
        assert not dialog.directory.entries() and dialog.saved.count() == 1
        assert not dialog.identity.isReadOnly() and not dialog.action.isEnabled()
        dialog.directory.update(named)
        replacement = replace(wrong, identity=named.identity)
        expect("rotation", lambda: dialog.directory.update(replacement))
        assert dialog.directory.entries() == [named]
        dialog.directory.update(named, remove=True)
        dialog.directory.update(replacement)
        assert dialog.directory.entries() == [replacement]
        dialog.directory.update(replacement, remove=True)
        window._settings.setValue(dialog.directory.SETTING, "broken")
        expect("directory", dialog.directory.entries)
        window._settings.remove(dialog.directory.SETTING)
        assert not dialog.action.isEnabled() and not dialog.key_info.text()
        doc.destination.write_bytes(sig.read_bytes())
        from PySide6.QtCore import QMimeData, QPointF, Qt, QUrl
        from PySide6.QtGui import QDropEvent

        mime = QMimeData()
        mime.setUrls(
            [QUrl.fromLocalFile(str(path)) for path in (doc.destination, sample)]
        )
        drop = QDropEvent(
            QPointF(),
            Qt.DropAction.CopyAction,
            mime,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
        )
        dialog.dropEvent(drop)
        assert drop.isAccepted()
        wait_for_task(dialog)
        assert dialog.signature.text() == str(doc.destination)
        assert dialog.documents[0].path == sample
        dialog.trusted.setText(str(pub))
        dialog.prepare.click()
        wait_for_task(dialog)
        dialog.approve.click()
        doc.destination.unlink()
        dialog.action.click()
        wait_for_task(dialog)
        assert dialog.status.objectName() == "signing-error"
        assert ".sig" in dialog.status.text()
        dialog.signature.setText(str(sig))
        dialog.prepare.click()
        wait_for_task(dialog)
        dialog.approve.click()
        assert dialog.action.isEnabled()
        dialog.trusted.setText(str(folder / "two.pub"))
        assert not dialog.action.isEnabled() and not dialog.key_info.text()
        assert dialog.table.item(0, 2).text() == "Bekliyor"

        # Independent results for valid, missing and wrong signatures. Reversed
        # pairs must not turn detached signatures into additional documents.
        doc.destination.write_bytes(sig.read_bytes())
        altered = folder / "altered"
        altered.write_bytes(b"changed")
        altered_sig = Path(str(altered) + ".sig")
        altered_sig.write_bytes(sig.read_bytes())
        dialog.load([altered_sig, altered, short, doc.destination, sample])
        wait_for_task(dialog)
        assert not dialog.browse_signature.isEnabled()
        assert [entry.path for entry in dialog.documents] == [altered, short, sample]
        dialog.trusted.setText(str(pub))
        dialog.prepare.click()
        wait_for_task(dialog)
        dialog.approve.click()
        dialog.action.click()
        wait_for_task(dialog)
        assert [dialog.table.item(row, 2).text() for row in range(3)] == [
            "Doğrulanamadı",
            "İmza yok veya okunamadı",
            "Doğrulandı",
        ]
        assert (
            "1/3" in dialog.status.text()
            and dialog.status.objectName() == "signing-error"
        )
        dialog.approve.click()
        dialog.action.click()
        dialog.reject()
        wait_for_task(dialog)
        assert dialog.table.item(2, 2).text() == "Atlandı"
        dialog.identity.setText("changed")
        assert all(dialog.table.item(i, 2).text() == "Bekliyor" for i in range(3))
        assert not dialog.action.isEnabled()
        doc.destination.unlink()
        dialog.load([sample])
        wait_for_task(dialog)
        assert dialog.browse_signature.isEnabled() and not dialog.signature.text()

        # Detached signatures can themselves be inputs with .sig.sig companions.
        for name in ("a.sig", "b.sig"):
            (folder / name).write_bytes(sample.read_bytes())
            (folder / (name + ".sig")).write_bytes(sig.read_bytes())
        missing = folder / "absent"
        dialog.load(
            [missing, folder / "a.sig", folder / "b.sig.sig", folder / "b.sig", symlink]
        )
        wait_for_task(dialog)
        assert len(dialog.documents) == 4, dialog.status.text()
        dialog.trusted.setText(str(pub))
        dialog.prepare.click()
        wait_for_task(dialog)
        dialog.approve.click()
        dialog.action.click()
        wait_for_task(dialog)
        assert "2/4" in dialog.status.text(), dialog.status.text()
        assert [dialog.table.item(i, 2).text() for i in range(4)] == [
            "Dosya okunamadı",
            "Doğrulandı",
            "Doğrulandı",
            "Dosya okunamadı",
        ]
        (folder / "a").write_bytes(sample.read_bytes())
        (folder / "a.sig").write_bytes(sig.read_bytes())
        (folder / "a.sig.sig").write_bytes(
            subprocess.run(
                [kg, "-Y", "sign", "-n", "file", "-f", folder / "one"],
                input=sig.read_bytes(),
                capture_output=True,
                check=True,
            ).stdout
        )
        dialog.load([folder / "a.sig.sig", folder / "a", folder / "a.sig"])
        wait_for_task(dialog)
        assert [doc.path.name for doc in dialog.documents] == ["a", "a.sig"]
        dialog.trusted.setText(str(pub))
        dialog.prepare.click()
        wait_for_task(dialog)
        dialog.approve.click()
        dialog.action.click()
        wait_for_task(dialog)
        assert "2/2" in dialog.status.text()
        assert dialog.table.item(0, 2).text() == "Doğrulandı"
        assert dialog.table.item(1, 2).text() == "Doğrulandı"
        dialog.load([missing, symlink])
        wait_for_task(dialog)
        assert not dialog.prepare.isEnabled()
        # Only the private, temporary test agent receives this ephemeral key.
        sock = folder / "agent"
        process = subprocess.Popen(
            ["/usr/bin/ssh-agent", "-D", "-a", sock],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 5
            while not sock.is_socket() and time.monotonic() < deadline:
                time.sleep(0.02)
            assert sock.is_socket()
            subprocess.run(
                ["/usr/bin/ssh-add", folder / "one"],
                env={"SSH_AUTH_SOCK": str(sock)},
                check=True,
                capture_output=True,
            )
            archive = folder / "source.tar.gz"
            archive.write_bytes(b"")
            checksums = folder / "SHA256SUMS.txt"
            checksums.write_bytes(b"sample")
            paths = [sample, archive, checksums]
            window.monitor._device = ConnectedDevice("demo", "Test")
            # Device removal during the post-signature check must abort publication.
            missing = files.inspect_file(checksums, cancel)
            report = SimpleNamespace(
                read_failed=False,
                socket=True,
                keys=(key,),
                supported=(),
                version="OpenSSH",
                client="/usr/bin/ssh",
                agent="0.2.0",
            )
            with (
                patch.object(files.agent, "SOCKET", sock),
                patch.object(
                    files, "with_device", side_effect=[report, RuntimeError("removed")]
                ),
            ):
                expect(
                    "device",
                    lambda: files.sign(
                        missing, "demo", files.agent.socket_identity(), key, cancel
                    ),
                )
                assert not missing.destination.exists()
            dialog.mode.setCurrentIndex(1)
            token = (1, 2)
            other = folder / "nested" / sample.name
            other.parent.mkdir()
            other.write_bytes(b"nested")
            dialog.load([sample, other])
            wait_for_task(dialog)
            assert dialog.table.item(0, 0).text() != dialog.table.item(1, 0).text()
            hybrid = replace(key, algorithm=files.agent.ED)
            report.keys = (key, hybrid)
            report.supported = (files.agent.EC,)
            with (
                patch.object(files.agent, "SOCKET", sock),
                patch.object(files, "with_device", return_value=report),
            ):
                dialog._keys_loaded(files.signing_options("demo"))
                assert dialog.keys.count() == 1 and dialog.keys.currentIndex() == -1
                assert "sunduğu" in dialog.status.text()
                report.supported = (files.agent.ED,)
                dialog._invalidate()
                dialog._keys_loaded(files.signing_options("demo"))
                assert dialog.keys.currentData() == hybrid
            report.keys = (key,)
            report.supported = ()
            with (
                patch.object(
                    files, "signing_options", return_value=(token, (key,), report)
                ),
                patch.object(files.agent, "SOCKET", sock),
                patch.object(
                    files, "available_keys", return_value=(token, (key,))
                ) as available,
                patch.object(window.monitor, "stop") as stop,
                patch.object(window.monitor, "start") as start,
            ):

                def queue(wait=True):
                    dialog.load(paths)
                    wait_for_task(dialog)
                    dialog.prepare.click()
                    wait_for_task(dialog)
                    assert dialog.status.objectName() == "signing-warning"
                    assert dialog.keys.currentIndex() == -1
                    dialog.keys.setCurrentIndex(0)
                    dialog.approve.click()
                    assert dialog.action.isEnabled()
                    dialog.action.click()
                    if wait:
                        wait_for_task(dialog)

                queue()
                assert [dialog.table.item(i, 2).text() for i in range(3)] == [
                    "Kaydedildi"
                ] * 3, dialog.status.text()
                stop.assert_called_once()
                start.assert_called_once()
                for path in paths:
                    item = files.inspect_file(path, cancel)
                    files.verify(item, item.destination, signer, cancel)
                item.destination.unlink()
                first = files.inspect_file(sample, cancel)
                first.destination.unlink()
                queue()
                assert dialog.table.item(0, 2).text() == "Kaydedildi"
                assert dialog.table.item(1, 2).text().startswith("İmza zaten")
                assert dialog.table.item(2, 2).text() == "Atlandı"
                assert not item.destination.exists()
                assert start.call_count == stop.call_count == 2
                assert dialog.retry.isVisible()
                archive.unlink()
                dialog.retry.click()
                wait_for_task(dialog)
                assert dialog.status.objectName() == "signing-error"
                assert dialog.retry.isVisible() and dialog.remaining == paths[1:]
                archive.write_bytes(b"")
                dialog.retry.click()
                wait_for_task(dialog)
                assert [d.path for d in dialog.documents] == paths[1:]
                assert not dialog.approve.isChecked() and not dialog.action.isEnabled()
                assert dialog.keys.count() == 0 and not dialog.retry.isVisible()
                available.side_effect = [(token, (key,)), ((9, 9), (key,))]
                expect("device", lambda: files.sign(item, "demo", token, key, cancel))
                assert not item.destination.exists()
                assert not list(folder.glob(".yubiui-*"))

                # A concurrent edit, or another program creating an output,
                # must not result in a new or overwritten signature.
                def edit_during_check():
                    checksums.write_bytes(b"modified during signing")
                    return token, (key,)

                responses = iter([lambda: (token, (key,)), edit_during_check])
                available.side_effect = lambda _: next(responses)()
                expect("changed", lambda: files.sign(item, "demo", token, key, cancel))
                assert not item.destination.exists()
                item = files.inspect_file(checksums, cancel)

                def publish_elsewhere(*_):
                    item.destination.write_bytes(b"keep me")
                    return token, (key,)

                responses = iter([lambda: (token, (key,)), publish_elsewhere])
                expect("exists", lambda: files.sign(item, "demo", token, key, cancel))
                assert item.destination.read_bytes() == b"keep me"
                item.destination.unlink()
                assert not list(folder.glob(".yubiui-*"))
                available.side_effect = None
                with patch.object(files.agent, "SOCKET", folder / "missing"):
                    expect("sign", lambda: files.sign(item, "demo", token, key, cancel))
                assert not item.destination.exists()

                def wait_until_cancelled(doc, fingerprint, token, key, cancelled):
                    from yubiui.core.touch import touch_phase

                    with touch_phase("agent"):
                        if cancelled.wait(3):
                            raise files.SigningError("cancelled")
                    raise AssertionError("Missing cancellation signal")

                with patch.object(files, "sign", side_effect=wait_until_cancelled):
                    queue(wait=False)
                    deadline = time.monotonic() + 2
                    while (
                        dialog.touch_feedback.popup is None
                        and time.monotonic() < deadline
                    ):
                        QApplication.processEvents()
                        time.sleep(0.01)
                    popup = dialog.touch_feedback.popup
                    assert popup and popup.isVisible() and "1/3" in popup.context.text()
                    assert popup.detail.height() >= popup.detail.heightForWidth(
                        popup.detail.width()
                    )
                    dialog.reject()
                    assert dialog.touch_feedback.popup is None
                    wait_for_task(dialog)
                    assert dialog.cancel.is_set()
                    assert dialog.table.item(1, 2).text() == "Atlandı"
                    assert start.call_count == stop.call_count == 3
                    queue(wait=False)
                    window.signing_dialog = dialog
                    window.shutdown()
                    wait_for_task(dialog)
                    assert dialog.cancel.is_set()
                    assert start.call_count == 3
                    assert not item.destination.exists()

        finally:
            process.terminate()
            process.wait(timeout=5)
            dialog.close()
            window.shutdown()
            window.close()
    print("Detached signing, offline verification, queue and device changes: OK")


def main() -> int:
    from contextlib import ExitStack
    from unittest.mock import patch

    with tempfile.TemporaryDirectory() as folder, ExitStack() as stack:
        # Keep normal monitor scheduling but never enumerate attached devices.
        for module in ("monitor", "ops", "ssh", "ssh_agent"):
            stack.enter_context(
                patch(f"yubiui.core.{module}.list_all_devices", return_value=[])
            )

        def settings(*args):
            return QSettings(
                str(Path(folder) / "smoke.ini"), QSettings.Format.IniFormat
            )

        for module in (
            "core.i18n",
            "core.history",
            "ui.main_window",
            "ui.menu_bar",
            "ui.pages.oath",
        ):
            stack.enter_context(patch(f"yubiui.{module}.QSettings", settings))
        return run_checks()


def finish_smoke(app, window, exit_code):
    try:
        window.shutdown()
        if app.clipboard().text():
            raise AssertionError("kapanışta hassas pano temizlenmedi")
    except Exception as exc:
        print(f"SMOKE KAPANIŞ HATASI: {exc}")
        exit_code = 1
    finally:
        app.quit()
    return exit_code


def run_checks() -> int:
    check_config_constructors()

    app = QApplication(sys.argv)
    check_english_ui()
    check_ssh_agent()
    check_git_signing()
    check_finder_services()
    if tools := os.environ.get("YUBIUI_TEST_OPENSSH_BIN"):
        from unittest.mock import patch

        with patch("yubiui.core.ssh_agent.openssh_directory", return_value=Path(tools)):
            check_file_signing()
    else:
        check_file_signing()
    check_demo_screenshots()
    check_discovery_retry()
    check_device_identity()
    check_device_permission_error()
    check_openpgp_show()
    check_fido_info_without_pin()
    check_apple_passwords_csv()
    check_piv_recovery_values()
    check_confirmation_dialog()
    check_management_key_dialog()
    check_oath_snapshot_touch()
    check_oath_calculate_ui()
    check_oath_copy_validity()
    check_run_op_dialog_lifecycle()
    check_write_state_guards()
    check_otp_backup_dialog()
    check_piv_error_handling()
    check_piv_generation_rollback()
    check_run_op_preserves_disabled_buttons()
    check_ssh_pin_transport()
    check_ssh_fd_error_cleanup()
    check_ssh_device_and_publish_guards()
    check_quick_totp_palette()
    check_recovery_profile()
    check_recovery_wizard()
    check_clipboard_pending_cleanup()
    check_history_store()
    check_diagnostics()
    check_login_item()
    check_bundle_validation()
    check_qr_import()
    check_legal_notices()
    check_login_item_ui()
    check_worker_shutdown()
    copy_one_time_code("123456", int(time.time()) + 1)
    assert app.clipboard().text() == "123456"
    window = MainWindow()
    window.show()

    # Give the event loop time for the monitor's first poll.
    from PySide6.QtCore import QTimer

    exit_code = 0

    def exercise() -> None:
        nonlocal exit_code
        try:
            assert app.clipboard().text() == "", (
                "süresi dolan tek kullanımlık kod panoda kalmamalı"
            )
            print("tek kullanımlık kodun panodan temizlenmesi: OK")
            assert window.monitor.device is None
            sidebar = window.sidebar
            for index in range(sidebar.count()):
                sidebar.setCurrentRow(index)
                app.processEvents()
                page = window.pages[index]
                assert page.stack.currentWidget() is page.placeholder, page.title
            print("sayfa geçişleri + görünüm durumu: OK (cihaz yok)")
            app.processEvents()
            assert "takılı değil" in window.device_status.text()
            print("durum çubuğu: OK")
            assert window.sidebar.item(0).sizeHint().height() == 40
            piv_page = next(page for page in window.pages if page.title == "PIV")
            assert piv_page.table.columnWidth(2) == 120
            oath_page = next(
                page for page in window.pages if page.title == "Authenticator"
            )
            assert oath_page.calculate_btn.objectName() == "primary"
            print("kenar çubuğu + PIV sütunu + ana eylem stilleri: OK")
            app.processEvents()
            assert window.monitor.device is None
            assert window.menu_bar.status_action.text() == "YubiKey takılı değil"
            assert not window.menu_bar.tray.icon().isNull()
            assert window.menu_bar.tray.icon().isMask()
            oath_page = next(
                page for page in window.pages if page.title == "Authenticator"
            )
            oath_page._connected = ConnectedDevice("menu-test", "Test")
            oath_page._show(
                {
                    "device_id": "menu-test",
                    "has_key": False,
                    "locked": False,
                    "credentials": [
                        {
                            "id": b"menu-test",
                            "issuer": "Örnek",
                            "name": "Hızlı",
                            "type": "TOTP",
                            "period": 30,
                            "touch": False,
                            "code": "654321",
                            "valid_to": int(time.time()) + 20,
                        }
                    ],
                }
            )
            show_codes = window.menu_bar.show_codes_action.isChecked()
            window.menu_bar._toggle_show_codes(True)
            try:
                quick_action = window.menu_bar.totp_menu.actions()[0]
                assert "654321" in quick_action.text(), quick_action.text()
                quick_action.setEnabled(True)
                quick_action.trigger()
                assert app.clipboard().text() == "654321", (
                    "hızlı TOTP panoya kopyalanmadı"
                )
                window.menu_bar._toggle_show_codes(False)
                assert "654321" not in window.menu_bar.totp_menu.actions()[0].text()
            finally:
                window.menu_bar._toggle_show_codes(show_codes)
            print("menü çubuğu durumu + hızlı TOTP kopyalama ve gizleme: OK")

            # Device removal must clear transient PIN/password-protected data.
            fido_page = next(page for page in window.pages if page.title == "FIDO2")
            fido_page._fill_tree(
                [
                    {
                        "rp_id": "example.com",
                        "user_name": "u",
                        "display_name": "",
                        "cred_id": b"\x01" * 48,
                    }
                ]
            )
            assert fido_page.tree.topLevelItemCount() == 1
            fido_page.set_device(None)
            assert fido_page.tree.topLevelItemCount() == 0, (
                "cihaz çıkarılınca passkey ağacı temizlenmeli"
            )
            oath_page = next(
                page for page in window.pages if page.title == "Authenticator"
            )
            oath_page._access_key = b"transient-key"
            oath_page.set_device(None)
            assert oath_page._access_key is None, "OATH erişim anahtarı unutulmalı"
            menu_actions = window.menu_bar.totp_menu.actions()
            assert menu_actions and menu_actions[0].text() == "YubiKey takılı değil", [
                action.text() for action in menu_actions
            ]
            pgp_page = next(page for page in window.pages if page.title == "OpenPGP")
            pgp_page._occupied.add(1)
            pgp_page.set_device(None)
            assert not pgp_page._occupied
            window._open_page("PIV")
            assert window.pages[window.sidebar.currentRow()].title == "PIV"
            print("cihaz çıkarma + geçici veri temizliği + denetim gezinmesi: OK")
        except Exception as exc:  # noqa: BLE001
            print(f"SMOKE TEST HATASI: {exc}")
            exit_code = 1
        finally:
            exit_code = finish_smoke(app, window, exit_code)

    QTimer.singleShot(2500, exercise)
    app.exec()
    print("smoke test bitti")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
