"""Generate page screenshots for design review using the offscreen backend."""

import argparse
import base64
import hashlib
import os
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QCoreApplication, QTimer
from PySide6.QtWidgets import QApplication
from yubikit.core import TRANSPORT
from yubikit.management import CAPABILITY
from yubikit.openpgp import KEY_REF, PIN_POLICY, PwStatus

from yubiui.core.file_signing import Document, Signer
from yubiui.core.git_signing import Repository
from yubiui.core.i18n import install_translators
from yubiui.core.monitor import ConnectedDevice
from yubiui.core.ssh_agent import EC, ED, PublicKey, Report, public_key
from yubiui.ui.file_signing import FileSigningDialog
from yubiui.ui.main_window import MainWindow
from yubiui.ui.pages.piv import SLOTS
from yubiui.ui.theme import apply_theme
from yubiui.ui.touch import TouchPopup


def populate_demo(window: MainWindow) -> None:
    """Fill every page with synthetic data and never access a real device."""
    dashboard, security, oath, piv, otp, fido, openpgp, advanced, ssh_agent = (
        window.pages
    )
    demo_device = ConnectedDevice("demo-device", "YubiKey 5C NFC")
    window.monitor._device = demo_device
    window.monitor.changed.emit(demo_device)

    capabilities = (
        CAPABILITY.OTP
        | CAPABILITY.U2F
        | CAPABILITY.FIDO2
        | CAPABILITY.OATH
        | CAPABILITY.PIV
        | CAPABILITY.OPENPGP
    )
    usb_capabilities = capabilities | int(CAPABILITY.HSMAUTH | CAPABILITY.FIDO_CCID)
    info = SimpleNamespace(
        serial="00000000",
        version_name="5.8.0",
        form_factor=SimpleNamespace(name="USB_C_KEYCHAIN"),
        is_fips=False,
        pin_complexity=False,
        supported_capabilities={
            TRANSPORT.USB: usb_capabilities,
            TRANSPORT.NFC: capabilities,
        },
    )
    dashboard._show((demo_device.name, info))

    security._show(
        [
            {
                "level": "good",
                "title": QCoreApplication.translate(
                    "SecurityAudit", "PIV yönetim anahtarı özel"
                ),
                "detail": QCoreApplication.translate(
                    "SecurityAudit", "Varsayılan yönetim anahtarı kullanılmıyor."
                ),
                "target": "PIV",
            },
            {
                "level": "good",
                "title": QCoreApplication.translate(
                    "SecurityAudit", "FIDO2 PIN ayarlı"
                ),
                "detail": QCoreApplication.translate(
                    "SecurityAudit", "Passkey yönetimi PIN ile korunuyor."
                ),
                "target": "FIDO2",
            },
            {
                "level": "info",
                "title": QCoreApplication.translate(
                    "SecurityAudit", "OATH erişim parolası yok"
                ),
                "detail": QCoreApplication.translate(
                    "SecurityAudit",
                    "Hesap listesine erişimi sınırlamak için parola ayarlanabilir.",
                ),
                "target": "Authenticator",
            },
        ]
    )

    now = int(time.time())
    oath._favorites = {oath._credential_id({"id": b"demo-personal"})}
    oath._show(
        {
            "device_id": demo_device.fingerprint,
            "has_key": False,
            "locked": False,
            "credentials": [
                {
                    "id": b"demo-personal",
                    "issuer": "Example",
                    "name": "demo@example.com",
                    "type": "TOTP",
                    "period": 30,
                    "touch": False,
                    "code": "123456",
                    "valid_to": now + 25,
                },
                {
                    "id": b"demo-workstation",
                    "issuer": "Example",
                    "name": "workstation",
                    "type": "TOTP",
                    "period": 30,
                    "touch": True,
                    "code": "654321",
                    "valid_to": now + 18,
                },
            ],
        }
    )

    pin = SimpleNamespace(attempts_remaining=3, total_attempts=3, default_value=False)
    management = SimpleNamespace(
        key_type=SimpleNamespace(name="AES256"), default_value=False
    )
    certificates = []
    for index, (_slot, label) in enumerate(SLOTS):
        occupied = index == 0
        certificates.append(
            (
                QCoreApplication.translate("PivPage", label),
                "CN=yubiUI Demo" if occupied else None,
                "2028-01-01" if occupied else None,
                600 if occupied else None,
            )
        )
    piv._show((pin, pin, management, certificates))
    otp._show(("5.8.0", [(True, True), (False, False)]))

    fido._show(
        (
            {
                "versions": ["FIDO_2_0", "FIDO_2_1"],
                "options": {"clientPin": True, "rk": True},
            },
            (8, 8),
        )
    )
    fido._fill_tree(
        [
            {
                "rp_id": "example.com",
                "user_name": "demo@example.com",
                "display_name": "Demo User",
                "cred_id": b"demo-credential",
            }
        ]
    )

    status = PwStatus(
        pin_policy_user=PIN_POLICY.ONCE,
        max_len_user=127,
        max_len_reset=127,
        max_len_admin=127,
        attempts_user=3,
        attempts_reset=3,
        attempts_admin=3,
    )
    openpgp._show(
        (
            (3, 4),
            status,
            12,
            [
                {
                    "ref": KEY_REF.SIG,
                    "label": QCoreApplication.translate("OpenPgpPage", "İmza"),
                    "occupied": True,
                    "status": QCoreApplication.translate(
                        "OpenPgpPage", "Cihazda üretilmiş"
                    ),
                    "algorithm": "Ed25519",
                    "touch": QCoreApplication.translate(
                        "OpenPgpPage", "Her kullanımda"
                    ),
                    "fingerprint": "AB" * 20,
                    "created": "2026-01-01",
                }
            ],
            {
                "name": "yubiUI Demo",
                "login": "demo@example.com",
                "url": "https://example.com",
            },
        )
    )

    ssh_agent._show(
        Report(
            firmware="5.8.0",
            piv=True,
            candidates=(EC, ED),
            client="/opt/homebrew/bin/ssh",
            version="OpenSSH_10.6p2",
            supported=(ED,),
            agent="0.2.0",
            socket=True,
            keys=(PublicKey(ED, "SHA256:DemoFingerprintForPreviewOnly", ""),),
            read_failed=False,
        )
    )
    advanced._show(
        (
            {
                "version": "5.8.0",
                "locked": False,
                "supported": {
                    TRANSPORT.USB.name: usb_capabilities,
                    TRANSPORT.NFC.name: capabilities,
                },
                "enabled": {
                    TRANSPORT.USB.name: usb_capabilities,
                    TRANSPORT.NFC.name: capabilities,
                },
            },
            {
                "options": {"alwaysUv": False, "clientPin": True},
                "min_pin_length": 4,
            },
        )
    )


def capture_demo(
    output_dir: Path, language: str, theme: str, page_name: str | None = None
) -> list[Path]:
    """Capture sanitized English/Turkish preview images without device access."""
    app = QApplication.instance()
    if app is None:
        raise RuntimeError("A QApplication instance is required")
    install_translators(app, language)
    apply_theme(app)
    output_dir.mkdir(parents=True, exist_ok=True)
    with patch("yubiui.ui.main_window.DeviceMonitor.start", lambda self: None):
        window = MainWindow()
    for page in window.pages:
        page.refresh = lambda: None
    populate_demo(window)
    window.resize(980, 640)
    window.show()
    app.processEvents()

    targets = ((0, "overview"), (2, "authenticator"), (8, "ssh-agent"))
    if page_name is not None:
        targets = tuple((index, name) for index, name in targets if name == page_name)
    paths = []
    for index, name in targets:
        if name == "ssh-agent":
            window.resize(980, 740)
        window.sidebar.setCurrentRow(index)
        app.processEvents()
        path = output_dir / f"yubiui-{name}-{theme}-{language}.png"
        if not window.grab().save(str(path)):
            raise RuntimeError(f"Could not save demo screenshot: {path}")
        paths.append(path)
    if page_name == "git-signing":
        window.show_git_signing()
        dialog = window.signing_dialog
        blob = len(ED).to_bytes(4, "big") + ED.encode() + bytes(400)
        key = public_key(ED + " " + base64.b64encode(blob).decode())
        dialog._opened(
            Repository(Path("/Projects/example"), (0, 1), b"", "", ("user.signingkey",))
        )
        dialog._loaded(
            ((0, 0), (key,), SimpleNamespace(client="/opt/homebrew/bin/ssh"))
        )
        dialog.keys.setCurrentIndex(0)
        dialog.commits.setChecked(True)
        app.processEvents()
        path = output_dir / f"yubiui-git-signing-{theme}-{language}.png"
        if not dialog.grab().save(str(path)):
            raise RuntimeError(f"Could not save demo screenshot: {path}")
        paths.append(path)
        dialog.reject()
    if page_name == "touch":
        popup = TouchPopup(window, "agent", " · 1/3")
        popup.show()
        app.processEvents()
        popup.art.pulse.setCurrentTime(540)
        path = output_dir / f"yubiui-touch-{theme}-{language}.png"
        if not popup.grab().save(str(path)):
            raise RuntimeError(f"Could not save demo screenshot: {path}")
        paths.append(path)
        popup.close()
    for name in ("file-signing", "file-verification"):
        if page_name and name != page_name:
            continue
        signing = name == "file-signing"
        with patch("yubiui.ui.file_signing.TrustedSigners.entries", return_value=[]):
            dialog = FileSigningDialog(window, signing)
        dialog.resize(860, 640)
        names = (
            ("demo.dmg", "demo-source.tar.gz", "SHA256SUMS.txt")
            if signing
            else ("manual.pdf",)
        )
        dialog._loaded(
            [
                Document(
                    Path("/Downloads") / filename,
                    (0, 0, size, 0, 0),
                    hashlib.sha256(filename.encode()).hexdigest(),
                )
                for filename, size in zip(names, (39502594, 598174, 176))
            ]
        )
        key = PublicKey(ED, "SHA256:DemoFingerprintForPreviewOnly", "")
        if signing:
            dialog._keys_loaded(
                (
                    (0, 0),
                    (key,),
                    SimpleNamespace(
                        version="OpenSSH_10.6p2",
                        client="/opt/homebrew/bin/ssh",
                        agent="0.2.0",
                    ),
                )
            )
        else:
            dialog.trusted.setText("/Documents/trusted.pub")
            dialog._signer_loaded(Signer(key))
        dialog.show()
        app.processEvents()
        path = output_dir / f"yubiui-{name}-{theme}-{language}.png"
        if not dialog.grab().save(str(path)):
            raise RuntimeError(f"Could not save demo screenshot: {path}")
        paths.append(path)
        dialog.close()
    window.shutdown()
    window.close()
    return paths


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--demo",
        action="store_true",
        help="capture sanitized preview images without accessing a YubiKey",
    )
    parser.add_argument("--output", type=Path, help="directory for generated images")
    parser.add_argument(
        "--page",
        choices=(
            "overview",
            "authenticator",
            "ssh-agent",
            "file-signing",
            "file-verification",
            "touch",
            "git-signing",
        ),
        help="capture only one preview page (default: all)",
    )
    args = parser.parse_args()
    output_dir = args.output or Path(tempfile.mkdtemp(prefix="yubiui-screenshots-"))
    app = QApplication(sys.argv)
    app.setApplicationName("yubiUI")
    language = install_translators(app)
    theme = os.environ.get("YUBIUI_THEME", "auto")
    apply_theme(app)
    if args.demo:
        for path in capture_demo(output_dir, language, theme, args.page):
            print(path)
        return 0

    window = MainWindow()
    window.resize(980, 640)
    window.show()

    def shoot() -> None:
        theme = os.environ.get("YUBIUI_THEME", "auto")
        for index, page in enumerate(window.pages):
            window.sidebar.setCurrentRow(index)
            app.processEvents()
            deadline = time.monotonic() + 8
            while page.is_busy and time.monotonic() < deadline:
                app.processEvents()
                time.sleep(0.05)
            app.processEvents()
            if page.is_busy:
                raise RuntimeError(
                    f"{page.title} ekran görüntüsü için zamanında yüklenmedi"
                )
            window.grab().save(str(output_dir / f"yubiui_{theme}_{index}.png"))
        window.shutdown()
        app.quit()

    QTimer.singleShot(2500, shoot)
    app.exec()
    print(f"ekran görüntüleri alındı: {output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
