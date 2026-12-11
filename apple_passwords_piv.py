"""Save PIV recovery values through an Apple Passwords CSV import."""

import csv
import getpass
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from PySide6.QtCore import QCoreApplication

from yubiui.core.i18n import install_translators

CSV_FIELDS = ["Title", "URL", "Username", "Password", "Notes", "OTPAuth"]
PLACEHOLDER_URL = "http://localhost"


def validate_recovery_values(values: dict[str, str]) -> dict[str, str]:
    pin = values["pin"].strip()
    puk = values["puk"].strip()
    management_key = "".join(values["management_key"].split()).replace(":", "")
    if len(pin) != 8 or not pin.isascii() or not pin.isdigit():
        raise ValueError(
            QCoreApplication.translate(
                "ApplePasswordsImport", "PIV PIN 8 rakamdan oluşmalı."
            )
        )
    if len(puk) != 8 or not puk.isascii() or not puk.isdigit():
        raise ValueError(
            QCoreApplication.translate(
                "ApplePasswordsImport", "PIV PUK 8 rakamdan oluşmalı."
            )
        )
    if pin == puk:
        raise ValueError(
            QCoreApplication.translate(
                "ApplePasswordsImport", "PIN ve PUK farklı olmalı."
            )
        )
    try:
        key_bytes = bytes.fromhex(management_key)
    except ValueError:
        raise ValueError(
            QCoreApplication.translate(
                "ApplePasswordsImport", "Yönetim anahtarı hexadecimal olmalı."
            )
        ) from None
    if len(key_bytes) != 32:
        raise ValueError(
            QCoreApplication.translate(
                "ApplePasswordsImport",
                "Yönetim anahtarı 32 bayt / 64 hexadecimal karakter olmalı.",
            )
        )
    return {"pin": pin, "puk": puk, "management_key": management_key}


def prompt_recovery_values() -> dict[str, str]:
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise RuntimeError(
            QCoreApplication.translate(
                "ApplePasswordsImport",
                "Değerler yalnızca etkileşimli terminalde gizli girişle alınır.",
            )
        )
    return validate_recovery_values(
        {
            "pin": getpass.getpass(
                QCoreApplication.translate("ApplePasswordsImport", "PIV PIN (gizli): ")
            ),
            "puk": getpass.getpass(
                QCoreApplication.translate("ApplePasswordsImport", "PIV PUK (gizli): ")
            ),
            "management_key": getpass.getpass(
                QCoreApplication.translate(
                    "ApplePasswordsImport", "AES-256 yönetim anahtarı (gizli): "
                )
            ),
        }
    )


def write_recovery_csv(path: Path, values: dict[str, str]) -> None:
    values = validate_recovery_values(values)
    entries = (
        ("pin", "PIV PIN", "YubiKey 2 - PIV PIN"),
        ("puk", "PIV PUK", "YubiKey 2 - PIV PUK"),
        (
            "management_key",
            QCoreApplication.translate("ApplePasswordsImport", "PIV yönetim anahtarı"),
            QCoreApplication.translate(
                "ApplePasswordsImport", "YubiKey 2 - PIV yönetim anahtarı"
            ),
        ),
    )
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=CSV_FIELDS, lineterminator="\r\n")
        writer.writeheader()
        for key, label, title in entries:
            writer.writerow(
                {
                    "Title": title,
                    "URL": PLACEHOLDER_URL,
                    "Username": f"YubiKey2-{label.replace(' ', '-')}",
                    "Password": values[key],
                    "Notes": (
                        QCoreApplication.translate(
                            "ApplePasswordsImport",
                            "İkinci test YubiKey için {0}. Web hesabı değildir; localhost yalnızca içe aktarma alanını doldurur.",
                        ).format(label)
                    ),
                    "OTPAuth": "",
                }
            )


def open_import(path: Path) -> None:
    subprocess.run(["open", "-a", "Passwords"], check=True)
    subprocess.run(["open", "-R", str(path)], check=True)


def main() -> int:
    app = QCoreApplication.instance() or QCoreApplication(sys.argv)
    app.setApplicationName("yubiUI")
    install_translators(app)
    try:
        values = prompt_recovery_values()
    except (EOFError, KeyboardInterrupt):
        print(
            QCoreApplication.translate(
                "ApplePasswordsImport", "İptal edildi; CSV oluşturulmadı."
            )
        )
        return 1
    directory = Path(tempfile.mkdtemp(prefix="yubiui-apple-passwords-"))
    path = directory / "yubiui-piv-recovery.csv"
    try:
        write_recovery_csv(path, values)
        open_import(path)
        print(
            QCoreApplication.translate(
                "ApplePasswordsImport",
                "Apple Passwords açıldı. File → Import Passwords from File adımını seçip Finder'da gösterilen yubiui-piv-recovery.csv dosyasını içe aktarın.",
            )
        )
        print(
            QCoreApplication.translate(
                "ApplePasswordsImport",
                "localhost yalnızca içe aktarma alanıdır; web hesabı değildir.",
            )
        )
        input(
            QCoreApplication.translate(
                "ApplePasswordsImport",
                "İçe aktarma tamamlandıysa Enter'a basın; geçici CSV silinecek: ",
            )
        )
        print(QCoreApplication.translate("ApplePasswordsImport", "Geçici CSV silindi."))
        return 0
    except (OSError, subprocess.CalledProcessError) as exc:
        print(
            QCoreApplication.translate(
                "ApplePasswordsImport", "Apple Passwords açılamadı: {0}"
            ).format(type(exc).__name__)
        )
        return 1
    except (EOFError, KeyboardInterrupt):
        print(
            QCoreApplication.translate(
                "ApplePasswordsImport", "Kullanıcı iptal etti; geçici CSV silinecek."
            )
        )
        return 1
    finally:
        path.unlink(missing_ok=True)
        try:
            directory.rmdir()
        except OSError:
            pass


if __name__ == "__main__":
    sys.exit(main())
