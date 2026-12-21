"""Generate OpenSSH security keys; pass PINs through a dedicated askpass FD."""

import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path

from PySide6.QtCore import QCoreApplication
from yubikit.device import list_all_devices

from .ops import device_fingerprint
from .touch import touch_phase


def build_sk_command(
    key_type: str,
    path: Path,
    comment: str,
    application: str,
    resident: bool,
    verify_required: bool,
) -> list[str]:
    if key_type not in ("ed25519-sk", "ecdsa-sk"):
        raise ValueError(
            QCoreApplication.translate(
                "SshKeyGeneration", "Desteklenmeyen FIDO2 SSH anahtar tipi."
            )
        )
    if not re.fullmatch(r"[A-Za-z0-9._@-]+", application):
        raise ValueError(
            QCoreApplication.translate(
                "SshKeyGeneration",
                "Uygulama adı yalnızca harf, sayı ve . _ @ - içerebilir.",
            )
        )
    if "\n" in comment or "\r" in comment:
        raise ValueError(
            QCoreApplication.translate(
                "SshKeyGeneration", "SSH yorumu satır sonu içeremez."
            )
        )
    command = [
        "ssh-keygen",
        "-q",
        "-t",
        key_type,
        "-f",
        str(path),
        "-N",
        "",
        "-C",
        comment,
        "-O",
        f"application=ssh:{application}",
    ]
    if resident:
        command.extend(["-O", "resident"])
    if verify_required:
        command.extend(["-O", "verify-required"])
    return command


def _require_selected_device(fingerprint: str) -> None:
    devices = list_all_devices()
    if len(devices) != 1 or device_fingerprint(devices[0]) != fingerprint:
        raise RuntimeError(
            QCoreApplication.translate(
                "SshKeyGeneration",
                "FIDO2 SSH üretimi için yalnızca işlemi başlatan YubiKey takılı kalmalı. Bağlı cihaz değiştiği için işlem durduruldu.",
            )
        )


def generate_fido_ssh_key(device, values: dict, pin: str) -> dict:
    expected_fingerprint = device_fingerprint(device)
    _require_selected_device(expected_fingerprint)
    path = Path(values["path"]).expanduser().absolute()
    public_path = Path(str(path) + ".pub")
    if path.exists() or public_path.exists():
        raise RuntimeError(
            QCoreApplication.translate(
                "SshKeyGeneration",
                "Hedef private key veya .pub dosyası zaten var; üzerine yazılmadı.",
            )
        )
    try:
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=False)
    except FileExistsError:
        if not path.parent.is_dir():
            raise
    else:
        path.parent.chmod(0o700)

    with tempfile.TemporaryDirectory(
        prefix=".yubiui-ssh-", dir=path.parent
    ) as staging_dir:
        staged_path = Path(staging_dir) / "credential"
        staged_public_path = Path(str(staged_path) + ".pub")
        command = build_sk_command(
            values["key_type"],
            staged_path,
            values["comment"],
            values["application"],
            values["resident"],
            values["verify_required"],
        )
        with tempfile.TemporaryDirectory(prefix="yubiui-askpass-") as temp_dir:
            read_fd, write_fd = os.pipe()
            try:
                try:
                    os.write(write_fd, pin.encode("utf-8") + b"\n")
                finally:
                    os.close(write_fd)
                askpass = Path(temp_dir) / "askpass.sh"
                askpass.write_text(
                    "#!/bin/sh\n"
                    f"IFS= read -r pin <&{read_fd}\n"
                    "printf '%s\\n' \"$pin\"\n",
                    encoding="utf-8",
                )
                askpass.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
                env = os.environ.copy()
                env.update(
                    {
                        "SSH_ASKPASS": str(askpass),
                        "SSH_ASKPASS_REQUIRE": "force",
                        "DISPLAY": "yubiui:0",
                    }
                )
                with touch_phase("fido"):
                    completed = subprocess.run(
                        command,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        env=env,
                        timeout=180,
                        check=False,
                        pass_fds=(read_fd,),
                    )
            except subprocess.TimeoutExpired:
                raise RuntimeError(
                    QCoreApplication.translate(
                        "SshKeyGeneration",
                        "ssh-keygen zaman aşımına uğradı; cihaz dokunması/PIN'i tamamlanmadı.",
                    )
                ) from None
            finally:
                os.close(read_fd)
            if completed.returncode != 0:
                output = completed.stdout.strip()
                error = output or QCoreApplication.translate(
                    "SshKeyGeneration", "Bilinmeyen OpenSSH hatası"
                )
                raise RuntimeError(
                    QCoreApplication.translate(
                        "SshKeyGeneration", "ssh-keygen anahtar üretemedi:\n{0}"
                    ).format(error)
                )

        _require_selected_device(expected_fingerprint)
        if not staged_path.is_file():
            raise RuntimeError(
                QCoreApplication.translate(
                    "SshKeyGeneration",
                    "ssh-keygen private key referansını oluşturmadı.",
                )
            )
        staged_path.chmod(stat.S_IRUSR | stat.S_IWUSR)
        public_key = staged_public_path.read_text(encoding="utf-8").strip()
        published_public = False
        try:
            os.link(staged_public_path, public_path)
            published_public = True
            os.link(staged_path, path)
        except Exception as exc:
            cleanup_error = None
            if published_public:
                try:
                    public_path.unlink()
                except OSError as unlink_error:
                    cleanup_error = unlink_error
            if cleanup_error is not None:
                raise RuntimeError(
                    QCoreApplication.translate(
                        "SshKeyGeneration",
                        "Anahtar dosyaları hedefe aktarılamadı; oluşturulan .pub dosyası da temizlenemedi. Elle kaldırın: {0}",
                    ).format(public_path)
                ) from cleanup_error
            if isinstance(exc, FileExistsError):
                raise RuntimeError(
                    QCoreApplication.translate(
                        "SshKeyGeneration",
                        "Hedef dosya işlem sırasında oluşturuldu; üzerine yazılmadı.",
                    )
                ) from None
            raise

    config = QCoreApplication.translate(
        "SshKeyGeneration",
        "Host sunucu-adiniz\n"
        "    HostName sunucu.example.com\n"
        "    User kullanici\n"
        "    IdentityFile {0}\n"
        "    IdentitiesOnly yes",
    ).format(path)
    return {
        "path": str(path),
        "public_path": str(public_path),
        "public_key": public_key,
        "config": config,
        "resident": values["resident"],
    }
