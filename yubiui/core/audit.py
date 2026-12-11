"""Read-only security audit across YubiKey applications."""

from datetime import datetime, timezone

from PySide6.QtCore import QT_TRANSLATE_NOOP, QCoreApplication
from yubikit.core.fido import FidoConnection
from yubikit.core.smartcard import SmartCardConnection
from yubikit.ctap2 import ClientPin, Ctap2Session
from yubikit.oath import OathSession
from yubikit.openpgp import KEY_REF, UIF, OpenPgpSession
from yubikit.piv import SLOT, PivSession

PIV_SLOTS = [SLOT.AUTHENTICATION, SLOT.SIGNATURE, SLOT.KEY_MANAGEMENT, SLOT.CARD_AUTH]
OPENPGP_SLOTS = [
    (KEY_REF.SIG, QT_TRANSLATE_NOOP("SecurityAudit", "İmza")),
    (KEY_REF.DEC, QT_TRANSLATE_NOOP("SecurityAudit", "Şifreleme")),
    (KEY_REF.AUT, QT_TRANSLATE_NOOP("SecurityAudit", "Kimlik doğrulama")),
]


def security_audit(device) -> list[dict]:
    checks = []

    def add(level: str, title: str, detail: str, target: str) -> None:
        checks.append(
            {"level": level, "title": title, "detail": detail, "target": target}
        )

    try:
        with device.open_connection(SmartCardConnection) as conn:
            with PivSession(conn) as piv:
                pin = piv.get_pin_metadata()
                puk = piv.get_puk_metadata()
                mgmt = piv.get_management_key_metadata()
                for label, metadata in (("PIN", pin), ("PUK", puk)):
                    if metadata.default_value:
                        add(
                            "risk",
                            QCoreApplication.translate(
                                "SecurityAudit", "PIV {0} varsayılan"
                            ).format(label),
                            QCoreApplication.translate(
                                "SecurityAudit",
                                "Varsayılan {0} herkes tarafından bilinir; değiştirin.",
                            ).format(label),
                            "PIV",
                        )
                    else:
                        add(
                            "good",
                            QCoreApplication.translate(
                                "SecurityAudit", "PIV {0} değiştirilmiş"
                            ).format(label),
                            QCoreApplication.translate(
                                "SecurityAudit", "Özel bir {0} kullanılıyor."
                            ).format(label),
                            "PIV",
                        )
                if mgmt.default_value:
                    add(
                        "risk",
                        QCoreApplication.translate(
                            "SecurityAudit", "PIV yönetim anahtarı varsayılan"
                        ),
                        QCoreApplication.translate(
                            "SecurityAudit",
                            "Anahtar ve sertifika yönetimi için özel bir yönetim anahtarı belirleyin.",
                        ),
                        "PIV",
                    )
                else:
                    add(
                        "good",
                        QCoreApplication.translate(
                            "SecurityAudit", "PIV yönetim anahtarı özel"
                        ),
                        QCoreApplication.translate(
                            "SecurityAudit",
                            "Varsayılan yönetim anahtarı kullanılmıyor.",
                        ),
                        "PIV",
                    )
                if pin.attempts_remaining <= 1:
                    add(
                        "risk",
                        QCoreApplication.translate(
                            "SecurityAudit", "PIV PIN kilidine yakın"
                        ),
                        QCoreApplication.translate(
                            "SecurityAudit", "Yalnızca {0} deneme hakkı kaldı."
                        ).format(pin.attempts_remaining),
                        "PIV",
                    )
                now = datetime.now(timezone.utc)
                for slot in PIV_SLOTS:
                    try:
                        cert = piv.get_certificate(slot)
                    except Exception:
                        continue
                    days = (cert.not_valid_after_utc - now).days
                    if days < 0:
                        add(
                            "risk",
                            QCoreApplication.translate(
                                "SecurityAudit", "PIV {0} sertifikası süresi dolmuş"
                            ).format(slot.name),
                            cert.subject.rfc4514_string(),
                            "PIV",
                        )
                    elif days <= 30:
                        add(
                            "warning",
                            QCoreApplication.translate(
                                "SecurityAudit", "PIV {0} sertifikası yakında dolacak"
                            ).format(slot.name),
                            QCoreApplication.translate(
                                "SecurityAudit", "{0} gün kaldı · {1}"
                            ).format(days, cert.subject.rfc4514_string()),
                            "PIV",
                        )
    except Exception as exc:
        add(
            "info",
            QCoreApplication.translate("SecurityAudit", "PIV denetlenemedi"),
            str(exc),
            "PIV",
        )

    try:
        with device.open_connection(FidoConnection) as conn:
            with Ctap2Session(conn) as ctap:
                info = ctap.get_info()
                options = info.get("options", {})
                if options.get("clientPin"):
                    add(
                        "good",
                        QCoreApplication.translate("SecurityAudit", "FIDO2 PIN ayarlı"),
                        QCoreApplication.translate(
                            "SecurityAudit", "Passkey yönetimi PIN ile korunuyor."
                        ),
                        "FIDO2",
                    )
                    with ClientPin(ctap) as client_pin:
                        remaining, _total = client_pin.get_pin_retries()
                    if remaining <= 2:
                        add(
                            "warning",
                            QCoreApplication.translate(
                                "SecurityAudit", "FIDO2 PIN denemeleri az"
                            ),
                            QCoreApplication.translate(
                                "SecurityAudit", "{0} deneme hakkı kaldı."
                            ).format(remaining),
                            "FIDO2",
                        )
                else:
                    add(
                        "risk",
                        QCoreApplication.translate(
                            "SecurityAudit", "FIDO2 PIN ayarlı değil"
                        ),
                        QCoreApplication.translate(
                            "SecurityAudit",
                            "Passkey yönetimi ve kullanıcı doğrulaması için PIN belirleyin.",
                        ),
                        "FIDO2",
                    )
                if options.get("rk"):
                    add(
                        "good",
                        QCoreApplication.translate(
                            "SecurityAudit", "Resident key desteği açık"
                        ),
                        QCoreApplication.translate(
                            "SecurityAudit",
                            "Cihazda discoverable passkey saklanabilir.",
                        ),
                        "FIDO2",
                    )
                if not options.get("alwaysUv", False):
                    add(
                        "info",
                        QCoreApplication.translate(
                            "SecurityAudit", "FIDO2 Always UV kapalı"
                        ),
                        QCoreApplication.translate(
                            "SecurityAudit",
                            "İstenirse her işlemde kullanıcı doğrulaması zorunlu kılınabilir.",
                        ),
                        QCoreApplication.translate("SecurityAudit", "Gelişmiş"),
                    )
                if info.get("min_pin_length", 4) < 4:
                    add(
                        "warning",
                        QCoreApplication.translate(
                            "SecurityAudit", "FIDO2 minimum PIN uzunluğu düşük"
                        ),
                        QCoreApplication.translate(
                            "SecurityAudit", "En az dört karakter önerilir."
                        ),
                        QCoreApplication.translate("SecurityAudit", "Gelişmiş"),
                    )
    except Exception as exc:
        add(
            "info",
            QCoreApplication.translate("SecurityAudit", "FIDO2 denetlenemedi"),
            str(exc),
            "FIDO2",
        )

    try:
        with device.open_connection(SmartCardConnection) as conn:
            with OathSession(conn) as oath:
                if oath.has_key:
                    add(
                        "good",
                        QCoreApplication.translate(
                            "SecurityAudit", "OATH erişim parolası ayarlı"
                        ),
                        QCoreApplication.translate(
                            "SecurityAudit",
                            "Authenticator hesapları erişim parolasıyla korunuyor.",
                        ),
                        "Authenticator",
                    )
                else:
                    add(
                        "info",
                        QCoreApplication.translate(
                            "SecurityAudit", "OATH erişim parolası yok"
                        ),
                        QCoreApplication.translate(
                            "SecurityAudit",
                            "Hesap listesine erişimi sınırlamak için parola ayarlanabilir.",
                        ),
                        "Authenticator",
                    )
    except Exception as exc:
        add(
            "info",
            QCoreApplication.translate("SecurityAudit", "OATH denetlenemedi"),
            str(exc),
            "Authenticator",
        )

    try:
        with device.open_connection(SmartCardConnection) as conn:
            with OpenPgpSession(conn) as pgp:
                status = pgp.get_pin_status()
                if status.attempts_user <= 1 or status.attempts_admin <= 1:
                    add(
                        "risk",
                        QCoreApplication.translate(
                            "SecurityAudit", "OpenPGP PIN kilidine yakın"
                        ),
                        QCoreApplication.translate(
                            "SecurityAudit", "Kullanıcı: {0}, admin: {1} deneme kaldı."
                        ).format(status.attempts_user, status.attempts_admin),
                        "OpenPGP",
                    )
                key_info = pgp.get_key_information()
                for ref, label in OPENPGP_SLOTS:
                    label = QCoreApplication.translate("SecurityAudit", label)
                    if not key_info.get(ref):
                        continue
                    try:
                        uif = pgp.get_uif(ref)
                        if uif == UIF.OFF:
                            add(
                                "info",
                                QCoreApplication.translate(
                                    "SecurityAudit", "OpenPGP {0} dokunması kapalı"
                                ).format(label),
                                QCoreApplication.translate(
                                    "SecurityAudit",
                                    "Anahtar kullanımında fiziksel dokunma isteğe bağlı.",
                                ),
                                "OpenPGP",
                            )
                        else:
                            add(
                                "good",
                                QCoreApplication.translate(
                                    "SecurityAudit", "OpenPGP {0} dokunması açık"
                                ).format(label),
                                str(uif),
                                "OpenPGP",
                            )
                    except Exception:
                        pass
    except Exception as exc:
        add(
            "info",
            QCoreApplication.translate("SecurityAudit", "OpenPGP denetlenemedi"),
            str(exc),
            "OpenPGP",
        )

    order = {"risk": 0, "warning": 1, "info": 2, "good": 3}
    return sorted(checks, key=lambda check: order[check["level"]])
