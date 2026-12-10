"""Yalnızca okuma yapan, uygulamalar arası güvenlik denetimi."""

from datetime import datetime, timezone

from yubikit.core.fido import FidoConnection
from yubikit.core.smartcard import SmartCardConnection
from yubikit.ctap2 import ClientPin, Ctap2Session
from yubikit.oath import OathSession
from yubikit.openpgp import KEY_REF, UIF, OpenPgpSession
from yubikit.piv import SLOT, PivSession

PIV_SLOTS = [SLOT.AUTHENTICATION, SLOT.SIGNATURE, SLOT.KEY_MANAGEMENT, SLOT.CARD_AUTH]
OPENPGP_SLOTS = [(KEY_REF.SIG, "İmza"), (KEY_REF.DEC, "Şifreleme"), (KEY_REF.AUT, "Kimlik doğrulama")]


def security_audit(device) -> list[dict]:
    checks = []

    def add(level: str, title: str, detail: str, target: str) -> None:
        checks.append({"level": level, "title": title, "detail": detail, "target": target})

    try:
        with device.open_connection(SmartCardConnection) as conn:
            with PivSession(conn) as piv:
                pin = piv.get_pin_metadata()
                puk = piv.get_puk_metadata()
                mgmt = piv.get_management_key_metadata()
                for label, metadata in (("PIN", pin), ("PUK", puk)):
                    if metadata.default_value:
                        add("risk", f"PIV {label} varsayılan", f"Varsayılan {label} herkes tarafından bilinir; değiştirin.", "PIV")
                    else:
                        add("good", f"PIV {label} değiştirilmiş", f"Özel bir {label} kullanılıyor.", "PIV")
                if mgmt.default_value:
                    add("risk", "PIV yönetim anahtarı varsayılan", "Anahtar ve sertifika yönetimi için özel bir yönetim anahtarı belirleyin.", "PIV")
                else:
                    add("good", "PIV yönetim anahtarı özel", "Varsayılan yönetim anahtarı kullanılmıyor.", "PIV")
                if pin.attempts_remaining <= 1:
                    add("risk", "PIV PIN kilidine yakın", f"Yalnızca {pin.attempts_remaining} deneme hakkı kaldı.", "PIV")
                now = datetime.now(timezone.utc)
                for slot in PIV_SLOTS:
                    try:
                        cert = piv.get_certificate(slot)
                    except Exception:
                        continue
                    days = (cert.not_valid_after_utc - now).days
                    if days < 0:
                        add("risk", f"PIV {slot.name} sertifikası süresi dolmuş", cert.subject.rfc4514_string(), "PIV")
                    elif days <= 30:
                        add("warning", f"PIV {slot.name} sertifikası yakında dolacak", f"{days} gün kaldı · {cert.subject.rfc4514_string()}", "PIV")
    except Exception as exc:
        add("info", "PIV denetlenemedi", str(exc), "PIV")

    try:
        with device.open_connection(FidoConnection) as conn:
            with Ctap2Session(conn) as ctap:
                info = ctap.get_info()
                options = info.get("options", {})
                if options.get("clientPin"):
                    add("good", "FIDO2 PIN ayarlı", "Passkey yönetimi PIN ile korunuyor.", "FIDO2")
                    with ClientPin(ctap) as client_pin:
                        remaining, _total = client_pin.get_pin_retries()
                    if remaining <= 2:
                        add("warning", "FIDO2 PIN denemeleri az", f"{remaining} deneme hakkı kaldı.", "FIDO2")
                else:
                    add("risk", "FIDO2 PIN ayarlı değil", "Passkey yönetimi ve kullanıcı doğrulaması için PIN belirleyin.", "FIDO2")
                if options.get("rk"):
                    add("good", "Resident key desteği açık", "Cihazda discoverable passkey saklanabilir.", "FIDO2")
                if not options.get("alwaysUv", False):
                    add("info", "FIDO2 Always UV kapalı", "İstenirse her işlemde kullanıcı doğrulaması zorunlu kılınabilir.", "Gelişmiş")
                if info.get("min_pin_length", 4) < 4:
                    add("warning", "FIDO2 minimum PIN uzunluğu düşük", "En az dört karakter önerilir.", "Gelişmiş")
    except Exception as exc:
        add("info", "FIDO2 denetlenemedi", str(exc), "FIDO2")

    try:
        with device.open_connection(SmartCardConnection) as conn:
            with OathSession(conn) as oath:
                if oath.has_key:
                    add("good", "OATH erişim parolası ayarlı", "Authenticator hesapları erişim parolasıyla korunuyor.", "Authenticator")
                else:
                    add("info", "OATH erişim parolası yok", "Hesap listesine erişimi sınırlamak için parola ayarlanabilir.", "Authenticator")
    except Exception as exc:
        add("info", "OATH denetlenemedi", str(exc), "Authenticator")

    try:
        with device.open_connection(SmartCardConnection) as conn:
            with OpenPgpSession(conn) as pgp:
                status = pgp.get_pin_status()
                if status.attempts_user <= 1 or status.attempts_admin <= 1:
                    add("risk", "OpenPGP PIN kilidine yakın", f"Kullanıcı: {status.attempts_user}, admin: {status.attempts_admin} deneme kaldı.", "OpenPGP")
                key_info = pgp.get_key_information()
                for ref, label in OPENPGP_SLOTS:
                    if not key_info.get(ref):
                        continue
                    try:
                        uif = pgp.get_uif(ref)
                        if uif == UIF.OFF:
                            add("info", f"OpenPGP {label} dokunması kapalı", "Anahtar kullanımında fiziksel dokunma isteğe bağlı.", "OpenPGP")
                        else:
                            add("good", f"OpenPGP {label} dokunması açık", str(uif), "OpenPGP")
                    except Exception:
                        pass
    except Exception as exc:
        add("info", "OpenPGP denetlenemedi", str(exc), "OpenPGP")

    order = {"risk": 0, "warning": 1, "info": 2, "good": 3}
    return sorted(checks, key=lambda check: order[check["level"]])
