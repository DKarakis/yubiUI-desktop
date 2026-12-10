"""Kurtarma sihirbazı için secret içermeyen, salt okunur cihaz profili."""

from yubikit.core import TRANSPORT
from yubikit.core.fido import FidoConnection
from yubikit.core.smartcard import SW, ApduError, SmartCardConnection
from yubikit.ctap2 import Ctap2Session
from yubikit.management import CAPABILITY, ManagementSession
from yubikit.oath import OathSession
from yubikit.piv import SLOT, PivSession

from .ops import device_fingerprint

SLOT_LABELS = (
    (SLOT.AUTHENTICATION, "9A"),
    (SLOT.SIGNATURE, "9C"),
    (SLOT.KEY_MANAGEMENT, "9D"),
    (SLOT.CARD_AUTH, "9E"),
)


def _is_present(piv: PivSession, method_name: str, slot: SLOT) -> bool:
    try:
        getattr(piv, method_name)(slot)
    except ApduError as exc:
        if exc.sw in (SW.FILE_NOT_FOUND, SW.REFERENCE_DATA_NOT_FOUND):
            return False
        raise
    return True


def _slot_state(piv: PivSession, slot: SLOT) -> str:
    has_key = _is_present(piv, "get_slot_metadata", slot)
    has_certificate = _is_present(piv, "get_certificate", slot)
    if has_key and has_certificate:
        return "Anahtar + sertifika"
    if has_key:
        return "Yalnızca anahtar"
    if has_certificate:
        return "Yalnızca sertifika"
    return "Boş"


def read_recovery_profile(device) -> dict:
    with device.open_connection(SmartCardConnection) as conn:
        with ManagementSession(conn) as management:
            info = management.read_device_info()
    capabilities = {
        transport.name: [cap.name for cap in CAPABILITY if cap in caps]
        for transport, caps in info.config.enabled_capabilities.items()
    }
    usb_caps = info.config.enabled_capabilities.get(TRANSPORT.USB, CAPABILITY(0))
    profile = {
        "device_id": device_fingerprint(device),
        "name": device.name,
        "firmware": info.version_name,
        "capabilities": capabilities,
        "oath_available": CAPABILITY.OATH in usb_caps,
        "oath_locked": None,
        "oath_count": None,
        "piv_available": CAPABILITY.PIV in usb_caps,
        "piv_slots": {},
        "fido_available": CAPABILITY.FIDO2 in usb_caps,
        "fido_pin_set": None,
    }
    if profile["oath_available"]:
        with device.open_connection(SmartCardConnection) as conn:
            with OathSession(conn) as oath:
                profile["oath_locked"] = oath.locked
                if not oath.locked:
                    profile["oath_count"] = len(oath.list_credentials())
    if profile["piv_available"]:
        with device.open_connection(SmartCardConnection) as conn:
            with PivSession(conn) as piv:
                profile["piv_slots"] = {
                    label: _slot_state(piv, slot) for slot, label in SLOT_LABELS
                }
    if profile["fido_available"]:
        with device.open_connection(FidoConnection) as conn:
            with Ctap2Session(conn) as ctap:
                options = ctap.get_info().get("options", {})
                profile["fido_pin_set"] = bool(options.get("clientPin"))
    return profile


def _device_line(profile: dict) -> str:
    capabilities = ", ".join(profile["capabilities"].get("USB", [])) or "—"
    return f"{profile['name']} · {profile['firmware']} · USB: {capabilities}"


def _oath_line(profile: dict) -> str:
    if not profile["oath_available"]:
        return "OATH kapalı"
    if profile["oath_locked"]:
        return "OATH kilitli; parola istenmedi"
    return f"{profile['oath_count']} OATH hesabı"


def _fido_line(profile: dict) -> str:
    if not profile["fido_available"]:
        return "FIDO2 kapalı"
    return "FIDO2 PIN ayarlı" if profile["fido_pin_set"] else "FIDO2 PIN ayarlı değil"


def recovery_plan(source: dict, target: dict) -> str:
    if source["device_id"] == target["device_id"]:
        raise ValueError("Günlük ve yedek olarak farklı fiziksel cihazlar seçilmeli.")
    lines = [
        "KURTARMA PLANI",
        "Salt okunur karşılaştırma; cihazlara yazılmadı.",
        "",
        "CİHAZLAR",
        f"Günlük: {_device_line(source)}",
        f"Yedek: {_device_line(target)}",
        "",
        "KARŞILAŞTIRMA",
    ]
    if (source["name"], source["firmware"]) == (target["name"], target["firmware"]):
        lines.append("• Model ve firmware aynı.")
    else:
        lines.append(
            "• Model veya firmware farklı. Yeni anahtar üretmeden önce algoritma "
            "ve politika desteğini kontrol et."
        )
    if source["capabilities"] != target["capabilities"]:
        lines.append("• Etkin uygulamalar farklı; ayarları otomatik eşitleme.")
    else:
        lines.append("• Etkin uygulamalar aynı.")
    lines.extend(
        [
            f"• Günlük: {_oath_line(source)} · {_fido_line(source)}",
            f"• Yedek: {_oath_line(target)} · {_fido_line(target)}",
        ]
    )
    source_count = source["oath_count"]
    target_count = target["oath_count"]
    if source_count is not None and target_count is not None:
        if source_count != target_count:
            lines.append("• OATH hesap sayıları farklı; hesap adları bu rapora alınmadı.")
        else:
            lines.append("• OATH hesap sayıları eşit; hesap içeriklerinin aynı olduğu kanıtlanmaz.")
    else:
        lines.append("• En az bir OATH oturumu kapalı veya kilitli; hesap karşılaştırması eksik.")
    for _slot, label in SLOT_LABELS:
        source_state = source["piv_slots"].get(label, "PIV kapalı")
        target_state = target["piv_slots"].get(label, "PIV kapalı")
        if source_state != target_state:
            lines.append(f"• PIV {label}: günlük {source_state} · yedek {target_state}")
    lines.extend(
        [
            "• PIV dolulukları aynı olsa bile anahtar ve sertifikaların aynı olduğu kanıtlanmaz.",
            "",
            "KURTARMA ADIMLARI",
            "1. Her cihazın PIN, PUK ve PIV yönetim anahtarını ayrı parola yöneticisi "
            "kaydında ve çevrimdışı kurtarma kopyasında sakla.",
            "2. Mevcut TOTP hesapları için servisin QR/kurtarma akışını kullan. "
            "YubiKey'den secret okunamaz; bu sihirbaz hesap veya secret yazmaz.",
            "3. Yedek cihazı her servise bağımsız bir passkey olarak kaydet. "
            "Passkey ve private key kopyalanamaz.",
            "4. PIV/SSH için iki cihazda bağımsız anahtar üret; iki public key'i "
            "de servise ekle. Eski erişimi kaldırmadan önce yeni cihazı dene.",
            "5. İkinci cihazla girişi ve kurtarma kayıtlarına erişimi test etmeden "
            "hazırlığı tamamlanmış sayma.",
        ]
    )
    return "\n".join(lines)
