"""Worker thread içinde çalıştırılacak cihaz yardımcıları."""

import hashlib
from collections.abc import Callable
from typing import Any, TypeVar

from yubikit.device import list_all_devices

T = TypeVar("T")


def device_fingerprint(device) -> str:
    """Reader yolu yerine seri numarasından türetilmiş, raporlanmayan kimlik."""
    serial = getattr(getattr(device, "info", None), "serial", None)
    if serial is not None:
        return hashlib.sha256(f"yubiUI device serial:{serial}".encode("ascii")).hexdigest()
    return f"path:{device.fingerprint}"


def with_first_device(fn: Callable[[Any], T]) -> T:
    """İlk YubiKey'i bulup fn'e verir.

    Cihaz nesnesi yalnızca bu çağrının (worker thread) içinde yaşar;
    yubikit nesneleri thread'ler arasında taşınamaz.
    """
    devices = list_all_devices()
    if not devices:
        raise RuntimeError("YubiKey bulunamadı — cihaz çıkarılmış olabilir.")
    return fn(devices[0])


def with_device(fingerprint: str, fn: Callable[[Any], T]) -> T:
    """İşlemi yalnızca kullanıcı arayüzünde seçilmiş YubiKey'de çalıştır.

    İş kuyruğunda beklerken cihaz çıkarılabilir, değiştirilebilir veya başka bir
    cihaz ilk sıraya geçebilir. Parmak izi eşleşmesi özellikle silme/sıfırlama
    işlemlerinin yanlış fiziksel cihaza uygulanmasını önler.
    """
    devices = list_all_devices()
    matches = [device for device in devices if device_fingerprint(device) == fingerprint]
    if len(matches) > 1:
        raise RuntimeError(
            "Aynı bağlantı kimliğine sahip birden fazla YubiKey var; "
            "cihaz kimliği doğrulanamadığı için işlem iptal edildi."
        )
    if not matches:
        raise RuntimeError(
            "İşlemin başlatıldığı YubiKey artık bağlı değil; güvenlik için işlem iptal edildi."
        )
    return fn(matches[0])
