"""Worker thread içinde çalıştırılacak cihaz yardımcıları."""

from collections.abc import Callable
from typing import Any, TypeVar

from yubikit.device import list_all_devices

T = TypeVar("T")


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
    for device in devices:
        if str(device.fingerprint) == fingerprint:
            return fn(device)
    raise RuntimeError(
        "İşlemin başlatıldığı YubiKey artık bağlı değil; güvenlik için işlem iptal edildi."
    )
