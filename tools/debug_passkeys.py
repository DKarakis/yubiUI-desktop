"""Read-only passkey listing diagnostic; does not modify the device.

Usage: uv run --frozen python tools/debug_passkeys.py
The diagnostic output follows the structure handled by the parser.
"""

import getpass

from yubikit.core.fido import FidoConnection
from yubikit.ctap2 import (
    PERMISSION_CREDENTIAL_MGMT,
    ClientPin,
    CredentialManagement,
    Ctap2Session,
)

from yubiui.core.ops import with_first_device


def shorten(obj):
    """Keep the structure readable by shortening long byte arrays."""
    if isinstance(obj, bytes):
        if len(obj) > 12:
            return f"<bytes[{len(obj)}] {obj[:8].hex()}…>"
        return f"<bytes {obj.hex()}>"
    if isinstance(obj, dict):
        return {k: shorten(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [shorten(v) for v in obj]
    return obj


def main() -> None:
    pin = getpass.getpass("FIDO2 PIN: ")

    def work(device):
        with device.open_connection(FidoConnection) as conn:
            with Ctap2Session(conn) as ctap:
                with ClientPin(ctap) as client_pin:
                    token = client_pin.get_pin_token(pin, PERMISSION_CREDENTIAL_MGMT)
                    protocol = client_pin.protocol
                with CredentialManagement(ctap, protocol, token) as mgmt:
                    try:
                        print("get_metadata:", mgmt.get_metadata())
                    except Exception as exc:  # noqa: BLE001
                        print("get_metadata hata:", exc)

                    rps = mgmt.enumerate_rps()
                    print(f"enumerate_rps: {len(rps)} kayıt, tip={type(rps).__name__}")
                    for i, rp in enumerate(rps):
                        print(f"  rp[{i}] tip={type(rp).__name__}")
                        print(f"  rp[{i}] = {shorten(rp)}")
                        if not isinstance(rp, dict):
                            continue
                        for key, value in rp.items():
                            if isinstance(value, bytes) and len(value) == 32:
                                try:
                                    creds = mgmt.enumerate_creds(value)
                                    print(
                                        f"    enumerate_creds(anahtar {key!r}): "
                                        f"{len(creds)} kayıt"
                                    )
                                    for j, cred in enumerate(creds):
                                        print(f"      cred[{j}] = {shorten(cred)}")
                                except Exception as exc:  # noqa: BLE001
                                    print(f"    enumerate_creds hata: {exc}")

    with_first_device(work)
    print("tanı bitti")


if __name__ == "__main__":
    main()
