import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from yubiui import __version__
from yubiui.core.notices import collect

DIST = ROOT / "dist"
APP = DIST / "yubiUI.app"


def run(arguments: list[str]) -> None:
    print("+", " ".join(str(argument) for argument in arguments), flush=True)
    subprocess.run([str(argument) for argument in arguments], cwd=ROOT, check=True)


def validate_bundle() -> None:
    broken = [
        path for path in APP.rglob("*") if path.is_symlink() and not path.exists()
    ]
    if broken:
        raise RuntimeError(f"Pakette hedefsiz sembolik bağ var: {broken[0].name}")
    notices = APP / "Contents/Resources/licenses/THIRD_PARTY_NOTICES.txt"
    if not notices.is_file():
        raise RuntimeError("Pakette üçüncü taraf lisans dosyası eksik.")


def main() -> int:
    if sys.platform != "darwin":
        raise RuntimeError("Mac paketi yalnızca macOS üzerinde üretilebilir.")
    identity = os.environ.get("CODESIGN_IDENTITY")
    notary_profile = os.environ.get("NOTARY_PROFILE")
    if notary_profile and not identity:
        raise RuntimeError("Notarization için CODESIGN_IDENTITY de gerekli.")

    run([sys.executable, ROOT / "packaging" / "update_translations.py"])
    collect()
    run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "yubiui.spec"])
    validate_bundle()
    if identity:
        run(
            [
                "codesign",
                "--deep",
                "--force",
                "--options",
                "runtime",
                "--timestamp",
                "--sign",
                identity,
                APP,
            ]
        )
        run(["codesign", "--verify", "--deep", "--strict", APP])

    suffix = "" if identity else "-unsigned"
    dmg = DIST / f"yubiUI-{__version__}{suffix}.dmg"
    dmg.unlink(missing_ok=True)
    run(
        [
            "hdiutil",
            "create",
            "-volname",
            "yubiUI",
            "-srcfolder",
            APP,
            "-ov",
            "-format",
            "UDZO",
            dmg,
        ]
    )
    if identity:
        run(["codesign", "--force", "--timestamp", "--sign", identity, dmg])
    if notary_profile:
        run(
            [
                "xcrun",
                "notarytool",
                "submit",
                dmg,
                "--keychain-profile",
                notary_profile,
                "--wait",
            ]
        )
        run(["xcrun", "stapler", "staple", dmg])

    print(f"Uygulama: {APP}")
    print(f"DMG: {dmg}")
    if not identity:
        print(
            "Paket imzasızdır; dağıtım için CODESIGN_IDENTITY ve NOTARY_PROFILE gerekir."
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
