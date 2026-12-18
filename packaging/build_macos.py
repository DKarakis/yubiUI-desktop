import argparse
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


NOTARY_MODES = {
    "default": (),
    "direct": ("--no-s3-acceleration",),
    "preflight-fallback": ("--no-s3-acceleration", "--force"),
}


def notarize(dmg: Path, profile: str, mode: str) -> None:
    """Submit once. Never change modes automatically after an upload failure."""
    run(["codesign", "--verify", "--strict", dmg])
    run(
        [
            "xcrun",
            "notarytool",
            "submit",
            dmg,
            "--keychain-profile",
            profile,
            *NOTARY_MODES[mode],
            "--wait",
        ]
    )
    run(["xcrun", "stapler", "staple", dmg])
    run(["xcrun", "stapler", "validate", dmg])


def main() -> int:
    parser = argparse.ArgumentParser(description="Build and sign the macOS DMG.")
    parser.add_argument(
        "--notary-mode",
        choices=NOTARY_MODES,
        default="default",
        help="direct disables S3 acceleration. preflight-fallback also passes --force. Check notary history before retrying.",
    )
    parser.add_argument(
        "--notarize-only",
        action="store_true",
        help="Submit the existing signed DMG for this version without rebuilding it.",
    )
    args = parser.parse_args()
    if sys.platform != "darwin":
        raise RuntimeError("Mac paketi yalnızca macOS üzerinde üretilebilir.")
    identity = os.environ.get("CODESIGN_IDENTITY")
    notary_profile = os.environ.get("NOTARY_PROFILE")
    if (args.notarize_only or args.notary_mode != "default") and not notary_profile:
        parser.error("Set NOTARY_PROFILE to submit a DMG.")
    if args.notarize_only:
        notarize(DIST / f"yubiUI-{__version__}.dmg", notary_profile, args.notary_mode)
        return 0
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
        notarize(dmg, notary_profile, args.notary_mode)

    print(f"Uygulama: {APP}")
    print(f"DMG: {dmg}")
    if not identity:
        print(
            "Paket imzasızdır; dağıtım için CODESIGN_IDENTITY ve NOTARY_PROFILE gerekir."
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
