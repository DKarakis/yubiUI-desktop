import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from uuid import UUID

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


def notary_json(profile: str, command: str, *arguments: str) -> dict:
    result = subprocess.run(
        [
            "xcrun",
            "notarytool",
            command,
            *arguments,
            "--keychain-profile",
            profile,
            "--output-format",
            "json",
        ],
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        check=True,
    )
    return json.loads(result.stdout)


def notarize(dmg: Path, profile: str, mode: str, *, resume: UUID | None = None) -> None:
    """Submit once or finish a prior submission using the original signed image."""
    if not dmg.is_file():
        raise FileNotFoundError(
            f"Signed DMG missing: {dmg}. Build with CODESIGN_IDENTITY first. "
            "An unsigned DMG cannot be submitted."
        )
    run(["codesign", "--verify", "--strict", dmg])
    if resume is None:
        submitted = notary_json(
            profile, "submit", str(dmg), *NOTARY_MODES[mode], "--no-wait"
        )
        submission = str(UUID(submitted["id"]))
    else:
        submission = str(resume)
    print(
        f"Submission {submission}. To resume, use --resume-notarization {submission}",
        flush=True,
    )
    # A failed wait can mean either a terminal rejection or a transport failure.
    try:
        response = notary_json(profile, "wait", submission, "--timeout", "20m")
    except subprocess.CalledProcessError:
        response = notary_json(profile, "info", submission)
    status = response.get("status")
    if status in ("Invalid", "Rejected"):
        print(
            f"Apple rejected submission {submission}. Retrieving the log.",
            file=sys.stderr,
        )
        run(["xcrun", "notarytool", "log", submission, "--keychain-profile", profile])
        raise RuntimeError(f"Apple rejected submission {submission} ({status}).")
    if status != "Accepted":
        raise RuntimeError(
            f"Submission {submission} status: {status}. Check history before retrying."
        )
    if resume is not None:
        log = notary_json(profile, "log", submission)
        with dmg.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if log.get("sha256") != digest:
            raise RuntimeError(
                f"Use the original unstapled DMG for submission {submission}."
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
    existing = parser.add_mutually_exclusive_group()
    existing.add_argument(
        "--resume-notarization",
        type=UUID,
        metavar="SUBMISSION_ID",
        help="Resume an existing Apple submission without uploading the DMG again.",
    )
    existing.add_argument(
        "--notarize-only",
        action="store_true",
        help="Submit the existing signed DMG for this version without rebuilding it.",
    )
    args = parser.parse_args()
    if sys.platform != "darwin":
        raise RuntimeError("Mac paketi yalnızca macOS üzerinde üretilebilir.")
    identity = os.environ.get("CODESIGN_IDENTITY")
    notary_profile = os.environ.get("NOTARY_PROFILE")
    if args.resume_notarization and args.notary_mode != "default":
        parser.error("--notary-mode is only valid for new submissions.")
    if (
        args.notarize_only or args.resume_notarization or args.notary_mode != "default"
    ) and not notary_profile:
        parser.error("Set NOTARY_PROFILE to submit a DMG.")
    if args.notarize_only or args.resume_notarization:
        try:
            notarize(
                DIST / f"yubiUI-{__version__}.dmg",
                notary_profile,
                args.notary_mode,
                resume=args.resume_notarization,
            )
        except FileNotFoundError as exc:
            parser.error(str(exc))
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
