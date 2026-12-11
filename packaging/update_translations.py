"""Update Qt Linguist sources and compile the application catalogs."""

import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TS_FILE = ROOT / "translations" / "yubiui_en.ts"
QM_FILE = ROOT / "yubiui" / "assets" / "translations" / "yubiui_en.qm"


def tool(name: str) -> Path:
    path = Path(sys.executable).with_name(name)
    if not path.is_file():
        raise RuntimeError(f"Qt translation tool not found: {path}; run uv sync first.")
    return path


def source_files() -> list[Path]:
    roots = [
        ROOT / "main.py",
        ROOT / "smoke_test.py",
        ROOT / "screenshot.py",
        ROOT / "debug_passkeys.py",
        ROOT / "piv_recovery.py",
        ROOT / "apple_passwords_piv.py",
        ROOT / "yubiui",
        ROOT / "packaging",
    ]
    files = []
    for root in roots:
        files.extend([root] if root.is_file() else sorted(root.rglob("*.py")))
    return files


def validate_catalog() -> None:
    root = ET.parse(TS_FILE).getroot()
    pattern = r"\{\d+(?:![rsa])?(?::[^{}]*)?\}"
    for message in root.findall(".//message"):
        source = message.findtext("source", "")
        translation = message.find("translation")
        text = translation.text or "" if translation is not None else ""
        if translation is None or translation.get("type") == "unfinished" or not text:
            raise RuntimeError(f"Missing English translation: {source}")
        if Counter(re.findall(pattern, source)) != Counter(re.findall(pattern, text)):
            raise RuntimeError(f"Translation placeholders do not match: {source}")


def update() -> None:
    TS_FILE.parent.mkdir(parents=True, exist_ok=True)
    QM_FILE.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            tool("pyside6-lupdate"),
            "-source-language",
            "tr",
            "-target-language",
            "en",
            "-locations",
            "absolute",
            "-no-obsolete",
            "-warnings-are-errors",
            *source_files(),
            "-ts",
            TS_FILE,
        ],
        cwd=ROOT,
        check=True,
    )
    validate_catalog()
    subprocess.run(
        [tool("pyside6-lrelease"), TS_FILE, "-qm", QM_FILE],
        cwd=ROOT,
        check=True,
    )


if __name__ == "__main__":
    update()
