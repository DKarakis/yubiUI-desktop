import shutil
from importlib.metadata import distribution, version
from pathlib import Path

from PySide6.QtCore import QCoreApplication

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "build" / "licenses"
STATIC = ROOT / "packaging" / "licenses"
EXPECTED_VERSIONS = {
    "PySide6-Essentials": "6.12.1",
    "yubikit": "1.0.0b1",
    "cryptography": "51.0.0",
    "zxing-cpp": "3.2.2",
}
DISTRIBUTIONS = (
    "cffi",
    "cryptography",
    "pycparser",
    "pyinstaller",
    "PySide6",
    "PySide6-Essentials",
    "shiboken6",
    "yubikit",
)


def distribution_notices(name: str) -> list[tuple[Path, str]]:
    dist = distribution(name)
    prefix = f"{name}-{dist.version}"
    notices = []
    for item in dist.files or []:
        path = Path(item)
        if ".dist-info/" not in str(path):
            continue
        if not any(
            word in path.name.upper() for word in ("LICENSE", "COPYING", "NOTICE")
        ):
            continue
        source = Path(dist.locate_file(item))
        if source.is_file():
            notices.append((source, f"{prefix}/{path.name}"))
    return notices


def official_sboms(name: str) -> list[tuple[Path, str]]:
    dist = distribution(name)
    prefix = f"{name}-{dist.version}"
    return [
        (Path(dist.locate_file(item)), f"{prefix}/{Path(item).name}")
        for item in dist.files or []
        if ".dist-info/sboms/" in str(item)
        and not Path(item).name.startswith("pyside6-tools-")
        and Path(item).suffix in {".json", ".spdx"}
    ]


def collect() -> Path:
    for name, expected in EXPECTED_VERSIONS.items():
        if version(name) != expected:
            raise RuntimeError(
                QCoreApplication.translate(
                    "ThirdPartyNotices",
                    "{0} sürümü değişti; packaging/licenses ve NOTICE güncellenmeli.",
                ).format(name)
            )
    if OUTPUT.exists():
        shutil.rmtree(OUTPUT)
    OUTPUT.mkdir(parents=True)
    entries = []
    for name in DISTRIBUTIONS:
        entries.extend(distribution_notices(name))
        entries.extend(official_sboms(name))
    entries.extend(
        (path, path.name) for path in sorted(STATIC.iterdir()) if path.is_file()
    )
    for source, destination in entries:
        target = OUTPUT / destination
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)

    sections = [
        (ROOT / "NOTICE").read_text(encoding="utf-8"),
        "PACKAGED THIRD-PARTY LICENSE TEXTS\n\n"
        "Qt/PySide6 is used under LGPL-3.0-only. The Qt libraries are distributed "
        "as separate, unmodified shared libraries. See NOTICE for replacement "
        "instructions and source links. Official Qt SPDX/CycloneDX inventories "
        "are included alongside these texts.\n",
    ]
    for source, destination in entries:
        if source.suffix.lower() in {".json", ".spdx"}:
            continue
        sections.append(
            f"===== {destination} =====\n\n{source.read_text(encoding='utf-8')}"
        )
    report = OUTPUT / "THIRD_PARTY_NOTICES.txt"
    report.write_text("\n\n".join(sections), encoding="utf-8")
    return report


if __name__ == "__main__":
    print(collect())
