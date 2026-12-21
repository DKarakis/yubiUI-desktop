import re
import subprocess
from pathlib import Path

import PySide6
from PyInstaller.utils.hooks import collect_all
from PyInstaller.utils.hooks.qt._modules_info import QT_MODULES_INFO

from yubiui import __version__

ROOT = Path.cwd()
datas = [
    (str(ROOT / "packaging" / "tr.lproj"), "tr.lproj"),
    (str(ROOT / "yubiui" / "assets" / "icon.png"), "yubiui/assets"),
    (str(ROOT / "yubiui" / "assets" / "trayTemplate.png"), "yubiui/assets"),
    (
        str(ROOT / "yubiui" / "assets" / "translations"),
        "yubiui/assets/translations",
    ),
    (str(ROOT / "LICENSE"), "."),
    (str(ROOT / "NOTICE"), "."),
    (str(ROOT / "build" / "licenses" / "THIRD_PARTY_NOTICES.txt"), "licenses"),
    (str(ROOT / "build" / "licenses"), "licenses"),
]
service = ROOT / "build" / "libYubiUIServices.dylib"
service.parent.mkdir(exist_ok=True)
subprocess.run([
    "xcrun", "clang", "-dynamiclib", "-fobjc-arc", "-mmacosx-version-min=13.0",
    "-framework", "AppKit", "-Wl,-install_name,@rpath/libYubiUIServices.dylib",
    str(ROOT / "packaging" / "finder_services.m"), "-o", str(service),
], check=True)
binaries = [(str(service), ".")]
hiddenimports = []
for package in ("yubikit", "_yubikit_native", "zxingcpp"):
    package_datas, package_binaries, package_hiddenimports = collect_all(package)
    datas += package_datas
    binaries += package_binaries
    hiddenimports += package_hiddenimports

analysis = Analysis(
    [str(ROOT / "main.py")],
    pathex=[str(ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        f"PySide6.{entry.module}"
        for entry in QT_MODULES_INFO
        if entry.module and entry.module not in {"QtCore", "QtGui", "QtWidgets"}
    ],
    noarchive=False,
)
qt_plugins = {"platforms/libqcocoa.dylib", "styles/libqmacstyle.dylib"}


def keep_qt_plugin(entry):
    name = entry[0].replace("\\", "/")
    marker = "PySide6/Qt/plugins/"
    return marker not in name or name.split(marker, 1)[1] in qt_plugins


analysis.binaries[:] = [entry for entry in analysis.binaries if keep_qt_plugin(entry)]
analysis.datas[:] = [entry for entry in analysis.datas if keep_qt_plugin(entry)]

qt_root = Path(PySide6.__file__).parent
pending = [qt_root / f"{module}.abi3.so" for module in ("QtCore", "QtGui", "QtWidgets")]
pending += [qt_root / "Qt/plugins" / plugin for plugin in qt_plugins]
qt_frameworks = set()
while pending:
    library = pending.pop()
    result = subprocess.run(["otool", "-L", str(library)], capture_output=True, text=True, check=True)
    for line in result.stdout.splitlines():
        match = re.search(r"(Qt\w+)\.framework/", line)
        if not match or match[1] in qt_frameworks:
            continue
        name = match[1]
        qt_frameworks.add(name)
        pending.append(qt_root / f"Qt/lib/{name}.framework/Versions/A/{name}")


def keep_qt_library(entry):
    marker = "PySide6/Qt/lib/"
    source = entry[1] if entry[2] == "SYMLINK" and marker in entry[1] else entry[0]
    name = source.replace("\\", "/")
    if marker not in name:
        return True
    relative = name.split(marker, 1)[1]
    return not relative.endswith(".framework") and (
        ".framework/" not in relative or relative.split(".framework/", 1)[0] in qt_frameworks
    )


analysis.binaries[:] = [entry for entry in analysis.binaries if keep_qt_library(entry)]
analysis.datas[:] = [entry for entry in analysis.datas if keep_qt_library(entry)]

pyz = PYZ(analysis.pure)
executable = EXE(
    pyz,
    analysis.scripts,
    [],
    exclude_binaries=True,
    name="yubiUI",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
)
collection = COLLECT(
    executable,
    analysis.binaries,
    analysis.datas,
    strip=False,
    upx=False,
    name="yubiUI",
)
app = BUNDLE(
    collection,
    name="yubiUI.app",
    icon=str(ROOT / "yubiui" / "assets" / "icon.icns"),
    bundle_identifier="app.yubiui",
    info_plist={
        "CFBundleName": "yubiUI",
        "CFBundleDevelopmentRegion": "en",
        "CFBundleLocalizations": ["en", "tr"],
        "CFBundleDisplayName": "yubiUI",
        "CFBundleShortVersionString": __version__,
        "CFBundleVersion": __version__,
        "LSMinimumSystemVersion": "13.0",
        "NSHighResolutionCapable": True,
        "NSServices": [
            {
                "NSMenuItem": {"default": title},
                "NSMessage": "reviewFiles",
                "NSPortName": "yubiUI",
                "NSSendFileTypes": ["public.data"],
                "NSRequiredContext": {},
                "NSUserData": mode,
            }
            for mode, title in (("sign", "Sign with yubiUI…"), ("verify", "Verify with yubiUI…"))
        ],
    },
)
