"""Optional login item management through a macOS LaunchAgent."""

import os
import plistlib
import subprocess
import sys
from pathlib import Path

from PySide6.QtCore import QCoreApplication

LABEL = "app.yubiui.login"


def _program_arguments() -> list[str]:
    executable = Path(sys.executable).resolve()
    if getattr(sys, "frozen", False):
        # RunAtLoad also fires when the user enables the agent. Launch Services
        # reuses the running bundle and keeps its lifetime independent of bootout.
        if executable.parent.parts[-2:] == ("Contents", "MacOS"):
            bundle = executable.parents[2]
            if bundle.suffix == ".app":
                return ["/usr/bin/open", "-g", str(bundle)]
        return [str(executable)]
    main_path = Path(__file__).resolve().parents[2] / "main.py"
    return [str(executable), str(main_path)]


class LoginItemManager:
    def __init__(
        self,
        plist_path: Path | None = None,
        program_arguments: list[str] | None = None,
        runner=None,
        user_id: int | None = None,
    ):
        self.plist_path = plist_path or (
            Path.home() / "Library" / "LaunchAgents" / f"{LABEL}.plist"
        )
        self.program_arguments = program_arguments or _program_arguments()
        self._runner = runner or subprocess.run
        self._user_id = os.getuid() if user_id is None else user_id

    def is_enabled(self) -> bool:
        return self.plist_path.is_file()

    def set_enabled(self, enabled: bool) -> None:
        if enabled == self.is_enabled():
            return
        if enabled:
            self._enable()
        else:
            self._disable()

    def _enable(self) -> None:
        payload = {
            "Label": LABEL,
            "ProgramArguments": self.program_arguments,
            "RunAtLoad": True,
            "KeepAlive": False,
            "ProcessType": "Interactive",
            "LimitLoadToSessionType": "Aqua",
        }
        self.plist_path.parent.mkdir(parents=True, exist_ok=True)
        with self.plist_path.open("wb") as plist_file:
            plistlib.dump(payload, plist_file)
        self.plist_path.chmod(0o644)
        try:
            self._run(
                [
                    "launchctl",
                    "bootstrap",
                    f"gui/{self._user_id}",
                    str(self.plist_path),
                ],
                check=True,
            )
        except Exception:
            self.plist_path.unlink(missing_ok=True)
            raise

    def _disable(self) -> None:
        self._run(
            ["launchctl", "bootout", f"gui/{self._user_id}/{LABEL}"],
            check=False,
        )
        self.plist_path.unlink(missing_ok=True)

    def _run(self, arguments: list[str], check: bool):
        result = self._runner(
            arguments,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if check and result.returncode:
            detail = result.stderr.strip() or QCoreApplication.translate(
                "LoginItemManager", "launchctl işlemi başarısız."
            )
            raise RuntimeError(detail)
        return result
