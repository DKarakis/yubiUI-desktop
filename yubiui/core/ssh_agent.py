"""Read-only probes for the Apple Silicon Homebrew yubikey-agent service."""

import base64
import hashlib
import os
import re
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

from yubikit.core import TRANSPORT
from yubikit.device import list_all_devices
from yubikit.management import CAPABILITY

from .ops import device_fingerprint

PREFIX = Path("/opt/homebrew")
BREW = PREFIX / "bin/brew"
AGENT = PREFIX / "bin/yubikey-agent"
SOCKET = PREFIX / "var/run/yubikey-agent.sock"
ED = "ssh-mldsa44-ed25519"
EC = "ssh-mldsa87-p384"


@dataclass(frozen=True)
class PublicKey:
    algorithm: str
    fingerprint: str
    line: str


@dataclass(frozen=True)
class Report:
    firmware: str
    piv: bool
    candidates: tuple[str, ...]
    client: str
    version: str
    supported: tuple[str, ...]
    agent: str
    socket: bool
    keys: tuple[PublicKey, ...] | None
    read_failed: bool


def candidates(firmware: str, piv: bool) -> tuple[str, ...]:
    if not piv or not re.fullmatch(r"[456]\.\d+\.\d+", firmware):
        return ()
    major, minor, _ = map(int, firmware.split("."))
    if major == 6:
        return (ED,)
    return (EC, ED) if (major, minor) >= (5, 7) else (EC,)


def run_probe(*args: str, **environment: str) -> tuple[int, str]:
    try:
        result = subprocess.run(
            args,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", **environment},
            timeout=4,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if args[-1] == "-V" else subprocess.DEVNULL,
            text=True,
            errors="replace",
            check=False,
        )
        return result.returncode, result.stdout
    except (OSError, subprocess.TimeoutExpired):
        return -1, ""


def public_key(line: str) -> PublicKey | None:
    """Decode a single OpenSSH public key, dropping any comment."""
    fields = line.split(maxsplit=2)
    if len(fields) < 2:
        return None
    algorithm, encoded = fields[:2]
    if not re.fullmatch(r"[a-zA-Z0-9@._+-]{1,128}", algorithm):
        return None
    try:
        blob = base64.b64decode(encoded, validate=True)
    except ValueError:
        return None
    header = len(algorithm).to_bytes(4) + algorithm.encode()
    if not blob.startswith(header) or len(blob) <= len(header):
        return None
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return PublicKey(algorithm, "SHA256:" + digest, f"{algorithm} {encoded}")


def selected_keys(output: str, serial: int | None) -> tuple[PublicKey, ...]:
    """Match the v0.2 agent comment exactly. Drop comments (including serials)."""
    if not serial:
        return ()
    keys = []
    for line in output.splitlines():
        fields = line.split(maxsplit=2)
        if len(fields) != 3 or not fields[2].startswith(f"YubiKey #{serial} PIV Slot "):
            continue
        key = public_key(" ".join(fields[:2]))
        if key:
            keys.append(key)
    # ssh-add may list the classical fallback before the hybrid identities.
    priority = {EC: 0, ED: 1, "ecdsa-sha2-nistp384": 2}
    return tuple(sorted(keys, key=lambda key: priority.get(key.algorithm, 3)))


def agent_version() -> str:
    if not AGENT.is_file():
        return ""
    version = AGENT.resolve().parent.parent.name
    return version if re.fullmatch(r"\d+\.\d+\.\d+(?:_\d+)?", version) else "?"


def supports_setup(version: str) -> bool:
    return version not in ("", "?") and tuple(map(int, version.split(".")[:2])) >= (
        0,
        2,
    )


def only_selected(device) -> bool:
    devices = list_all_devices()
    return (
        len(devices) == 1
        and bool(device.info.serial)
        and device_fingerprint(devices[0]) == device_fingerprint(device)
    )


def socket_identity() -> tuple[int, int] | None:
    try:
        entry = SOCKET.lstat()
    except OSError:
        return None
    if stat.S_ISSOCK(entry.st_mode) and entry.st_uid == os.getuid():
        return entry.st_dev, entry.st_ino
    return None


def openssh_directory() -> Path:
    directory = PREFIX / "bin"
    if all((directory / name).is_file() for name in ("ssh", "ssh-add", "ssh-keygen")):
        return directory
    return Path("/usr/bin")


def inspect_agent(device, *, list_keys=False) -> Report:
    info = device.info
    firmware = info.version_name
    piv = CAPABILITY.PIV in info.config.enabled_capabilities.get(
        TRANSPORT.USB, CAPABILITY(0)
    )
    directory = openssh_directory()
    client = str(directory / "ssh")
    _, version = run_probe(client, "-V")
    _, names = run_probe(client, "-Q", "key")
    supported = tuple(name for name in (ED, EC) if name in names.splitlines())
    identity = socket_identity()
    socket = identity is not None
    keys = None
    failed = False
    if list_keys and socket and piv:
        status, output = run_probe(
            str(directory / "ssh-add"), "-L", SSH_AUTH_SOCK=str(SOCKET)
        )
        socket = socket_identity() == identity
        # OpenSSH exits 1 for a successful list request with zero identities.
        empty = status == 1 and output.strip() == "The agent has no identities."
        failed = not socket or (status != 0 and not empty)
        if not failed:
            keys = selected_keys(output, info.serial)
    return Report(
        firmware,
        piv,
        candidates(firmware, piv),
        client,
        version.partition(",")[0].strip(),
        supported,
        agent_version(),
        socket,
        keys,
        failed,
    )
