"""Repository-local SSH signing settings and an isolated signing rehearsal."""

import hashlib
import os
import re
import signal
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from threading import Event

from . import file_signing as files
from . import ssh_agent as agent
from .file_signing import SigningError
from .touch import touch_phase

GIT = "/usr/bin/git"
START = b"\n# yubiUI signing v1 "
END = b"# end yubiUI signing\n"
LIMIT = 1024 * 1024


@dataclass(frozen=True)
class Repository:
    root: Path
    identity: tuple[int, int]
    digest: bytes
    managed: str
    overrides: tuple[str, ...]


@dataclass(frozen=True)
class Options:
    key: agent.PublicKey
    program: Path
    commits: bool
    tags: bool

    def block(self):
        if (
            agent.public_key(self.key.line) != self.key
            or self.key.algorithm not in files.SIGNING_TYPES
            or not re.fullmatch(r"/[A-Za-z0-9_./-]+/ssh-keygen", str(self.program))
        ):
            raise SigningError("key")
        lines = [
            "[gpg]",
            "\tformat = ssh",
            '[gpg "ssh"]',
            f"\tprogram = {self.program}",
            "[user]",
            f"\tsigningKey = key::{self.key.line}",
        ]
        if self.commits:
            lines.extend(["[commit]", "\tgpgSign = true"])
        if self.tags:
            lines.extend(["[tag]", "\tgpgSign = true"])
        return "\n".join(lines) + "\n"


def _environment(home):
    return {
        "HOME": str(home),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "PATH": "/usr/bin:/bin",
        "LC_ALL": "C",
        "SSH_ASKPASS_REQUIRE": "never",
        "GIT_TERMINAL_PROMPT": "0",
    }


def _config_keys(data):
    # Never run repository commands, follow includes or expose unrelated values.
    result = subprocess.run(
        [
            GIT,
            "config",
            "--file",
            "-",
            "--no-includes",
            "--name-only",
            "--null",
            "--list",
        ],
        input=data,
        cwd="/",
        env=_environment("/"),
        capture_output=True,
        timeout=5,
    )
    if result.returncode or b"\0" in data:
        raise SigningError("config")
    return set(result.stdout.lower().split(b"\0"))


def _split(data):
    if b"# yubiUI signing" not in data and END.strip() not in data:
        return data, ""
    before, sep, tail = data.partition(START)
    digest, _, body = tail.partition(b"\n")
    if (
        not sep
        or not body.endswith(END)
        or data.count(START) != 1
        or data.count(END) != 1
        or digest != hashlib.sha256(body).hexdigest().encode()
    ):
        raise SigningError("edited")
    try:
        block = body[: -len(END)].decode("ascii")
        program = Path(block.split("\tprogram = ", 1)[1].splitlines()[0])
        line = block.split("\tsigningKey = key::", 1)[1].splitlines()[0]
        key = agent.public_key(line)
        if (
            not key
            or block
            != Options(key, program, "[commit]" in block, "[tag]" in block).block()
        ):
            raise SigningError("edited")
    except (IndexError, ValueError, SigningError):
        raise SigningError("edited") from None
    return before, block


def _read(root, directory):
    info = os.fstat(directory)
    if info.st_uid != os.getuid():
        raise SigningError("repo")
    for name, check in (
        ("HEAD", stat.S_ISREG),
        ("objects", stat.S_ISDIR),
        ("refs", stat.S_ISDIR),
    ):
        if not check(os.stat(name, dir_fd=directory, follow_symlinks=False).st_mode):
            raise SigningError("repo")
    for name in ("commondir", "config.worktree"):
        try:
            os.stat(name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            continue
        raise SigningError("repo")
    with os.fdopen(
        os.open(
            "config", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
        ),
        "rb",
    ) as f:
        meta = os.fstat(f.fileno())
        if (
            not stat.S_ISREG(meta.st_mode)
            or meta.st_uid != os.getuid()
            or meta.st_nlink != 1
        ):
            raise SigningError("repo")
        data = f.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise SigningError("config")
    base, managed = _split(data)
    keys = _config_keys(base)
    settings = (
        "gpg.format",
        "gpg.ssh.program",
        "user.signingkey",
        "commit.gpgsign",
        "tag.gpgsign",
    )
    overrides = tuple(k for k in settings if k.encode() in keys)
    repo = Repository(
        root,
        (info.st_dev, info.st_ino),
        hashlib.sha256(data).digest(),
        managed,
        overrides,
    )
    return repo, base, meta


def inspect(root: Path) -> Repository:
    root = root.resolve(strict=True)
    directory = os.open(root / ".git", os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        return _read(root, directory)[0]
    finally:
        os.close(directory)


def _check_key(options, fingerprint, token):
    current, keys = files.available_keys(fingerprint)
    if token != current or options.key not in keys:
        raise SigningError("device")
    if options.program != files._tool(options.key):
        raise SigningError("unsupported")


def update(repo, options, fingerprint, token, cancel: Event):
    if bool(repo.managed) == bool(options):
        raise SigningError("changed")
    if options:
        _check_key(options, fingerprint, token)
    directory = os.open(repo.root / ".git", os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fd = os.open(
                "config.lock",
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
                dir_fd=directory,
            )
        except FileExistsError:
            raise SigningError("locked") from None
        try:
            with os.fdopen(fd, "wb") as output:
                current, base, meta = _read(repo.root, directory)
                if repo != current:
                    raise SigningError("changed")
                data = base
                if options:
                    body = options.block().encode() + END
                    data += (
                        START + hashlib.sha256(body).hexdigest().encode() + b"\n" + body
                    )
                if len(data) > LIMIT:
                    raise SigningError("config")
                _config_keys(data)
                output.write(data)
                output.flush()
                os.fchmod(output.fileno(), stat.S_IMODE(meta.st_mode) & 0o777)
                os.fsync(output.fileno())
            if inspect(repo.root) != repo:
                raise SigningError("changed")
            if cancel.is_set():
                raise SigningError("cancelled")
            os.replace(
                "config.lock", "config", src_dir_fd=directory, dst_dir_fd=directory
            )
            return hashlib.sha256(data).digest()
        except BaseException:
            os.unlink("config.lock", dir_fd=directory)
            raise
    finally:
        os.close(directory)


def _demo_command(home, args, cancel, stage="demo"):
    signing = stage in ("commit", "tag")
    if cancel.is_set():
        raise SigningError("cancelled")
    env = _environment(home)
    env["TMPDIR"] = str(home)
    if signing:
        env["SSH_AUTH_SOCK"] = str(agent.SOCKET)
    with subprocess.Popen(
        [GIT, *args],
        env=env,
        cwd=home,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    ) as proc:
        try:
            deadline = time.monotonic() + 120
            with touch_phase(stage, signing):
                while proc.poll() is None:
                    if cancel.wait(0.05):
                        raise SigningError("cancelled")
                    if time.monotonic() > deadline:
                        raise SigningError("timeout")
            if proc.returncode:
                raise SigningError(stage)
        finally:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


def rehearse(options, fingerprint, token, cancel):
    """Sign two synthetic objects. No user repository, identities or hooks."""
    with tempfile.TemporaryDirectory(prefix="yubiui-git-") as tmp:
        home = Path(tmp)
        _demo_command(home, ["init", "--quiet", "--template="], cancel)
        config = home / ".git/config"
        with config.open("ab") as f:
            f.write(b"\n" + options.block().encode())
        trust = home / "signers"
        trust.write_text(
            'demo@example.invalid namespaces="git" ' + options.key.line + "\n",
            encoding="ascii",
        )
        prefix = [
            "-c",
            "user.name=yubiUI Demo",
            "-c",
            "user.email=demo@example.invalid",
            "-c",
            f"gpg.ssh.allowedSignersFile={trust}",
        ]
        for kind, ref, cmd in (
            ("commit", "HEAD", ["commit", "--allow-empty", "-S", "-m", "yubiUI demo"]),
            ("tag", "demo", ["tag", "-s", "demo", "-m", "yubiUI demo"]),
        ):
            _check_key(options, fingerprint, token)
            if cancel.is_set():
                raise SigningError("cancelled")
            _demo_command(home, prefix + cmd, cancel, kind)
            _demo_command(
                home, prefix + ["verify-" + kind, ref], cancel, "verify-" + kind
            )
        _check_key(options, fingerprint, token)
