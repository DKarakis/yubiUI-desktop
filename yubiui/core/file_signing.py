"""Detached SSH signatures. Call only on the serialized device worker."""

import hashlib
import os
import re
import select
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from threading import Event

from . import ssh_agent as agent
from .ops import with_device
from .touch import touch_phase

P384 = "ecdsa-sha2-nistp384"
SIGNING_TYPES = (agent.ED, agent.EC, P384)
MAX_METADATA = 128 * 1024
TIMEOUT = 120


class SigningError(Exception):
    """Fixed reason code only. Never include command output or user data."""


@dataclass(frozen=True)
class Document:
    path: Path
    metadata: tuple[int, ...]
    digest: str

    @property
    def size(self):
        return self.metadata[2]

    @property
    def destination(self):
        return self.path.with_name(self.path.name + ".sig")


@dataclass(frozen=True)
class Signer:
    key: agent.PublicKey
    identity: str = "local"


def _check(cancel: Event):
    if cancel.is_set():
        raise SigningError("cancelled")


def _metadata(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _open(path: Path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise SigningError("file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    stream = os.fdopen(fd, "rb")
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        stream.close()
        raise SigningError("file")
    return stream


def _small(path):
    with _open(path) as stream:
        data = stream.read(MAX_METADATA + 1)
    if not data or len(data) > MAX_METADATA:
        raise SigningError("file")
    return data


def read_signature(path: Path) -> bytes:
    try:
        return _small(path)
    except (OSError, SigningError):
        raise SigningError("signature") from None


def read_signer(path: Path, identity: str) -> Signer:
    """Bare .pub files use a local label. Named signers need an explicit binding."""
    return parse_signer(_small(path).decode("utf-8", errors="replace"), identity)


def parse_signer(text: str, identity: str) -> Signer:
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9@._+-]{0,253}", identity):
        raise SigningError("identity")
    lines = text.strip().splitlines()
    if len(lines) != 1:
        raise SigningError("key")
    line = lines[0]
    key = agent.public_key(line)
    if key:
        if identity != "local":
            raise SigningError("identity")
    else:
        fields = line.split(maxsplit=1)
        if len(fields) != 2 or fields[0] != identity:
            raise SigningError("identity")
        key = agent.public_key(fields[1])
    if not key or key.algorithm not in (
        *SIGNING_TYPES,
        "ssh-ed25519",
        "ssh-rsa",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp521",
    ):
        raise SigningError("key")
    return Signer(key, identity)


def _unchanged(doc):
    if _metadata(doc.path.lstat()) != doc.metadata:
        raise SigningError("changed")


def inspect_file(path: Path, cancel: Event) -> Document:
    digest = hashlib.sha256()
    with _open(path) as stream:
        initial = _metadata(os.fstat(stream.fileno()))
        while True:
            _check(cancel)
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    doc = Document(path, initial, digest.hexdigest())
    _unchanged(doc)
    return doc


def _tool(key):
    directory = agent.openssh_directory()
    tool = directory / "ssh-keygen"
    status, types = agent.run_probe(str(directory / "ssh"), "-Q", "key")
    if (
        status
        or key.algorithm not in types.splitlines()
        or not os.access(tool, os.X_OK)
    ):
        raise SigningError("unsupported")
    return tool


def _stream(doc, args, cancel, *, signing=False):
    """Feed the approved bytes without blocking cancellation on a full pipe."""
    _check(cancel)
    _unchanged(doc)
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "SSH_ASKPASS_REQUIRE": "never"}
    if signing:
        env["SSH_AUTH_SOCK"] = str(agent.SOCKET)
    deadline = time.monotonic() + TIMEOUT

    def check():
        _check(cancel)
        if time.monotonic() >= deadline:
            raise SigningError("timeout")

    with _open(doc.path) as source, tempfile.TemporaryFile() as output:
        if _metadata(os.fstat(source.fileno())) != doc.metadata:
            raise SigningError("changed")
        process = subprocess.Popen(
            args,
            stdin=subprocess.PIPE,
            stdout=output,
            stderr=subprocess.DEVNULL,
            env=env,
            start_new_session=True,
        )
        try:
            digest = hashlib.sha256()
            pipe = process.stdin
            os.set_blocking(pipe.fileno(), False)
            while chunk := source.read(256 * 1024):
                digest.update(chunk)
                pending = memoryview(chunk)
                while pending:
                    check()
                    if select.select([], [pipe], [], 0.1)[1]:
                        pending = pending[os.write(pipe.fileno(), pending) :]
            if digest.hexdigest() != doc.digest:
                raise SigningError("changed")
            # EOF asks ssh-keygen to sign. Never signal it on partial input.
            _unchanged(doc)
            check()
            pipe.close()
            with touch_phase("agent", signing):
                while process.poll() is None:
                    check()
                    cancel.wait(0.05)
            check()
            _unchanged(doc)
            if process.returncode:
                raise SigningError("sign" if signing else "verify")
            output.seek(0)
            return output.read(MAX_METADATA + 1)
        except BrokenPipeError:
            raise SigningError("sign" if signing else "verify") from None
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()
            process.stdin.close()


def verify(doc: Document, signature: Path, signer: Signer, cancel: Event):
    tool = _tool(signer.key)
    with tempfile.TemporaryDirectory() as tmp:
        allowed = Path(tmp) / "allowed"
        allowed.write_text(
            f'{signer.identity} namespaces="file" {signer.key.line}\n', encoding="ascii"
        )
        detached = Path(tmp) / "signature"
        detached.write_bytes(read_signature(signature))
        _stream(
            doc,
            [
                tool,
                "-Y",
                "verify",
                "-f",
                allowed,
                "-I",
                signer.identity,
                "-n",
                "file",
                "-s",
                detached,
            ],
            cancel,
        )


def signing_options(fingerprint: str):
    token = agent.socket_identity()
    if token is None:
        raise SigningError("agent")
    try:
        report = with_device(
            fingerprint, lambda device: agent.inspect_agent(device, list_keys=True)
        )
    except RuntimeError:
        raise SigningError("device") from None
    if report.read_failed or not report.socket or agent.socket_identity() != token:
        raise SigningError("agent")
    keys = tuple(
        key
        for key in report.keys or ()
        if key.algorithm in SIGNING_TYPES
        and (key.algorithm == P384 or key.algorithm in report.supported)
    )
    if not keys and any(k.algorithm in (agent.ED, agent.EC) for k in report.keys or ()):
        raise SigningError("unsupported")
    if not keys:
        raise SigningError("key")
    return token, keys, report


def available_keys(fingerprint: str):
    token, keys, _ = signing_options(fingerprint)
    return token, keys


def sign(doc: Document, fingerprint: str, token, key: agent.PublicKey, cancel: Event):
    """Sign via a selected agent identity and publish only after verification."""

    def confirm_key():
        _check(cancel)
        current, keys = available_keys(fingerprint)
        if current != token or key not in keys:
            raise SigningError("device")

    _check(cancel)
    if os.path.lexists(doc.destination):
        raise SigningError("exists")
    tool = _tool(key)
    confirm_key()
    with tempfile.TemporaryDirectory() as tmp:
        public = Path(tmp) / "selected.pub"
        public.write_text(key.line + "\n", encoding="ascii")
        signature = _stream(
            doc, [tool, "-Y", "sign", "-f", public, "-n", "file"], cancel, signing=True
        )
        if not signature or len(signature) > MAX_METADATA:
            raise SigningError("sign")
        staged = Path(tmp) / "candidate.sig"
        staged.write_bytes(signature)
        verify(doc, staged, Signer(key), cancel)
    confirm_key()
    with tempfile.TemporaryDirectory(dir=doc.path.parent, prefix=".yubiui-") as tmp:
        staged = Path(tmp) / "verified.sig"
        staged.write_bytes(signature)
        _unchanged(doc)
        _check(cancel)
        try:
            os.link(staged, doc.destination)
        except FileExistsError:
            raise SigningError("exists") from None
