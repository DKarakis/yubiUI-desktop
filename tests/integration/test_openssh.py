"""Real OpenSSH file signatures. An explicit test toolchain must support hybrid keys."""

import os
import subprocess
from pathlib import Path
from threading import Event

import pytest

from yubiui.core import file_signing as files


def test_detached_signature(tmp_path, monkeypatch):
    configured = os.environ.get("YUBIUI_TEST_OPENSSH_BIN")
    tools = Path(configured or "/usr/bin")
    monkeypatch.setattr(files.agent, "openssh_directory", lambda: tools)
    if configured:
        status, names = files.agent.run_probe(str(tools / "ssh"), "-Q", "key")
        assert status == 0 and files.agent.ED in names.splitlines()

    def run(*args, data=b""):
        return subprocess.run(
            [tools / "ssh-keygen", *args],
            env={
                "HOME": str(tmp_path),
                "PATH": "/usr/bin:/bin",
                "SSH_ASKPASS_REQUIRE": "never",
            },
            input=data,
            timeout=10,
            check=True,
            capture_output=True,
        ).stdout

    key = tmp_path / "one"
    run("-q", "-t", "mldsa44-ed25519" if configured else "ed25519", "-N", "", "-f", key)
    signer = files.read_signer(key.with_suffix(".pub"), "local")
    assert signer.key.algorithm == (files.agent.ED if configured else "ssh-ed25519")
    path = tmp_path / "input"
    path.write_bytes(b"test document")
    stop = Event()
    doc = files.inspect_file(path, stop)
    sig = doc.destination
    sig.write_bytes(run("-Y", "sign", "-n", "file", "-f", key, data=path.read_bytes()))
    files.verify(doc, sig, signer, stop)
    path.write_bytes(b"test document!")
    with pytest.raises(files.SigningError, match="^verify$"):
        files.verify(files.inspect_file(path, stop), sig, signer, stop)
