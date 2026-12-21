"""Run the application rehearsal with a disposable software key and agent."""

import os
import subprocess
import tempfile
import time
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest

from yubiui.core import git_signing as git
from yubiui.core import ssh_agent as ssh


@pytest.fixture
def signing_agent(monkeypatch):
    configured = os.environ.get("YUBIUI_TEST_OPENSSH_BIN")
    tools = Path(configured or "/usr/bin").resolve()
    # Keep the Unix socket path within macOS limits, even with long CI paths.
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="yui-") as folder:
        home = Path(folder)
        sock = home / "agent.sock"
        key = home / "key"
        env = git._environment(home)
        env["SSH_AUTH_SOCK"] = str(sock)
        kind = ["-t", "mldsa44-ed25519"] if configured else ["-t", "ecdsa", "-b", "384"]
        subprocess.run(
            [
                tools / "ssh-keygen",
                "-q",
                *kind,
                "-N",
                "",
                "-C",
                "YubiKey #123 PIV Slot 9a",
                "-f",
                key,
            ],
            check=True,
            env=env,
            stdin=subprocess.DEVNULL,
            timeout=10,
        )
        public = ssh.public_key(key.with_suffix(".pub").read_text())
        assert public.algorithm == (ssh.ED if configured else git.files.P384)
        agent = subprocess.Popen(
            [tools / "ssh-agent", "-D", "-a", sock],
            env=env,
            cwd=home,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 5
            while not sock.is_socket():
                if agent.poll() is not None or time.monotonic() > deadline:
                    pytest.fail("Temporary agent failed to start")
                time.sleep(0.02)
            subprocess.run(
                [tools / "ssh-add", key],
                check=True,
                env=env,
                stdin=subprocess.DEVNULL,
                timeout=10,
            )
            key.unlink()
            config = SimpleNamespace(
                enabled_capabilities={ssh.TRANSPORT.USB: ssh.CAPABILITY.PIV}
            )
            device = SimpleNamespace(
                info=SimpleNamespace(serial=123, version_name="5.8.0", config=config)
            )
            monkeypatch.setattr(ssh, "SOCKET", sock)
            monkeypatch.setattr(ssh, "openssh_directory", lambda: tools)
            monkeypatch.setattr(
                git.files, "with_device", lambda fingerprint, callback: callback(device)
            )
            token, keys = git.files.available_keys("test")
            assert keys == (public,)
            yield git.Options(public, tools / "ssh-keygen", False, False), token
        finally:
            agent.terminate()
            agent.wait(timeout=5)


@pytest.mark.parametrize("interruption", [None, "cancelled", "device"])
def test_application_rehearsal(signing_agent, monkeypatch, interruption):
    options, token = signing_agent
    stop = Event()
    calls = []
    run = git._demo_command

    def record(home, args, cancel, stage="demo"):
        run(home, args, cancel, stage)
        calls.append((home, stage))
        if stage == "verify-commit":
            if interruption == "cancelled":
                stop.set()
            elif interruption == "device":
                monkeypatch.setattr(ssh, "socket_identity", lambda: (0, 0))

    monkeypatch.setattr(git, "_demo_command", record)
    expected = ["demo", "commit", "verify-commit"]
    if interruption:
        with pytest.raises(git.SigningError, match=f"^{interruption}$"):
            git.rehearse(options, "test", token, stop)
    else:
        git.rehearse(options, "test", token, stop)
        expected.extend(["tag", "verify-tag"])
    assert [stage for _, stage in calls] == expected
    assert all(not home.exists() for home, _ in calls)


def test_application_file_signing(signing_agent, tmp_path, monkeypatch):
    options, token = signing_agent
    source = tmp_path / "example"
    source.write_bytes(b"application signing test")
    stop = Event()
    doc = git.files.inspect_file(source, stop)
    git.files.sign(doc, "test", token, options.key, stop)
    # Public-key verification must still work without a reachable agent.
    monkeypatch.setattr(ssh, "SOCKET", tmp_path / "missing")
    signer = git.files.Signer(options.key)
    git.files.verify(doc, doc.destination, signer, stop)
    source.write_bytes(b"changed")
    with pytest.raises(git.SigningError, match="^verify$"):
        git.files.verify(
            git.files.inspect_file(source, stop), doc.destination, signer, stop
        )


def test_reject_changed_tool(signing_agent, tmp_path):
    from dataclasses import replace

    options, token = signing_agent
    changed = replace(options, program=tmp_path / "ssh-keygen")
    with pytest.raises(git.SigningError, match="^unsupported$"):
        git.rehearse(changed, "test", token, Event())


def test_smoke_agent_reaped_when_window_fails(monkeypatch):
    import smoke_test

    agents = []
    launch = subprocess.Popen

    def track(args, *extra, **kwargs):
        process = launch(args, *extra, **kwargs)
        if Path(args[0]).name == "ssh-agent":
            agents.append(process)
        return process

    def fail():
        raise RuntimeError("window init probe")

    monkeypatch.setattr(smoke_test, "MainWindow", fail)
    monkeypatch.setattr(subprocess, "Popen", track)
    try:
        with pytest.raises(RuntimeError, match="window init probe"):
            smoke_test.check_git_signing()
        assert len(agents) == 1
        assert agents[0].returncode is not None
    finally:
        for agent in agents:
            if agent.poll() is None:
                agent.terminate()
                agent.wait(timeout=5)
