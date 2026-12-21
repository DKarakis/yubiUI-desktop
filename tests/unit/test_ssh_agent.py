from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from yubiui.core import ssh_agent as ssh


@pytest.mark.parametrize(
    ("fw", "expected"),
    [
        ("4.3.1", (ssh.EC,)),
        ("5.6.9", (ssh.EC,)),
        ("5.7.0", (ssh.EC, ssh.ED)),
        ("6.0.0", (ssh.ED,)),
        ("5.7", ()),
        ("7.0.0", ()),
        ("5.8.0x", ()),
    ],
)
def test_candidates(fw, expected):
    assert ssh.candidates(fw, True) == expected
    assert ssh.candidates(fw, False) == ()


@pytest.mark.parametrize(
    ("version", "ok"),
    [("", False), ("?", False), ("0.1.99", False), ("0.2.0_1", True), ("1.0.0", True)],
)
def test_setup(version, ok):
    assert ssh.supports_setup(version) is ok


def test_selection(key_line):
    keys = [key_line(t) for t in (ssh.EC, ssh.ED, "ecdsa-sha2-nistp384")]
    lines = "\n".join(
        f"{line} YubiKey #{n} PIV Slot 9a" for line in reversed(keys) for n in (12, 123)
    )
    assert [k.line for k in ssh.selected_keys(lines, 12)] == keys
    assert ssh.selected_keys(lines, None) == ()
    assert ssh.selected_keys(lines, 1) == ()


@pytest.mark.parametrize(
    ("code", "message", "changed", "failed"),
    [
        (1, "The agent has no identities.", False, False),
        (1, "other", False, True),
        (0, "", True, True),
        (0, "", False, False),
    ],
)
def test_agent_report(monkeypatch, code, message, changed, failed):
    device = SimpleNamespace(
        info=SimpleNamespace(
            version_name="5.8.0",
            serial=12,
            config=SimpleNamespace(
                enabled_capabilities={ssh.TRANSPORT.USB: ssh.CAPABILITY.PIV}
            ),
        )
    )
    monkeypatch.setattr(ssh, "agent_version", lambda: "0.2.0")
    monkeypatch.setattr(
        ssh, "socket_identity", Mock(side_effect=[(1, 1), (1, 2 if changed else 1)])
    )
    probe = Mock(
        side_effect=[
            (0, "OpenSSH_test, other"),
            (0, ssh.ED + "\n" + ssh.EC + "@vendor"),
            (code, message),
        ]
    )
    monkeypatch.setattr(ssh, "run_probe", probe)
    report = ssh.inspect_agent(device, list_keys=True)
    assert report.supported == (ssh.ED,)
    assert report.read_failed is failed
    assert report.socket is not changed
    assert report.keys == (None if failed else ())
    assert probe.call_args.kwargs == {"SSH_AUTH_SOCK": str(ssh.SOCKET)}


@pytest.mark.parametrize("missing", [None, "ssh", "ssh-add", "ssh-keygen"])
def test_complete_homebrew_toolset_required(monkeypatch, tmp_path, missing):
    from pathlib import Path

    monkeypatch.setattr(ssh, "PREFIX", tmp_path)
    tools = tmp_path / "bin"
    tools.mkdir()
    for name in ("ssh", "ssh-add", "ssh-keygen"):
        if name != missing:
            (tools / name).touch()
    assert ssh.openssh_directory() == (Path("/usr/bin") if missing else tools)
