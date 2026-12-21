import subprocess
from pathlib import Path
from threading import Event

import pytest

from yubiui.core import git_signing as git


@pytest.fixture
def repo(tmp_path, monkeypatch, key_line):
    subprocess.run(
        [git.GIT, "init", "--quiet", "--template=", tmp_path],
        env=git._environment(tmp_path),
        check=True,
    )
    key = git.agent.public_key(key_line(git.agent.ED))
    program = Path("/usr/bin/ssh-keygen")
    monkeypatch.setattr(git.files, "available_keys", lambda fingerprint: (1, [key]))
    monkeypatch.setattr(git.files, "_tool", lambda key: program)
    return (
        git.inspect(tmp_path),
        git.Options(key, program, True, False),
        tmp_path / ".git/config",
    )


def test_round_trip(repo):
    before, opts, path = repo
    original = path.read_bytes()
    digest = git.update(before, opts, "test", 1, Event())
    after = git.inspect(before.root)
    assert after.digest == digest and after.managed == opts.block()
    assert "[commit]" in after.managed and "[tag]" not in after.managed
    git.update(after, None, None, None, Event())
    assert path.read_bytes() == original


@pytest.mark.parametrize("reason", ["locked", "changed", "cancelled", "device"])
def test_failed_update_preserves_config(repo, reason):
    before, opts, path = repo
    stop = Event()
    lock = path.with_suffix(".lock")
    if reason == "locked":
        lock.write_bytes(b"busy")
    if reason == "changed":
        path.write_bytes(path.read_bytes() + b"# concurrent edit\n")
    if reason == "cancelled":
        stop.set()
    original = path.read_bytes()
    with pytest.raises(git.SigningError, match=f"^{reason}$"):
        git.update(before, opts, "test", 2 if reason == "device" else 1, stop)
    assert path.read_bytes() == original
    if reason == "locked":
        assert lock.read_bytes() == b"busy"
    else:
        assert not lock.exists()
