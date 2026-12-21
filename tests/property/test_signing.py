import hashlib
from pathlib import Path

import pytest
from hypothesis import assume, example, given
from hypothesis import strategies as st

from yubiui.core import file_signing as files
from yubiui.core import git_signing as git


@given(st.from_regex(r"[a-zA-Z0-9_][a-zA-Z0-9@._+-]{0,253}", fullmatch=True))
def test_named_binding(key_line, identity):
    line = key_line()
    assert files.parse_signer(f"{identity} {line}", identity).identity == identity
    with pytest.raises(files.SigningError, match="^identity$"):
        files.parse_signer(f"{identity} {line}", "different-" + identity)


@given(st.binary(max_size=80), st.booleans(), st.booleans())
@example("[user]\r\n\tname = Çağrı\r\n[core]\n\tbare = false".encode(), True, False)
def test_preserve_unmanaged_bytes(key_line, original, commits, tags):
    key = git.agent.public_key(key_line(files.P384))
    block = git.Options(key, Path("/usr/bin/ssh-keygen"), commits, tags).block()
    assume(b"# yubiUI signing" not in original and git.END.strip() not in original)
    base = original
    body = block.encode() + git.END
    data = base + git.START + hashlib.sha256(body).hexdigest().encode() + b"\n" + body
    assert git._split(data) == (base, block)
    assert ("[tag]" in block) == tags
    assert ("[commit]" in block) == commits
    with pytest.raises(files.SigningError, match="^edited$"):
        git._split(data + b"# other\n")
