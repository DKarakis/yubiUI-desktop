import base64
import os

import pytest
from hypothesis import settings

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
settings.register_profile("nightly", max_examples=500, derandomize=False)
if profile := os.getenv("HYPOTHESIS_PROFILE"):
    settings.load_profile(profile)


@pytest.fixture(scope="session")
def key_line():
    """Synthetic SSH framing for parser tests only. No signing material."""

    def make(algorithm="ssh-ed25519", value=1):
        name = algorithm.encode()
        raw = len(name).to_bytes(4, "big") + name + bytes([value]) * 32
        return algorithm + " " + base64.b64encode(raw).decode()

    return make
