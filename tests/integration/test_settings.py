from PySide6.QtCore import QSettings

from yubiui.core.file_signing import parse_signer
from yubiui.core.trusted_signers import TrustedSigners


def test_persistence(tmp_path, key_line):
    def reopen():
        return TrustedSigners(
            QSettings(str(tmp_path / "signers.ini"), QSettings.Format.IniFormat)
        )

    signer = parse_signer(key_line(), "local")
    reopen().update(signer)
    assert reopen().entries() == [signer]
    reopen().update(signer, remove=True)
    assert reopen().entries() == []
