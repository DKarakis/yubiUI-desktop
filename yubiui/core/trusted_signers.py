"""Opt-in local storage of normalized public keys and signer identities."""

import json

from PySide6.QtCore import QSettings

from .file_signing import Signer, SigningError, parse_signer


class TrustedSigners:
    SETTING = "file_signing/signers"

    def __init__(self, settings: QSettings):
        self.settings = settings

    def entries(self) -> list[Signer]:
        self.settings.sync()
        if self.settings.status() != QSettings.Status.NoError:
            raise SigningError("directory")
        try:
            records = json.loads(self.settings.value(self.SETTING, "[]"))
            if not isinstance(records, list):
                raise ValueError
            result = []
            for record in records:
                if not isinstance(record, dict):
                    raise ValueError
                identity, line = record["identity"], record["key"]
                if not isinstance(identity, str) or not isinstance(line, str):
                    raise ValueError
                signer = parse_signer(f"{identity} {line}", identity)
                if (
                    signer.key.line != line
                    or signer.identity != identity
                    or signer in result
                    or (
                        identity != "local"
                        and any(s.identity == identity for s in result)
                    )
                ):
                    raise ValueError
                result.append(signer)
            return result
        except (KeyError, TypeError, ValueError, SigningError) as exc:
            raise SigningError("directory") from exc

    def update(self, signer: Signer, *, remove: bool = False):
        entries = self.entries()
        if remove:
            if signer not in entries:
                raise SigningError("directory")
            entries.remove(signer)
        elif signer not in entries:
            if signer.identity != "local" and any(
                s.identity == signer.identity for s in entries
            ):
                raise SigningError("rotation")
            entries.append(signer)
        records = [{"identity": s.identity, "key": s.key.line} for s in entries]
        self.settings.setValue(self.SETTING, json.dumps(records))
        self.settings.sync()
        if self.settings.status() != QSettings.Status.NoError:
            raise SigningError("directory")
