# Contributing to yubiUI

Thanks for helping improve yubiUI. Favor small, focused changes with clear security boundaries and reproducible validation.

## Development setup

Requirements: macOS 13+, Python 3.13, and uv.

```bash
uv sync
.venv/bin/python main.py
```

The UI language is Turkish. Preserve the existing light/dark themes, scroll containers, 40 px sidebar rows, and macOS menu/template-icon behavior.

## Before submitting a change

Run:

```bash
uv lock --check
.venv/bin/python -m compileall -q yubiui main.py smoke_test.py screenshot.py packaging/*.py
.venv/bin/python smoke_test.py
```

For UI changes, also inspect both themes with real page data:

```bash
YUBIUI_THEME=dark .venv/bin/python screenshot.py
YUBIUI_THEME=light .venv/bin/python screenshot.py
```

For packaging changes, build and launch `dist/yubiUI.app`, then verify the DMG with `hdiutil verify` and a read-only mount. If direct verification fails on a supported macOS release, record the tool error and validate the mounted image and app signature instead. Review the bundled third-party notices and Qt SBOMs; `yubiui/core/notices.py` requires reviewed versions to match `packaging/licenses` and `NOTICE`.

## Device safety

- Keep all device I/O on the single-threaded `QThreadPool`; re-enumerate the device in the worker and verify its fingerprint.
- Never pass a YubiKey device object to the GUI thread or drop it on another thread.
- Clear PIN-protected state in `reset_transient()` when the device changes or disconnects.
- Do not run write, reset, delete, PIN, or capability tests on a contributor's only real YubiKey.
- Use a dedicated test device, synthetic credentials, and a documented recovery path for write tests.
- Keep the pinned `yubikit==1.0.0b0` behavior in mind, especially OATH touch metadata, ClientPin consume/restore, PIV CSR, and OpenPGP `PwStatus` fields.

## Secrets and personal data

Never log or commit PINs, passwords, OATH secrets, management keys, private keys, real passkey metadata, or unredacted device diagnostics.

Operation history must remain limited to timestamp, page, fixed action label, and success/failure. Do not add raw errors, user input, account names, file paths, or credential metadata.

Diagnostics must not include serial numbers, fingerprints, identities, credential metadata, or raw errors.

## Tests and documentation

Add regression coverage to `smoke_test.py` for behavior changes. Tests must not write to a real device; use fakes, temporary directories, and isolated `launchctl` runners.

Update `HANDOFF.md` when architecture, validation status, commands, or security rules change. Update `BACKLOG.md` when remaining work changes.

## License and attribution

By contributing, you agree that your contributions are licensed under Apache License 2.0. Keep third-party license and notice obligations intact. Do not add a dependency without confirming its license, documenting it in `NOTICE`, and using the existing project toolchain where possible.
