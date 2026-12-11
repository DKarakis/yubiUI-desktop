# Contributing to yubiUI

Thanks for helping improve yubiUI. Favor small, focused changes with clear security boundaries and reproducible validation.

## Development setup

The application requires macOS 13+, Python 3.13, and uv. The device-free test suite also runs on Ubuntu CI.

```bash
uv sync --frozen
uv run --frozen python main.py
```

The UI supports Turkish and English. Source strings remain Turkish, `translations/yubiui_en.ts` contains the English catalog, and the compiled `.qm` file is included in the app. Function and variable names, docstrings, and code comments use English. Preserve the light/dark themes, scroll containers, 40 px sidebar rows, and macOS menu/template-icon behavior.

## Pull request workflow

- Discuss significant behavior or dependency changes in an issue first.
- Create a focused branch and keep unrelated cleanup out of the change.
- Link the issue, complete the pull request checklist, and include redacted screenshots for visible UI changes.
- Keep CI green. A maintainer reviews the change before merge; do not bypass failing checks.
- Update `CHANGELOG.md` for notable user-facing changes and follow `RELEASING.md` for version releases.
- Follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Before submitting a change

Run:

```bash
uv lock --check
uv sync --frozen
uv run --frozen ruff check .
uv run --frozen ruff format --check .
uv run --frozen python packaging/update_translations.py
git diff --exit-code -- translations yubiui/assets/translations
uv run --frozen python -m compileall -q yubiui main.py smoke_test.py screenshot.py tools/*.py packaging/*.py
uv run --frozen python smoke_test.py
```

For UI changes, inspect both languages and both themes:

```bash
YUBIUI_LANGUAGE=en YUBIUI_THEME=dark uv run --frozen python screenshot.py
YUBIUI_LANGUAGE=en YUBIUI_THEME=light uv run --frozen python screenshot.py
YUBIUI_LANGUAGE=tr YUBIUI_THEME=dark uv run --frozen python screenshot.py
YUBIUI_LANGUAGE=tr YUBIUI_THEME=light uv run --frozen python screenshot.py
```

The language menu persists `system`, `en`, or `tr` and applies after restart. `YUBIUI_LANGUAGE` overrides the saved choice for development and screenshots without changing it.

For public README previews, use only the synthetic demo mode. It disables device polling and fills every page with reserved example identities, `00000000`, and synthetic codes:

```bash
YUBIUI_LANGUAGE=en YUBIUI_THEME=light uv run --frozen python screenshot.py --demo --page overview --output docs/assets
YUBIUI_LANGUAGE=tr YUBIUI_THEME=dark uv run --frozen python screenshot.py --demo --page authenticator --output docs/assets
```

Never publish screenshots from a real user device. The demo capture is also exercised in `smoke_test.py` with device I/O explicitly blocked.

For packaging changes, build and launch `dist/yubiUI.app`, then verify the DMG with `hdiutil verify` and a read-only mount. If direct verification fails on a supported macOS release, record the tool error and validate the mounted image and app signature instead. Review the bundled third-party notices and Qt SBOMs; `yubiui/core/notices.py` requires reviewed versions to match `packaging/licenses` and `NOTICE`.

## Translations

- Wrap user-facing text with `QCoreApplication.translate(context, text)`. Use `QT_TRANSLATE_NOOP` for module/class constants and translate them when displayed.
- Do not translate dictionary keys, `QSettings` keys, object names, file names, protocol values, or test fixtures.
- Preserve `{0}`-style placeholders, format specifications, newlines, and technical terms. Do not concatenate translated fragments when a complete sentence is required.
- Run `uv run --frozen python packaging/update_translations.py` after changing source strings. Edit English translations in `translations/yubiui_en.ts` (Qt Linguist works well), rerun the command, and commit both the `.ts` and generated `.qm` files.
- Empty/unfinished translations and mismatched placeholders fail validation. English runtime tests cover page titles, dynamic device state, dialogs, OTP selection, quick TOTP, and certificate formatting.
- Adding another language requires a new catalog, loader/menu entries, and an update to the translation build and CI checks.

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

Update `docs/ARCHITECTURE.md` when architecture or security rules change, and `docs/TESTING.md` when validation commands or results change. Track remaining work in [GitHub issues and milestones](https://github.com/DKarakis/yubiUI-desktop/issues).

## License and attribution

By contributing, you agree that your contributions are licensed under Apache License 2.0. Keep third-party license and notice obligations intact. Do not add a dependency without confirming its license, documenting it in `NOTICE`, and using the existing project toolchain where possible.
