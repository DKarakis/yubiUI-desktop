# yubiUI

A macOS desktop application for managing a selected YubiKey with a Turkish-language interface, including a read-only two-key recovery wizard. Built with Python 3.13, PySide6, and `yubikit`.

## Status

yubiUI is in **alpha**. Core read-only flows and the macOS UI have been validated with a YubiKey 5C NFC running firmware 5.8.0. Many destructive or device-writing flows still require validation on a dedicated test key. Use recovery information and a second security key where appropriate.

Local `.app` and DMG builds are development artifacts, not production releases. Local Developer ID signing has been validated. Third-party notices and the official Qt SBOMs are bundled; notarization is still required for a normal public binary installation.

## Features

- Device overview and read-only security audit
- Read-only recovery wizard for comparing two YubiKeys and planning independent recovery access
- OATH TOTP/HOTP accounts, QR/URI/manual enrollment, favorites, access-password support, and a ⌘K quick-copy palette
- PIV keys, certificates, CSR, SSH public keys, PIN/PUK, and management-key rotation
- Physical Yubico OTP slot configuration with backup confirmation
- FIDO2 PIN, resident passkeys, and security-key SSH generation
- OpenPGP keys, touch policies, cardholder data, and PIN management
- USB/NFC capabilities and FIDO2 user-verification policies
- macOS menu-bar device status, favorites-first quick TOTP copying, and optional code hiding
- Automatic clipboard clearing for one-time codes and other sensitive values, including unchanged values on quit
- Limited operation history without secrets, account names, or raw errors
- JSON diagnostics without serial numbers, fingerprints, or credential metadata
- Optional login at startup using a macOS LaunchAgent

## Requirements

- macOS 13 or later
- Python 3.13 and [uv](https://docs.astral.sh/uv/)
- A supported YubiKey
- System `ssh-keygen` for FIDO2 security-key SSH generation

The project intentionally pins `yubikit==1.0.0b0`. Review OATH, PIV CSR, OpenPGP, and ClientPin behavior before upgrading it.

## Run from source

```bash
uv sync
.venv/bin/python main.py
```

Force a theme when needed:

```bash
YUBIUI_THEME=dark .venv/bin/python main.py
YUBIUI_THEME=light .venv/bin/python main.py
```

## macOS USB HID permission

Opening the OTP or FIDO USB interfaces may trigger macOS's **Input Monitoring** permission prompt. The native YubiKey connection uses this access; yubiUI does not register a global keyboard listener. If access is denied, the application explains how to enable it under **System Settings → Privacy & Security → Input Monitoring** and preserves the technical error in the dialog's details. Fully quit and reopen yubiUI after changing the permission. Smart-card features such as Authenticator and PIV remain available without it.

Permissions are evaluated per application, so running from a terminal and running the packaged app can produce different results. Ad-hoc builds use a changing `cdhash`, which can leave the Input Monitoring grant tied to an older build. Use the same Developer ID identity for local development to keep a stable code requirement. If an old ad-hoc grant is stale, `tccutil reset ListenEvent app.yubiui` removes only yubiUI's Input Monitoring grant; run it only with the user's explicit approval, then grant the Developer ID-signed app once.

## Validate

```bash
uv lock --check
.venv/bin/python -m compileall -q yubiui main.py smoke_test.py screenshot.py packaging/*.py
.venv/bin/python smoke_test.py
YUBIUI_THEME=dark .venv/bin/python screenshot.py
YUBIUI_THEME=light .venv/bin/python screenshot.py
```

Screenshots are written to a temporary `yubiui-screenshots-*` directory. Do not publish screenshots containing real device serial numbers or account metadata.

Never run automated write or destructive tests on your only YubiKey. Use a test device and verify account recovery first.

## Build a local macOS package

```bash
.venv/bin/python packaging/build_macos.py
```

Outputs:

- `dist/yubiUI.app`
- `dist/yubiUI-<version>-unsigned.dmg`

Create a source-only archive from the reviewed desktop commit with:

```bash
git archive --format=tar.gz --prefix=yubiUI-0.1.0/ \
  --output=dist/yubiUI-0.1.0-source.tar.gz HEAD
```

With `CODESIGN_IDENTITY` set and `NOTARY_PROFILE` unset, the outputs are `dist/yubiUI.app` and `dist/yubiUI-0.1.0.dmg`, signed locally but not notarized; nothing is uploaded to Apple. A signing identity's SHA-1 value can be used if a localized identity name is not accepted by `codesign`.

Notarization requires your own credentials and an explicit decision to upload the package to Apple:

```bash
CODESIGN_IDENTITY="Developer ID Application: …" \
NOTARY_PROFILE="…" \
.venv/bin/python packaging/build_macos.py
```

## Recovery wizard

Open **Cihaz → Kurtarma sihirbazı…** or use the button on the overview page. Read the daily key first, then remove it and connect the backup key. The wizard compares model/firmware, enabled applications, OATH account counts, PIV slot occupancy, and FIDO2 PIN state. It does not write to either device, request passwords, store account names, or include serial numbers in the plan. Profiles are held only in memory and discarded when the wizard closes.

The wizard does not clone private keys, passkeys, or OATH secrets. It guides you to use service QR/recovery flows for existing TOTP accounts, register a separate passkey for the backup key, and generate independent PIV/SSH keys. Two successful access tests are required before treating the backup as ready.

## Third-party licenses and Qt replacement

The application menu includes **Üçüncü Taraf Lisansları…**, with the bundled third-party license texts and source references. Packaged apps also contain the official Qt SPDX/CycloneDX inventories under `Contents/Resources/licenses`. Qt/PySide6 6.12.1 is used under LGPLv3 as unmodified shared libraries. The source revisions and instructions for replacing a compatible Qt library and re-signing a local test build are documented in [NOTICE](NOTICE).

## Security model

- Device I/O runs sequentially on one worker thread. Device objects are never passed to the GUI thread.
- Operations recheck a fingerprint derived from the device serial number rather than treating the shared reader/HID path as a unique device identity. If no serial is available, ambiguous matches are refused. OTP, Advanced, and PIV certificate state is invalidated on device changes and before refreshes; PIV generation fails closed when slot state cannot be verified. It checks both key and certificate absence, and rolls back only the newly generated key/certificate if the certificate stage fails; cleanup failure is reported explicitly.
- PINs, passwords, OATH secrets, management keys, and private keys must never be logged. FIDO2 SSH PINs are passed to askpass through an inherited file descriptor, not an environment variable.
- OATH access keys are held only in memory and cleared when the device changes or disconnects.
- Recovery profiles contain only device model/firmware, capability names, OATH counts, PIV occupancy, and FIDO2 PIN state; they are never persisted. The wizard rejects stale results and the same physical key in both roles.
- Favorites use a SHA-256 digest of the credential ID; secrets are not stored in preferences.
- Operation history contains only timestamp, page, a fixed action label, and success/failure status.
- Diagnostics exclude serial numbers, fingerprints, account metadata, identities, and raw errors.
- Private keys and passkeys generated on the YubiKey cannot be exported. Prefer registering a second key with each service rather than “backing up” a hardware private key.
- FIDO2 SSH generation requires exactly the selected YubiKey before and after `ssh-keygen`. Output files are staged locally and published without overwriting existing files only after the device check. OpenSSH selects the authenticator itself, so keep only that YubiKey connected throughout generation. A disconnect/swap between checks that is undone before the post-check cannot be ruled out by these guards.

See [SECURITY.md](SECURITY.md) for reporting guidance and [HANDOFF.md](HANDOFF.md) for detailed architecture notes.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Small, reviewable changes with device-safe tests are preferred.

## License

Project source is licensed under [Apache License 2.0](LICENSE), Copyright 2026 yubiUI contributors.

Third-party dependencies retain their own licenses. See [NOTICE](NOTICE) for the reviewed inventory, matching source revisions, and Qt library-replacement instructions.
