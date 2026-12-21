# yubiUI

[![CI](https://github.com/DKarakis/yubiUI-desktop/actions/workflows/ci.yml/badge.svg)](https://github.com/DKarakis/yubiUI-desktop/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/DKarakis/yubiUI-desktop)](https://github.com/DKarakis/yubiUI-desktop/releases/latest)
[![macOS 13+](https://img.shields.io/badge/macOS-13%2B-333333)](#requirements)
[![Apple Silicon](https://img.shields.io/badge/Apple-Silicon-555555)](#download)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Manage your YubiKey on macOS and check whether your setup supports hybrid post-quantum SSH signatures.** Use a compatible key to sign Git commits, tags and files. Verify file signatures offline, even with the YubiKey unplugged.

[Download](#download) · [SSH & PQ setup](#ssh--pq-on-apple-silicon) · [Git signing](#git-signing) · [File Signing Center](#file-signing-center)

## Post-quantum SSH signatures

Open **SSH & PQ** (⌘9) to compare your YubiKey’s capabilities with local OpenSSH support. Connect to `yubikey-agent` to see which public keys are available. For example, `ssh-mldsa44-ed25519` combines ML-DSA-44 with Ed25519.

Try **Git signing → Test signing** to sign and verify a temporary commit and tag before changing a repository. This tests local signing. SSH login also depends on the server’s accepted algorithms and authorized keys. The check does not test SSH transport key exchange.

<table>
  <tr>
    <th>SSH &amp; PQ · English</th>
    <th>Git signing · Turkish</th>
  </tr>
  <tr>
    <td><img src="docs/assets/yubiui-ssh-agent-light-en.png" alt="SSH and post-quantum compatibility checks in English"></td>
    <td><img src="docs/assets/yubiui-git-signing-dark-tr.png" alt="Repository signing setup and test controls in Turkish"></td>
  </tr>
</table>

## Preview

Switch between Turkish and English, manage authenticator accounts and compare two keys with the read-only recovery wizard.

<table>
  <tr>
    <td><img src="docs/assets/yubiui-overview-light-en.png" alt="yubiUI Overview page in English with synthetic demo data"></td>
    <td><img src="docs/assets/yubiui-authenticator-dark-tr.png" alt="yubiUI Authenticator page in Turkish with synthetic demo accounts"></td>
  </tr>
</table>

English light theme and Turkish dark theme, shown with synthetic data only. No real device serial numbers, accounts, or secrets are included.

## Status

[Hardware tests](docs/TESTING.md#finder-and-git-signing-tests) with a dedicated YubiKey, OpenSSH 10.6p2 and yubikey-agent 0.2.0 verified ML-DSA-44 + Ed25519 signatures on a Git commit and tag. A separate test verified a signed file after the key was removed. These tests used temporary tool paths.

Core read-only flows and the macOS UI have been validated with a YubiKey 5C NFC running firmware 5.8.0. Touch-required TOTP generation and PIV key/certificate/CSR generation were also validated on a second test key, including independent signature checks and cleanup. Other destructive or device-writing flows still require validation on a dedicated test key. Remaining validation and hardening work is tracked in the [v0.1.x hardening milestone](https://github.com/DKarakis/yubiUI-desktop/milestone/1). Use recovery information and a second security key where appropriate.

## Download

The latest stable release for Apple Silicon Macs running macOS 13 or later is available from [GitHub Releases](https://github.com/DKarakis/yubiUI-desktop/releases/latest). It includes the Developer ID signed, Apple-notarized, and stapled DMG, plus the desktop-only source archive and SHA-256 checksums. Third-party notices and the official Qt SBOMs are bundled.

### Homebrew

On Apple Silicon Macs running macOS 13 or later:

```bash
brew tap DKarakis/yubiui
brew trust --cask DKarakis/yubiui/yubiui
brew install --cask yubiui
```

Homebrew 7 and later requires explicit trust for third-party casks. The second command trusts only the yubiUI cask, not the entire tap. See the [yubiUI tap](https://github.com/DKarakis/homebrew-yubiui) for package details.

To update an existing Homebrew installation, run `brew update && brew upgrade --cask yubiui`.

## Features

- Turkish and English interfaces with system-locale detection and a persistent language menu
- Device overview and read-only security audit
- Read-only recovery wizard for comparing two YubiKeys and planning independent recovery access
- OATH TOTP/HOTP accounts, QR/URI/manual enrollment, favorites, access-password support, and a ⌘K quick-copy palette
- [Post-quantum SSH compatibility checks](#ssh--pq-on-apple-silicon), Homebrew service controls, public key export and guided SSH migration
- [Git signing](#git-signing) with per-repository previews, a disposable test repository and undo
- [File Signing Center](#file-signing-center) (⌘⇧S) with Finder actions, batch signing, offline batch verification and an optional trusted signer directory
- [Animated touch guidance](#touch-guidance) during supported operations
- PIV keys, certificates, CSR, SSH public keys, PIN/PUK, and management-key rotation
- Physical Yubico OTP slot configuration with backup confirmation
- FIDO2 PIN, resident passkeys, and security-key SSH generation
- OpenPGP keys, touch policies, cardholder data, and PIN management
- USB/NFC capabilities and FIDO2 user-verification policies
- Sidebar key selector when multiple YubiKeys are connected. Select a model and serial ending to switch keys without changing pages. If you unplug the active key, the next uniquely identifiable key becomes active. If two keys report the same identity, leave only one of them connected to enable selection and naming.
- Use **Overview → Edit alias…** or double-click a key in the sidebar to name it on this Mac. Leave the name blank to remove it. Aliases require a readable device serial number and are stored in local preferences under its hash.
- macOS menu-bar device status, favorites-first quick TOTP copying, and optional code hiding
- Automatic clipboard clearing for one-time codes and other sensitive values, including unchanged values on quit
- Limited operation history without secrets, account names, or raw errors
- JSON diagnostics without serial numbers, fingerprints, or credential metadata
- Optional login at startup using a macOS LaunchAgent

## Requirements

- macOS 13 or later
- A supported YubiKey for device operations
- Compatible OpenSSH tools and yubikey-agent for hybrid signing
- Python 3.13 and [uv](https://docs.astral.sh/uv/) when running from source
- System `ssh-keygen` for FIDO2 security-key SSH generation

The project intentionally pins `yubikit==1.0.0b1`. Review OATH, PIV CSR, OpenPGP, and ClientPin behavior before upgrading it.

## Run from source

```bash
uv sync --frozen
uv run --frozen python main.py
```

Force a theme when needed:

```bash
YUBIUI_THEME=dark uv run --frozen python main.py
YUBIUI_THEME=light uv run --frozen python main.py
```

## Languages

Choose **yubiUI → Dil / Language** to select **System default**, **English**, or **Türkçe**. The choice is persisted and takes effect after restarting yubiUI. Turkish is used on Turkish systems; other system locales default to English.

For development and screenshots, `YUBIUI_LANGUAGE=en`, `tr`, or `system` overrides the saved choice without changing it. The app uses the standard Qt Linguist workflow: `QCoreApplication.translate`, `QT_TRANSLATE_NOOP`, `pyside6-lupdate`, and `pyside6-lrelease`.

Update and validate the translation catalog with:

```bash
uv run --frozen python packaging/update_translations.py
```

See [Contributing](CONTRIBUTING.md#translations) for translation guidelines.

## macOS USB HID permission

Opening the OTP or FIDO USB interfaces may trigger macOS's **Input Monitoring** permission prompt. The native YubiKey connection uses this access; yubiUI does not register a global keyboard listener. If access is denied, the application explains how to enable it under **System Settings → Privacy & Security → Input Monitoring** and preserves the technical error in the dialog's details. Fully quit and reopen yubiUI after changing the permission. Smart-card features such as Authenticator and PIV remain available without it.

Permissions are evaluated per application, so running from a terminal and running the packaged app can produce different results. Ad-hoc builds use a changing `cdhash`, which can leave the Input Monitoring grant tied to an older build. Use the same Developer ID identity for local development to keep a stable code requirement. If an old ad-hoc grant is stale, `tccutil reset ListenEvent app.yubiui` removes only yubiUI's Input Monitoring grant; run it only with the user's explicit approval, then grant the Developer ID-signed app once.

## Validate

```bash
uv lock --check
uv sync --frozen
uv run --frozen ruff check .
uv run --frozen ruff format --check .
uv run --frozen python packaging/update_translations.py
uv run --frozen python -m compileall -q yubiui main.py smoke_test.py screenshot.py tools/*.py packaging/*.py
uv run --frozen pytest -q --cov --cov-report=
QT_QPA_PLATFORM=offscreen YUBIUI_LANGUAGE=tr uv run --frozen python -m coverage run --append smoke_test.py
uv run --frozen python -m coverage report --fail-under=80
YUBIUI_LANGUAGE=en YUBIUI_THEME=dark uv run --frozen python screenshot.py
YUBIUI_LANGUAGE=tr YUBIUI_THEME=light uv run --frozen python screenshot.py
```

[Test guide](docs/TESTING.md#automated-quality-checks) · CI checks unit, integration, property, Qt and smoke tests on Ubuntu and macOS. Both platforms require hybrid file, Git commit and tag verification with temporary software keys. The Git tests exercise the app’s own rehearsal and an independent command-line demo.

The local hybrid run measured **89% combined statement and branch coverage** for `yubiui.core`. Tests detected **76/76 signer directory mutations** and **3/3 touch listener mutations**. CI requires 80% core coverage and a 95% mutation score in each targeted module. See the CI logs for current measurements.

Screenshots are written to a temporary `yubiui-screenshots-*` directory. Do not publish screenshots containing real device serial numbers or account metadata.

To regenerate the sanitized preview images used above:

```bash
YUBIUI_LANGUAGE=en YUBIUI_THEME=light uv run --frozen python screenshot.py --demo --page ssh-agent --output docs/assets
YUBIUI_LANGUAGE=tr YUBIUI_THEME=dark uv run --frozen python screenshot.py --demo --page git-signing --output docs/assets
YUBIUI_LANGUAGE=en YUBIUI_THEME=light uv run --frozen python screenshot.py --demo --page overview --output docs/assets
YUBIUI_LANGUAGE=tr YUBIUI_THEME=dark uv run --frozen python screenshot.py --demo --page authenticator --output docs/assets
```

Demo mode disables device polling and uses only synthetic identities and codes.

Never run automated write or destructive tests on your only YubiKey. Use a test device and verify account recovery first.

## Build a local macOS package

```bash
uv run --frozen python packaging/build_macos.py
```

Outputs:

- `dist/yubiUI.app`
- `dist/yubiUI-<version>-unsigned.dmg`

Create a source-only archive from the reviewed desktop commit with:

```bash
git archive --format=tar.gz --prefix=yubiUI-0.5.0/ \
  --output=dist/yubiUI-0.5.0-source.tar.gz HEAD
```

With `CODESIGN_IDENTITY` set and `NOTARY_PROFILE` unset, the outputs are `dist/yubiUI.app` and `dist/yubiUI-0.5.0.dmg`, signed locally but not notarized; nothing is uploaded to Apple. A signing identity's SHA-1 value can be used if a localized identity name is not accepted by `codesign`.

Notarization requires your own credentials and an explicit decision to upload the package to Apple:

```bash
CODESIGN_IDENTITY="Developer ID Application: …" \
NOTARY_PROFILE="…" \
.venv/bin/python packaging/build_macos.py
```

For an existing signed DMG, see [notarization and retries](RELEASING.md#notarization-and-retries) before submitting again.

## SSH & PQ on Apple Silicon

Open **SSH & PQ** (⌘9) with a YubiKey connected. The page estimates candidate algorithms from the firmware and USB PIV status using the [yubikey-agent 0.2 matrix](https://github.com/FiloSottile/yubikey-agent/tree/v0.2.0). It queries the Homebrew OpenSSH tools under `/opt/homebrew/bin` when present, otherwise macOS OpenSSH. Exact names from `ssh -Q key` indicate client capabilities only. Experimental names with a vendor suffix, server support, enabled policies and successful authentication are separate questions.

1. **Install / upgrade** copies a Homebrew command for Terminal. Use version 0.2.0 or later. **Start** and **Stop** run Homebrew services after confirmation, changing login startup for your user. Refresh after changes. A socket file alone does not prove the service is responsive.
2. **Prepare key setup** checks for a single matching device and copies the upstream setup command. It can change PIV credentials and create keys when you execute it. Verify backup access, inspect PIV first and recheck the physical key immediately before running the command. Quit yubiUI and other smart-card clients before running setup in Terminal to avoid a card reset during PIN entry. Only the external tool handles the PIN. The command cannot enforce the selection made in yubiUI.
3. **Copy socket command** sets up the current Terminal session when pasted and executed. It replaces the agent for that shell. The app leaves shell profiles and SSH configuration untouched.
4. **List keys** queries only the user-owned Homebrew socket with `ssh-add -L`. Results depend on client support and the upstream serial comment format. Unmatched entries are omitted and comments are stripped. Verify the SHA256 fingerprint independently before using a key. The migration wizard guides manual steps and never connects to servers or edits authorized_keys.

## Git signing

Open **Page → Git signing** or use **SSH & PQ → Git signing**. Load the agent keys, explicitly select a key and compare its fingerprint. **Test signing** signs a temporary commit and tag with that key and verifies both against the selected public key. It can require two touches. The test uses a disposable repository with its own identity and no user hooks.

Choose the root of an ordinary Git repository to configure it. Review the proposal and confirm before applying. The app appends a marked section to `.git/config` with the public signing key, SSH format and ssh-keygen location. Linked worktrees share this configuration. Unchecked automatic signing options leave existing preferences unchanged. A linked worktree checkout or a submodule with a `.git` file cannot be selected directly.

Set the displayed `SSH_AUTH_SOCK` in the shell that runs Git. Use `git commit -S` or `git tag -s` to request signatures. External Git processes do not show the yubiUI animation. Configure your own allowed signers separately for verification. To undo, reopen the repository, review the section and confirm its removal. If that section was edited or later settings were appended, inspect the file manually.

## Touch guidance

When a supported operation waits for your YubiKey, yubiUI shows an animated contact and the operation name. Wait for the physical light to blink before touching the key. **Hide** dismisses the hint while the operation continues. For file signing, enter your PIN only in the separate agent prompt. The agent can also send its own macOS banner. Requests from other applications do not open the yubiUI prompt.

![Touch guidance in Turkish](docs/assets/yubiui-touch-dark-tr.png)

## File Signing Center

In the macOS app bundle, select one or more local files in Finder. Right-click and choose **Services → Sign with yubiUI…** or **Verify with yubiUI…**. Both actions open a review window. Finish any active dialog before sending a new selection. The Finder menu follows the macOS language setting. The Python development launcher does not register these services.

Open **Page → File Signing Center** (⌘⇧S). Verification works without a connected device. Drop a file and its matching `filename.sig` together in either order, or select the file alone to look for its signature in the same folder. You can also browse to a different signature. Select a trusted OpenSSH public key separately. Use `local` for a bare `.pub` file. For a named signer, provide one line in the form `alice@example.org ssh-ed25519 BASE64` and enter the matching identity. Verify the displayed fingerprint through an independent trusted channel first. A matching signature proves that the holder of that key signed those bytes. The name is a local trust mapping.

To verify a batch with one public key, select the original files together. Each file uses its own adjacent `.sig`. A missing or invalid signature appears on its own row and verification continues for the remaining files. Select a single file to browse to a custom signature path.

After inspecting and independently confirming a fingerprint, choose **Save** to keep the identity and public key in local app settings. The directory omits paths and key comments. Select a saved signer and inspect the fingerprint again before each verification. For a named key rotation, remove the old entry, then inspect and confirm its replacement. Removing a record leaves the source file intact.

To sign, choose **Sign with YubiKey** or use **SSH & PQ → Sign files**. Load one or more files and review their destinations and SHA-256 digests. Load keys from the running Homebrew yubikey-agent, check the fingerprint and approve the selection. The agent handles PIN and touch. A compatible OpenSSH installation is required for the chosen algorithm. Classical P-384 requires explicit selection.

The app uses the OpenSSH `file` namespace. Each verified output goes next to its input as `filename.sig`. Any failure stops the queue. Completed files remain intact. Use **Reselect remaining files** to review failed and skipped inputs again. Reload the keys and confirm before signing. To check a signature independently with a trusted signer record, run:

```sh
ssh-keygen -Y verify -f allowed_signers -I alice@example.org -n file -s document.pdf.sig < document.pdf
```

See [File signing](docs/FILE_SIGNING.md) for trust and release boundaries.

## Recovery wizard

Open **Cihaz → Kurtarma sihirbazı…** or use the button on the overview page. Read the daily key first, then remove it and connect the backup key. The wizard compares model/firmware, enabled applications, OATH account counts, PIV slot occupancy, and FIDO2 PIN state. It does not write to either device, request passwords, store account names, or include serial numbers in the plan. Profiles are held only in memory and discarded when the wizard closes.

The wizard does not clone private keys, passkeys, or OATH secrets. It guides you to use service QR/recovery flows for existing TOTP accounts, register a separate passkey for the backup key, and generate independent PIV/SSH keys. Two successful access tests are required before treating the backup as ready.

To generate recovery values for a YubiKey without accessing a device, run `uv run --frozen python tools/piv_recovery.py`. It creates distinct 8-digit PIN/PUK values and a 32-byte (64 hexadecimal character) AES-256 management key. Values are hidden by default, are not written to files or logs, and values copied with the **Kopyala** buttons are cleared from the clipboard after 60 seconds. Store them in your password manager before approving any rotation.

To import those values into Apple Passwords, run `uv run --frozen python tools/apple_passwords_piv.py`. Enter the three values at the hidden prompts. The script creates three entries in a `0600` temporary CSV and opens Passwords and Finder. Choose **File → Import Passwords from File**, select the displayed CSV, and confirm the import. Press Enter afterward to delete the temporary file. `http://localhost` is only an import-field placeholder, not a real web account. The script uses [Apple's official CSV import flow](https://support.apple.com/guide/passwords/import-passwords-mchl2f1a184c/mac), not a private Keychain API, and never receives secrets as command-line arguments. If the process is interrupted before cleanup, delete `yubiui-piv-recovery.csv` and its parent `yubiui-apple-passwords-*` directory manually.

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

See [SECURITY.md](SECURITY.md) for reporting guidance, [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for architecture notes, and [docs/TESTING.md](docs/TESTING.md) for validation details.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). Small, reviewable changes with device-safe tests are preferred. Use the issue forms and pull request checklist, and keep CI green.

Notable changes are recorded in [CHANGELOG.md](CHANGELOG.md); maintainers use [RELEASING.md](RELEASING.md) for manual, reviewed releases.

## License

Project source is licensed under [Apache License 2.0](LICENSE), Copyright 2026 yubiUI contributors.

Third-party dependencies retain their own licenses. See [NOTICE](NOTICE) for the reviewed inventory, matching source revisions, and Qt library-replacement instructions.
