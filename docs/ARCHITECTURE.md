# Architecture

## Scope and technology

yubiUI is a macOS desktop application for managing one selected YubiKey and planning recovery with a second key. It is not an iOS companion project and does not clone hardware secrets between devices.

Main technologies:

- Python 3.13 and PySide6/Qt
- `yubikit==1.0.0b1`, whose core is implemented in Rust and exposed through PyO3
- `zxing-cpp==3.2.2` for QR decoding
- `cryptography` for key and certificate handling
- System `ssh-keygen` for FIDO2 security-key SSH keys
- PyInstaller for macOS packaging
- Ruff for development-only linting and formatting

## Device I/O and identity

All YubiKey I/O runs sequentially on one worker thread. Device objects are PyO3 `unsendable` objects: they must be created, used, and dropped on the same worker thread. The GUI receives plain data, never a device object.

`yubiui/core/ops.py` defines `device_fingerprint()`:

- With a serial number, it hashes `yubiUI device serial:<serial>` with SHA-256.
- Without a serial number, it falls back to the reader/HID path.
- Multiple devices matching the same identity are rejected. A raw reader name or HID path is not a unique physical-device identity.

`with_device()` re-enumerates devices for every operation and runs only on the identity selected in the UI. This prevents queued writes from targeting a device that was removed or replaced. The monitor, recovery profile, and SSH checks use the same identity helper.

The device monitor polls on the worker pool. It tracks all connected keys in connection order and keeps the active fingerprint across polls. The sidebar listens for inventory changes separately so connecting a second key does not reset the active page. No YubiKey device object crosses the GUI boundary.

## Worker and page lifecycle

`BasePage.run_op()` disables relevant buttons during an operation and restores their previous enabled states in `finally`. The cursor is restored even when an operation fails. Long-running OATH touch operations use page-local status rather than a global wait cursor.

Pages re-enumerate devices in the worker and discard stale page data after a selection change, even if the same key reconnects. Manual switching pauses while any page has a history-tracked operation in flight. If a key disconnects, the operation still records its outcome and reports it separately from the new page state. PIN-protected transient state is cleared through `reset_transient()` on disconnect or replacement. OTP, Advanced, and PIV state that could authorize a write is invalidated before refresh. Unknown slot or configuration states fail closed.

Application shutdown uses asynchronous worker completion checks. It does not call `waitForDone` on the GUI thread or force-cancel a device operation. `launchctl` work also runs through the worker.

## Data boundaries

- Never log PINs, PUKs, admin PINs, passwords, OATH secrets, management keys, private keys, or real passkey metadata.
- Operation history stores only timestamp, page, a fixed action label, and success/failure, limited to 200 records.
- Diagnostics exclude serial numbers, fingerprints, identities, account metadata, and raw errors.
- Recovery profiles are memory-only and contain only model/firmware, capability names, OATH counts, PIV occupancy, and FIDO2 PIN state. They do not contain account names, serial numbers, or secrets.
- Favorites store a SHA-256 digest of the credential ID, not the secret.
- One-time codes and other sensitive clipboard values are cleared after their validity window, but only if the clipboard still contains the value written by yubiUI.
- Recovery helpers create secrets locally without writing them to files or logs. Apple Passwords CSV files use `0600` permissions and are deleted after import; interrupted imports require manual cleanup of the temporary CSV and directory.

No background synchronization, passkey export, private-key export, or automatic recovery between devices is implemented. Users should register a separate passkey and independent PIV/SSH keys on the backup device and test both access paths.

## Protocol-specific rules

### OATH

Installed `yubikit==1.0.0b1` can return `None` for touch metadata in `list_credentials()`. `_snapshot` uses `calculate_all()` so touch state and touch-required empty-code behavior are preserved. `None` is not treated as a permanent `False`.

### FIDO2

`ClientPin` consumes the CTAP session while acquiring a token. The correct pattern is to acquire the token in the `ClientPin` context, then hand the restored session to `CredentialManagement` or `Config`.

Native credential dictionaries can change key numbering across versions. RP and credential entries are identified by value shape rather than fixed CBOR key numbers.

When no FIDO2 PIN is set, read-only pages skip `ClientPin` and show no retry count.

### PIV

Slot emptiness is checked through both key metadata and certificate absence. Only explicit file-not-found/reference-data-not-found responses are accepted as empty. Generation rolls back only the key/certificate created by the failed operation and reports cleanup failures explicitly.

PIV supports AES-256 management keys (32 bytes / 64 hexadecimal characters), PIN/PUK management, certificates, CSR, and OpenSSH public keys.

### SSH

FIDO2 SSH PINs are passed to `ssh-keygen` through an inherited askpass file descriptor, never through a command-line argument, environment variable, or askpass file. Output is staged locally and published without overwriting existing files only after the selected-device checks. OpenSSH chooses the authenticator itself, so the selected YubiKey must remain connected throughout generation.

The SSH & PQ page probes the local OpenSSH client on the serialized worker. Listing keys is explicit and uses the user-owned Homebrew socket. A device serial in the upstream agent comment is a filter, not proof of ownership. The UI removes comments before display and export. Verify the fingerprint independently. The service buttons invoke Homebrew through a separate asynchronous process after confirmation. Installation, shell setup and PIV provisioning remain explicit Terminal steps.

### Detached file signatures

The standalone dialog uses the serialized worker. Verification snapshots a single trusted public key and restricts the local signer record to the `file` namespace. The signing path uses the same OpenSSH installation as SSH & PQ and only the selected agent socket. It pauses polling during the interactive queue, checks identity before and after each signature, and resumes polling when finished unless the application is quitting.

Input bytes are streamed to OpenSSH while hashing. The worker compares the approved digest, inode and timestamps, verifies the signature and uses a same-directory hard link for atomic creation without replacement. Filesystems without hard-link support fail closed. Cancellation stops the client process. The independently running agent owns any outstanding PIN prompt. No filenames or signature results are recorded in operation history.

Batch verification reports each file independently. Users can opt in to saving signer identities and public keys in QSettings. On macOS a native Finder Services bridge passes selected paths to the review dialog. Opening a selection never starts signing automatically.

### Git signing and touch prompts

The Git dialog previews a marked block in the repository's local config. Apply and undo acquire `config.lock`, recheck the file and replace it atomically. The signing test creates a commit and tag in a disposable repository.

The Qt touch prompt stays open across signing steps and displays the final result for 2.4 seconds on success or 3.2 seconds on failure. The external SSH agent handles PIN entry and may still issue macOS notifications.

## Internationalization

The UI supports Turkish and English. Existing Turkish source strings are translated into English through `translations/yubiui_en.ts` and the compiled `yubiui/assets/translations/yubiui_en.qm` catalog.

- Use `QCoreApplication.translate(context, text)` for runtime strings.
- Use `QT_TRANSLATE_NOOP` for module/class constants and translate at display time.
- Do not translate dictionary keys, QSettings keys, object names, file names, protocol values, or fixtures.
- Preserve `{0}` placeholders, format specifications, and newlines.

`yubiui/core/i18n.py` resolves `system`, `en`, and `tr`, loads application and Qt translators, and falls back to English for unsupported locales. The menu choice persists in `ui/language` and applies after restart. `YUBIUI_LANGUAGE=en|tr|system` is a development-only override.

`packaging/update_translations.py` runs `pyside6-lupdate`, rejects missing/unfinished translations and mismatched placeholders, and compiles the `.qm` catalog. Packaging runs the same validator.

## Qt and macOS UI rules

- Keep page contents in `QScrollArea`; stacked pages can otherwise be compressed below their minimum height.
- Use explicit theme colors rather than relying on `palette()` roles in macOS dark mode.
- Set QSS button borders/backgrounds explicitly on macOS.
- Sidebar rows are 40 px high and the brand area is fixed at 210 px.
- The PIV subject column stretches; the expiry column is 120 px.
- Recovery uses `ClassicStyle`; the final page uses `NoCancelButtonOnLastPage`.
- Tray icons are template images (`QIcon.setIsMask(True)`), independent of the app icon.
- Dialog confirmations compare `QMessageBox.exec()` with `StandardButton.Ok`, not `QDialog.DialogCode.Accepted`.
- Non-macOS platforms do not create or invoke the macOS-only login action.

## Packaging and licenses

PyInstaller includes only QtCore/QtGui/QtWidgets and their required macOS plugins and shared dependencies. Qt WebEngine, PDF, QML, and VirtualKeyboard are excluded.

`yubiui/core/notices.py` checks reviewed dependency versions, combines upstream license texts and official Qt SBOMs, and places them under `Contents/Resources/licenses`. `NOTICE` and `packaging/licenses` must be reviewed whenever a dependency changes. Ruff is development-only and is not bundled as application code.

## Notarization

The local `yubiui-notary` Keychain profile is validated. The v0.1.0 package was Developer ID signed, accepted by Apple, and stapled. Gatekeeper accepted the app inside the mounted image as **Notarized Developer ID**.

The build script submits once using the default transport unless a maintainer selects direct upload or the explicit preflight fallback. Only the fallback passes `--force`. All modes verify the signed DMG, wait for Apple, staple the ticket, and validate it. A submission ID allows a maintainer to resume without uploading again. The script verifies the original image hash before stapling a resumed submission and retrieves rejection logs automatically. See [the release guide](../RELEASING.md#notarization-and-retries) for duplicate submission checks.

`spctl` on a DMG itself reports that it is not an app. The meaningful Gatekeeper test is to mount the DMG read-only and assess the contained `.app`.

## Project layout

- `yubiui/core/`: device operations, worker, identity, clipboard, history, diagnostics, i18n, recovery, SSH, and login items
- `yubiui/ui/`: pages, dialogs, themes, menu bar, quick TOTP, and recovery wizard
- `tools/`: optional recovery and diagnostic utilities
- `packaging/`: macOS packaging, translation updates, and reviewed licenses
- `translations/`: editable Qt Linguist source catalogs
- `docs/`: architecture, testing, and sanitized preview images
- `.github/`: CI, Dependabot, code owners, and issue/PR templates

The active remote is `DKarakis/yubiUI-desktop`. The old iOS-containing repository is retained only as the local `legacy` remote and is not part of this project's source history.
