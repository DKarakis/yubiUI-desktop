# Changelog

Notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and release versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.0] - 2026-12-21

### Added

- Git signing setup previews per-repository changes, supports undo and tests a commit and tag in a temporary repository.
- Signing prompts stay open between steps, then display the result briefly.
- Finder services open selected files for signing or verification with explicit review.
- A developer tool rehearses SSH commit and tag signing in an isolated repository.
- Batch verification reports independent results for files signed by the same key.
- Animated touch guidance for file signing, touch-required one-time codes, FIDO2 SSH enrollment and reset, and PIV operations.
- An optional local signer directory lets you save, review and remove public keys for offline file verification.

## [0.4.0] - 2026-12-21

### Added

- File Signing Center verifies detached OpenSSH signatures offline and signs one or more local files through a selected YubiKey agent identity. Each signature is verified before saving.

## [0.3.0] - 2026-12-21

### Added

- SSH & PQ shows candidate hybrid SSH algorithms and local OpenSSH support, manages the optional Homebrew yubikey-agent service, and guides public key export and migration.

## [0.2.3] - 2026-12-19

### Fixed

- Enabling **Open at login** in the macOS app now uses Launch Services to reuse the running app. This prevents a second instance from starting when the login item is registered.
- Existing login items retain their previous command. To adopt the fix, quit yubiUI, open the updated app from Applications, then turn **Open at login** off and back on.

## [0.2.2] - 2026-12-19

### Fixed

- When scanning for the selected YubiKey returns “Command rejected: No data” or “Bad response: Incomplete transfer”, yubiUI waits 200 ms and scans once more. It checks the selected device again before starting the operation. Device commands are never replayed by this retry.

### Changed

- Updated YubiKit to 1.0.0b1. The macOS package includes the upstream component inventory, and automated tests verify its coverage in the bundled license notices.

## [0.2.1] - 2026-12-19

### Changed

- Updated QR decoding to zxing-cpp 3.2.2 and refreshed the bundled license inventory. Regression tests now cover importing an authenticator QR code and rejecting unrelated QR codes.
- Added optional direct DMG uploads and a separate preflight fallback for maintainers. The default transport stays unchanged. Maintainers can resume interrupted submissions by ID. The tool reports missing signed images, retrieves rejection logs, and validates the ticket after approval.

## [0.2.0] - 2026-12-16

### Added

- Switch between connected YubiKeys in the sidebar without leaving the current page. Serial endings help distinguish identical models in the sidebar, status bar, and macOS menu.
- Assign a local alias from Overview, the Device menu, or by double-clicking a key. Aliases stay on this Mac and require a readable serial number.

### Changed

- Keep the selected key when device enumeration order changes. If it disconnects, select the next uniquely identifiable key. Keys with conflicting identities are disabled until the conflict clears.
- Pause manual switching during operations recorded in history. If a key disconnects, report the outcome separately and discard stale page data.

## [0.1.0] - 2026-12-14

### Added

- Turkish and English interfaces, system-locale detection, a persistent language menu, and a `YUBIUI_LANGUAGE` development override.
- Qt Linguist source and compiled catalogs, translation validation, and English runtime regression coverage.
- English function/method documentation and code comments.
- Device-free CI on Ubuntu and macOS, Ruff lint/format checks, translation freshness checks, and unsigned macOS package verification.
- Reproducible, sanitized README previews using synthetic demo data and a device-free `--demo` screenshot mode.
- Dependabot updates, issue forms, pull request checklist, code owners, Contributor Covenant, and release guidance.
- Public repository protections for `main`: required Ubuntu/macOS CI checks, CODEOWNERS reviews, private vulnerability reporting, and Dependabot security updates.

### Changed

- Moved optional recovery and diagnostic utilities into `tools/`, generalized device labels, and documented cleanup after interrupted Apple Passwords imports.
- Split durable architecture and validation guidance into `docs/ARCHITECTURE.md` and `docs/TESTING.md` instead of maintaining an internal handoff log.
- Moved remaining work to GitHub issues and the v0.1.x hardening milestone; removed the `BACKLOG.md` file and its history from the public repository.
- The current DMG is now Developer ID signed, accepted by Apple notarization, and stapled; Gatekeeper accepted the mounted app as Notarized Developer ID.

### Fixed

- Accepted confirmation dialogs no longer cancel silently on macOS.
- PIV recovery helpers now generate and require 32-byte AES-256 management keys.
- Dynamic messages, dictionary keys, file names, and certificate number formatting remain correct when English is active.
- Devices without a FIDO2 PIN no longer open `ClientPin` during read-only page refreshes or block offscreen screenshots with a `PinNotSet` dialog.
- The login-item action is now guarded on non-macOS platforms; simulated macOS and Linux tests cover both paths.
- CI package verification uses `macos-15-intel` to avoid repeated `macos-latest` queue cancellations without skipping the unsigned macOS build.
