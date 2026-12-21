# Testing and validation

## Standard local checks

Run these checks before submitting a change:

```bash
uv lock --check
uv sync --frozen
uv run --frozen ruff check .
uv run --frozen ruff format --check .
uv run --frozen python packaging/update_translations.py
git status --porcelain --untracked-files=all -- translations yubiui/assets/translations  # expect no output
uv run --frozen python -m compileall -q yubiui main.py smoke_test.py screenshot.py tools/*.py packaging/*.py
uv run --frozen pytest -q --cov --cov-report=
QT_QPA_PLATFORM=offscreen YUBIUI_LANGUAGE=tr uv run --frozen python -m coverage run --append smoke_test.py
uv run --frozen python -m coverage report --fail-under=80
```

`actionlint` validates GitHub Actions locally when installed. CI runs the same checks on Ubuntu and macOS with `QT_QPA_PLATFORM=offscreen` and no physical YubiKey.

The smoke suite covers, among other behavior:

- Page transitions and device connect/disconnect placeholders
- Device identity and ambiguous-match rejection
- Selection across hot-plug events and reordered device lists, including duplicate identities
- Local alias editing, removal, special characters, and devices without readable serial numbers
- Manual switching during tracked operations, result notifications, and history after reconnection
- OATH touch metadata, clipboard expiry, and quick TOTP
- Synthetic otpauth QR import through Qt grayscale conversion with row padding, plus rejection of unrelated QR codes
- Simulated notarization commands for all three modes, missing files, interrupted submissions, mismatched DMG hashes, rejection logs, ticket validation, and no automatic retry on timeout
- PIV slot-state guards and generation rollback
- FIDO2 SSH PIN file-descriptor transport and publish guards
- File signing with a temporary OpenSSH agent and generated P-384 keys. Tests cover the three-file queue, empty and multi-chunk inputs, offline verification, tampering, identity and namespace mismatches, timeouts, cancellation, device changes and non-replacement of existing signatures. The suite requires system OpenSSH tools and never adds keys to a user agent.
- Confirmation accept/cancel behavior and worker shutdown
- Non-macOS login-action guards
- English translations, dynamic messages, OTP selection, and certificate formatting
- Synthetic demo screenshots with device I/O explicitly blocked

Tests use fakes, temporary directories, and isolated `launchctl` runners. They never intentionally write to a real device.

## Visual validation

For real-device read-only screenshots:

```bash
YUBIUI_LANGUAGE=en YUBIUI_THEME=dark uv run --frozen python screenshot.py
YUBIUI_LANGUAGE=tr YUBIUI_THEME=light uv run --frozen python screenshot.py
```

These files can contain real serial numbers or account metadata and must not be published.

For public preview images, use only synthetic demo mode:

```bash
YUBIUI_LANGUAGE=en YUBIUI_THEME=light uv run --frozen python screenshot.py --demo --page overview --output docs/assets
YUBIUI_LANGUAGE=tr YUBIUI_THEME=dark uv run --frozen python screenshot.py --demo --page authenticator --output docs/assets
```

Demo mode disables device polling and uses only `00000000`, `Example`, `demo@example.com`, and synthetic codes.

## Automated quality checks

Run the standard commands in order. Pytest starts a fresh coverage file, then the smoke suite appends its results. The combined gate includes all Python modules in `yubiui.core`. UI tests run offscreen and exercise touch prompt transitions and timer intervals. The UI package is outside the coverage denominator.

Both CI platforms build only client tools from [Portable OpenSSH 10.6p2](https://www.openssh.org/txt/release-10.6p2) after comparing the archive with the published SHA-256. The tools stay in a temporary directory. To reproduce on Linux with a C toolchain, OpenSSL and zlib headers installed, run the following from the project root.

```bash
work=$(mktemp -d)
sh tools/build_test_openssh.sh "$work/ssh"
YUBIUI_TEST_OPENSSH_BIN="$work/ssh" uv run --frozen pytest -q tests/integration/test_openssh.py tests/integration/test_rehearsal.py
uv run --frozen python tools/git_signing_demo.py --hybrid --openssh-bin "$work/ssh"
```

On macOS with Homebrew OpenSSL, append `--with-ssl-dir="$(brew --prefix openssl@3)"` to the build command. Setting the directory requires exact ML-DSA-44 + Ed25519 support. Without it the file test uses system Ed25519 and agent-based file signing and Git rehearsal use P-384. The terminal summary flags these system-tool runs. Smoke checks the selected toolchain and fails on missing hybrid support when an explicit directory is supplied. The rehearsal exercises the app’s Git commands against a temporary agent with synthetic device metadata, including cancellation and a socket change after commit verification. These tests establish local interoperability only.

The smoke suite substitutes device discovery and persists temporary preferences in an isolated INI file. A failed shutdown or clipboard check reports failure and exits the event loop. CI limits this step to five minutes. Catalog validation includes untracked files.

The mutation job targets the signer directory and touch listener in disposable copies. It runs the in-memory signer tests, real temporary INI persistence and touch listener tests. A test-only guard rejects non-string setting names before they enter the native Qt binding. The gate reads the locked mutmut version’s per-file metadata and cross-checks the exported totals. Missing outcomes, internal errors and crashes fail the gate. Review surviving changes with `uv run --frozen --group mutation mutmut results`.

```bash
HYPOTHESIS_PROFILE=nightly uv run --frozen pytest -q tests/property
uv run --frozen --group mutation mutmut run --max-children 2
uv run --frozen --group mutation mutmut export-cicd-stats
uv run --frozen --group mutation python tools/check_mutations.py
```

The local hybrid run measured 89% combined core coverage. Tests detected 76 of 76 signer mutations and 3 of 3 touch listener mutations. The latter count covers the mutations generated for `observe_touch`. Qt signal delivery has separate offscreen tests. The gates are 80% combined coverage and 95% detected mutations per targeted module.

## GitHub Actions

CI runs on pushes to `main`, pull requests, manual dispatch and nightly at 02:23 UTC. Every Linux run includes mutation testing. Manual and nightly runs also raise the Hypothesis budget to 500 examples per property and run mutation testing. Replay the recorded seed by appending `--hypothesis-seed=<run-id>` to the property command above. CI uses read-only permissions and full commit-SHA-pinned actions. It performs lockfile verification, dependency installation, Ruff, translation freshness, compile checks, and smoke tests. The macOS job additionally builds and verifies an unsigned `.app` and DMG. It uses `macos-15-intel` because `macos-latest` jobs were repeatedly canceled while queued without starting; the CI-only x86_64 artifact is not a release artifact and does not change the arm64 distribution build.

No real device access, Developer ID signing, Apple upload, notarization, release publication, or repository-visibility change is part of CI.

`main` is protected with required Ubuntu/macOS checks, CODEOWNERS reviews, and conversation resolution. Force pushes and branch deletion are blocked; administrators retain a bypass for the single-maintainer workflow. Private vulnerability reporting, Dependabot alerts, and automated security fixes are enabled.

## Validated hardware scenarios

The following were validated with a YubiKey 5C NFC running firmware 5.8.0 and, where noted, a separate test key:

- Read-only refresh across all eight pages and both interface languages/themes
- Physical remove/reconnect detection and transient-data clearing
- Touch-required temporary TOTP generation with independent HMAC-SHA1 verification and cleanup
- Temporary OATH HOTP on a second key with an empty OATH store using yubikit 1.0.0b0. Verified the first two counter values independently with HMAC-SHA1, renamed the synthetic account, deleted it, and confirmed the original empty state in a fresh session. This exercised the device API, without using the separate Yubico OTP slots.
- PIV 9A Ed25519 key, self-signed certificate, and CSR generation, with independent signature and OpenSSL checks and cleanup
- Two-device read-only recovery comparison using serial-derived identities without reporting serials
- With both devices connected, yubikit 1.0.0b0 and 1.0.0b1 each passed read-only recovery, FIDO2, OpenPGP, OTP, PIV, and OATH checks on both devices using a single enumeration per run. Repeated enumeration from a second process while the installed app was running intermittently returned `Incomplete transfer` on both versions.
- Bidirectional sidebar switching with two physical YubiKey 5C NFC devices connected simultaneously. An offscreen Qt test verified the hardware serial on Overview, both status labels, and the active device on all eight pages. Aliases persisted in isolated temporary preferences when the device list was reloaded in reverse order.
- PIV PIN/PUK and AES-256 management-key rotation on the second test key; PIN and management-key authentication, metadata for PUK, full retry counts, empty PIV slots, no OATH accounts, and no FIDO2 PIN
- FIDO2 behavior when no PIN is set, avoiding `ClientPin` during read-only refresh

No real secret, PIN, management key, passkey, account name, or serial number is included in this document.

## SSH & PQ validation

Use `screenshot.py --demo --page ssh-agent` for synthetic previews. The smoke suite covers firmware boundaries, vendor-suffixed algorithms, socket replacement, empty identities, serial filtering, key order, cancellation, device changes and wizard steps with fake inputs.

A dedicated YubiKey 5C NFC with firmware 5.8.0 was provisioned with yubikey-agent 0.2.0. OpenSSH 10.6p2 listed the hybrid Ed25519 and classical P-384 identities. A local `ssh-keygen -Y sign` operation with PIN and touch succeeded and the signature verified with the hybrid public key. No remote login or ML-DSA-87 signature was tested. Quit other smart-card clients, including yubiUI, before interactive provisioning to avoid connection resets.

## File signing validation

On macOS, test the file signing worker with a dedicated YubiKey 5C NFC (firmware 5.8.0), a private yubikey-agent 0.2.0 socket and OpenSSH 10.6p2. This setup produced an ML-DSA-44 + Ed25519 signature on a disposable test file. After the agent stopped, independent OpenSSH verification and the app verifier both succeeded. Adding a single byte caused rejection. The test used temporary tool paths. It did not provision a production signing identity or sign release assets.

A separate macOS test bundle exercised the signing dialog with the same temporary tools and a test launcher that drove the controls. A user authorized one hybrid signature. After the agent stopped and the test key was physically removed, the dialog verified the original file and rejected a one-byte modification. The normal unsigned package passed bundle and DMG checks separately. Two separate dialog tests with the physical key exercised PIN cancellation and withholding touch after PIN entry. In both cases OpenSSH returned a generic signing failure. No signature or staging directory remained, the retry control appeared and device polling resumed. The standard installed Homebrew paths still need a manual check.

The smoke suite runs real hybrid verification and changed-input rejection when the selected OpenSSH advertises `ssh-mldsa44-ed25519` exactly. On other hosts it prints a skip and still exercises classical signing, verification and simulated algorithm selection.

## In-app touch guidance

A macOS source run with a dedicated test YubiKey and temporary OpenSSH and agent paths signed one disposable file. The app observed the visible animated prompt during the request and its dismissal after success. Offline verification succeeded after stopping the agent. The OATH and cancellation checks use synthetic inputs. PIV writes and FIDO resets are outside this test.

## Finder and Git signing tests

The smoke suite checks that both Finder modes preserve multiple paths, reject malformed and concurrent requests, and leave approval and key selection empty. A local Cocoa test invoked the bundled service provider through a private AppKit pasteboard with two files including spaces, Unicode and emoji. Compare file identity on macOS because Unicode normalization may change the path spelling. The remaining manual check is to use Finder’s Services menu after installing the bundle and verify the localized titles and cold launch.

The [Git rehearsal](FILE_SIGNING.md#git-signing-rehearsal) passed with system Ed25519 and a temporary OpenSSH 10.6p2 toolchain supporting ML-DSA-44 + Ed25519. This test used temporary software keys. In a separate macOS source run, the Git signing window used a dedicated YubiKey with temporary OpenSSH 10.6p2 and yubikey-agent 0.2.0 paths. The first attempt ended in a generic signing failure. A second attempt signed and verified a commit and tag with ML-DSA-44 + Ed25519 without changing the selected test repository. The single-window transition between prompts and the result timer were tested separately with synthetic events.

## macOS login item validation

On macOS, enabling **Open at login** in the installed v0.2.2 app registered the LaunchAgent and immediately started a second process. Quitting that process through its menu returned exit code 0. Disabling the preference removed both the plist and the registered service. A second enable reproduced the extra process.

The updated bundle launcher was checked with a temporary service label and plist outside the login directory. It reused the running app, started one process when the app was closed, and left that process running after the temporary service was unloaded. These checks were performed within one Aqua session.

For [#4](https://github.com/DKarakis/yubiUI-desktop/issues/4), verify startup after a fresh login. Check which launcher the saved plist uses, confirm one app instance, quit using the app menu and verify shutdown. Restore the previous preference and confirm the plist and service are absent. Existing v0.2.2 plists keep their original executable until the preference is toggled in a build containing the fix.

## Distribution validation

The v0.1.0 package was Developer ID signed, accepted by Apple, and stapled. Validation included:

- `codesign --verify --deep --strict`
- `stapler staple` and `stapler validate`
- Gatekeeper acceptance of the app inside a read-only mounted DMG as **Notarized Developer ID**
- `hdiutil verify`
- Clean source-archive dependency installation and the complete smoke suite

The initial direct DMG preflight timed out without creating a submission. ZIP notarization succeeded but did not provide a ticket for the DMG hash. Direct DMG submission with `--no-s3-acceleration --force` was then accepted, after which stapling and Gatekeeper verification passed. The v0.2.0 DMG succeeded with `--no-s3-acceleration` alone. See [notarization and retries](../RELEASING.md#notarization-and-retries) for the opt-in modes.

## Remaining manual and dependency work

Remaining work is tracked in [GitHub issues](https://github.com/DKarakis/yubiUI-desktop/issues) and the [v0.1.x hardening milestone](https://github.com/DKarakis/yubiUI-desktop/milestone/1).

- Fresh macOS login, shutdown verification, and restoration of the original login preference
- Remaining write flows only on a dedicated test YubiKey, with explicit approval and a recovery path
- OATH access-password setup and removal
- OTP slot configuration/deletion/swap
- FIDO2 SSH generation and authentication on a test server
- FIDO2 PIN/passkey/reset/policy writes
- PIV certificate import and real-service verification
- OpenPGP usage and USB/NFC capability writes

The original/daily YubiKey is never used for automated write tests. A dependency PR is not merged while its checks are failing.
