# Security Policy

## Supported versions

yubiUI is currently in alpha. Security fixes are applied to the latest development version; there is no stable long-term-support release yet.

## Report a vulnerability

Use GitHub's private vulnerability reporting on the repository's **Security → Report a vulnerability** page when that feature is enabled. Do not disclose an exploitable issue in a public issue, pull request, discussion, or chat log.

Include:

- Affected version or commit
- macOS, Python, `yubikit`, and YubiKey firmware versions
- A minimal, non-destructive reproduction
- Expected and actual behavior
- Whether device writes, PIN attempts, or physical access are required

Do **not** include:

- PINs, PUKs, admin PINs, OATH passwords or Base32 secrets
- PIV management keys or private keys
- Passkey credential IDs, RP/user metadata, or real account names
- Unredacted diagnostic reports, screenshots, or device serial numbers

Use a dedicated test YubiKey and synthetic credentials. Never demonstrate an issue by resetting, locking, deleting, or reconfiguring your only device.

## Security expectations for contributors

- Preserve the single-threaded device-I/O model and fingerprint checks. Use `device_fingerprint()` for identity; the raw `device.fingerprint` is a reader/HID path, not a unique physical-device identity.
- Never move YubiKey device objects to the GUI thread.
- Clear PIN-protected transient state on device removal/change.
- Do not persist secrets in logs, `QSettings`, history, diagnostics, tests, screenshots, or crash reports.
- Recovery profiles must remain memory-only and exclude account names, credential metadata, and serial numbers. Do not turn the recovery wizard into background synchronization or copy secrets between devices.
- Apple Passwords import CSVs can contain plaintext recovery values. Use hidden input and `0600` temporary files, delete the CSV immediately after the confirmed import, and never pass secrets as command-line arguments or store them in the repository. If the process is interrupted, delete `yubiui-piv-recovery.csv` and its parent `yubiui-apple-passwords-*` directory manually.
- Use explicit confirmation with Cancel as the default for destructive actions.
- Treat every new device-writing operation as security-sensitive and require explicit user approval in tests.
- Keep CI device-free and workflow permissions read-only. Pin third-party actions to full commit SHAs, review Dependabot pull requests, and do not add signing, notarization, release, or repository-visibility changes to automated workflows without explicit approval.
- Keep user-facing translations free of secrets and real account/device metadata. Validate that source and translated placeholders match and that dictionary/settings keys remain untranslated.
- Publish only synthetic demo screenshots generated with `screenshot.py --demo`; never publish real user-device screenshots, serial numbers, account metadata, or secrets.

## Cryptography and distribution

yubiUI uses standard YubiKey protocols and third-party cryptographic libraries rather than implementing its own cryptography. Apple distribution may require encryption export-compliance declarations. Open-source publication does not remove those obligations.
