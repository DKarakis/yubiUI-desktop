# File Signing Center · v0.4.0

The desktop app implements local signing, a multi-file queue and offline verification in the standard OpenSSH file namespace. Use the [desktop walkthrough](../README.md#file-signing-center) to try them. This release plan also tracks future work. Production release signing, a release-specific namespace, automated manifest generation and publishing a release key are pending maintainer decisions.

## User outcomes

- A maintainer can drop a local file, choose a YubiKey public key, review the SHA-256 digest and fingerprint, and save a detached OpenSSH signature beside the file.
- A recipient can verify a file and its signature offline using a previously authenticated public key. Verification works without a YubiKey, agent or account.
- A release maintainer can sign the final DMG, source archive and checksum file in one queue and see a separate result for each file. Each signature can require a touch.

## Synthetic previews

[Sign a batch in Turkish](assets/yubiui-file-signing-dark-tr.png) · [Verify a signature in English](assets/yubiui-file-verification-light-en.png)

## Workflow and release checklist

### 1. Verify first

Add a standalone File Signing window under the existing application menu and a link from SSH & PQ. Avoid the device-only placeholder and numbered sidebar shortcuts. Provide equivalent Turkish and English labels, keyboard file pickers, drag and drop, and light and dark layouts.

Accept one regular file, its detached .sig file, a signer identity and a trusted OpenSSH public key. Use the standard file namespace for general documents. Define a separate stable release namespace and signer identity before the first production signature. Neither value comes from the untrusted signature.

Use the matching ssh-keygen executable from the selected OpenSSH installation. Construct a restricted allowed_signers file from validated public key material and the expected identity. Verify the exact bytes with ssh-keygen -Y verify. Treat only successful verification against the expected signer and namespace as trusted. Show the fingerprint, algorithm and SHA-256. Distinguish an untrusted key, failed verification and an unsupported or unavailable tool. Never infer trust from a public key distributed alongside a download. If the tool cannot distinguish causes, report an inconclusive failure.

### 2. Sign one file

Reuse agent discovery and selection from yubiui/core/ssh_agent.py. Match ssh, ssh-add and ssh-keygen from one installation. Confirm the requested algorithm is supported. Prefer the tested hybrid ML-DSA-44 + Ed25519 when available. Offer classical P-384 only through explicit selection. Never silently substitute another key or algorithm.

Show file name, size, digest, key fingerprint and destination before signing. Recheck device identity, public key and socket before use. Let yubikey-agent own PIN entry and touch. Suspend competing smart-card polling during the interactive request and resume on every exit path. Keep the event loop responsive and bound subprocess runtime.

Open only regular files and reject symlinks and special files. Stream the input to ssh-keygen -Y sign using the chosen public key and dedicated agent socket. Compare the streamed digest with the approved digest and check for input or device changes. Verify the signature against the selected key and current file before publishing. Stage output privately in the destination directory and publish atomically without replacing existing files. On cancellation, timeout, disconnect or mismatch, discard staged output. Do not persist file paths, identities, fingerprints, PINs or subprocess output in history or diagnostics.

### 3. Release queue

Freeze the final signed and stapled DMG and the source archive. Generate SHA256SUMS.txt over those two files. Sign each of the three files, preserving the existing checksum format. Before publishing, verify all signatures and checksums from a clean download directory. A partial queue must show completed, failed and skipped items. Keep successful outputs and retry only explicitly selected failures.

Use an independent channel to authenticate the release key fingerprint. Document key rotation, revocation, backup access and verification with stock OpenSSH before enabling production signing. Do not use the spare test key as the default release identity. Keep Developer ID, notarization and Gatekeeper checks in the release process.

### 4. Acceptance and release

- Device-free tests cover success, altered bytes, wrong key, wrong identity or namespace, malformed signatures, missing tools and an unsupported hybrid algorithm.
- Exercise empty and large files, Unicode paths, concurrent edits, existing outputs, cancellation, timeout, key replacement, service failure and quit during signing. Verify cleanup and polling recovery.
- On a dedicated test key, sign with PIN and touch. Verify independently with OpenSSH and again in the app with the key unplugged. Confirm changing one byte invalidates the signature.
- Test a three-file release rehearsal in a temporary directory. Check all four language and theme combinations using synthetic data.
- Publish no production signatures until the release identity and its distribution channel have been reviewed.

Out of scope for v0.4.0 are remote server management, Git configuration, private key import, unattended signing and implementing cryptographic primitives.

## v0.5.0 progress

1. The local signer directory requires explicit fingerprint confirmation. Tests cover removal and rotation without transferring prior approval.
2. Batch verification reports separate results, including absent signatures. Finder services pass paths to the same review window without choosing keys or signing automatically.
3. The [Git signing window](../README.md#git-signing) supports an isolated agent test and reversible repository settings. The command-line rehearsal below uses ephemeral software keys.
4. Pilot verification of yubiUI downloads only after maintainers establish a release identity, independent fingerprint distribution and a revocation procedure. Exercise a rotation and a modified download before enabling the workflow.

## Git signing rehearsal

Run `uv run --frozen python tools/git_signing_demo.py` to exercise Ed25519. For a compatible hybrid installation, append `--hybrid --openssh-bin /opt/homebrew/bin`. The demo needs Git with SSH signing support and a matching set of ssh-agent, ssh-add and ssh-keygen executables.

The tool shows the temporary Git options, generates a throwaway software key and starts a private agent. It signs an empty commit and an annotated tag, stops the agent, then verifies both with Git and independently with OpenSSH in the `git` namespace. It also checks that a one-byte edit and the `file` namespace fail. Each Git option expires with its command. The tool checks that the repository configuration stayed unchanged and discards the entire temporary directory. There are no global changes to roll back.

## References

Use the [OpenSSH signing and verification interface](https://man.openbsd.org/ssh-keygen) and [yubikey-agent compatibility guidance](https://github.com/FiloSottile/yubikey-agent). See [the existing hardware test record](TESTING.md#ssh--pq-validation) and [release procedure](../RELEASING.md).
