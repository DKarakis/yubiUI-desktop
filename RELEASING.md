# Release guide

Releases are manual maintainer actions. CI never publishes a release, changes repository visibility, uploads to Apple, or accesses a real YubiKey.

## 1. Prepare a release pull request

- Update the version consistently in `pyproject.toml` and `yubiui/__init__.py`.
- Move relevant entries from **Unreleased** in `CHANGELOG.md` into the new version.
- Update `README.md`, `docs/ARCHITECTURE.md`, `docs/TESTING.md`, and related GitHub issues or milestones when behavior, validation results, or remaining work changes.
- Refresh `translations/yubiui_en.ts` and the compiled `.qm` catalog.
- Review dependency updates and the notices in `NOTICE` and `packaging/licenses`.
- Review the complete desktop-only history for iOS files, secrets, private device metadata, and temporary artifacts.
- Merge only after review and green CI.

## 2. Verify the reviewed commit

Run the standard checks:

```bash
uv lock --check
uv sync --frozen
uv run --frozen ruff check .
uv run --frozen ruff format --check .
uv run --frozen python packaging/update_translations.py
git diff --exit-code
uv run --frozen python -m compileall -q yubiui main.py smoke_test.py screenshot.py tools/*.py packaging/*.py
uv run --frozen python smoke_test.py
```

Check both interface languages and light/dark themes. Manual device-write tests require a dedicated test key, a recovery path, and explicit approval; they are never part of CI.

Create the source archive from the reviewed commit, not from an uncommitted working tree:

```bash
git archive --format=tar.gz --prefix=yubiUI-<version>/ \
  --output=dist/yubiUI-<version>-source.tar.gz <tag>
```

Extract that archive into a clean directory and repeat dependency installation and smoke tests there.

## 3. Build and verify macOS artifacts

An unsigned local test build is produced with:

```bash
uv run --frozen python packaging/build_macos.py
```

Public distribution requires the maintainer's Developer ID and a separate, explicit decision to submit the DMG to Apple for notarization. Use a signing identity SHA-1 if its localized name is not accepted. Do not store signing credentials in the repository or workflow logs.

Verify the final `.app` and DMG, including `codesign --verify --deep --strict`, `hdiutil verify`, and notarization/stapler results when applicable. Launch the delivered app in both languages and perform read-only device checks.

If `notarytool submit` stalls before creating a submission, inspect `notarytool history`, network/DNS behavior, and S3 acceleration rather than retrying blindly. In this environment, direct DMG submission with `--no-s3-acceleration --force` was required and accepted. Treat `--force` as a reviewed, opt-in fallback for a confirmed local preflight issue, not as a default or a way to bypass Apple server-side validation. Confirm that no earlier submission exists before retrying to avoid duplicates.

## 4. Tag and publish

- Create the reviewed `v<version>` tag only with maintainer approval.
- Create the GitHub Release manually and attach the verified DMG, source archive, and SHA-256 checksums.
- Include the relevant `CHANGELOG.md` entries and clearly state whether the DMG is notarized.
- Do not attach local backup bundles, private iOS artifacts, screenshots with device/account data, or unsigned development output by mistake.
- After release, move any remaining work to the appropriate milestone or issue.

## 5. Update the Homebrew cask

After publishing the GitHub Release, update the version and DMG SHA-256 in [`DKarakis/homebrew-yubiui`](https://github.com/DKarakis/homebrew-yubiui). The cask supports Apple Silicon Macs running macOS 13 or later and preserves application settings on uninstall.

```bash
brew tap DKarakis/yubiui
brew trust --cask DKarakis/yubiui/yubiui
brew audit --cask --strict --online DKarakis/yubiui/yubiui
brew fetch --cask DKarakis/yubiui/yubiui
brew install --cask --dry-run DKarakis/yubiui/yubiui
```

For an intentional GitHub prerelease, append `--except=github_prerelease_version` to the online audit. Remove this exception when publishing a stable release. Verify the downloaded DMG against `SHA256SUMS.txt`, then commit and push the cask update with maintainer approval. Do not run a real installation or alter the user's privacy permissions as part of release validation.
