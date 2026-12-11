## Summary

<!-- Explain the change and link the relevant issue. -->

## Validation

- [ ] `uv lock --check`
- [ ] `uv run --frozen ruff check .`
- [ ] `uv run --frozen ruff format --check .`
- [ ] `uv run --frozen python packaging/update_translations.py` produces no catalog diff
- [ ] `uv run --frozen python smoke_test.py`
- [ ] `docs/ARCHITECTURE.md`, `docs/TESTING.md`, and `BACKLOG.md` reflect behavior and remaining work

## UI and translations

- [ ] User-facing strings are wrapped with `QCoreApplication.translate` or `QT_TRANSLATE_NOOP`
- [ ] English translations and the compiled `.qm` catalog are updated
- [ ] Both languages and light/dark themes were checked where relevant
- [ ] Screenshots are redacted and attached for visible changes

## Device and data safety

- [ ] No real-device write/reset/delete test was added to the automated suite
- [ ] Any manual device write test used a dedicated test key, explicit approval, and a recovery path
- [ ] No PINs, secrets, private keys, real account metadata, serial numbers, or unredacted diagnostics are included
- [ ] New dependencies include license/notice review; no private iOS files or history are included
