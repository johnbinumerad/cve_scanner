# Contributing to CVE Sentinel

Thanks for helping improve CVE Sentinel. By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md). Contributions are licensed under the Apache License 2.0.

## Development setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Cloud and remote-access extras are optional: `aws`, `azure`, `gcp`, `k8s`, `ssh`, `winrm`.

## Running tests

```bash
.venv/bin/python -m pytest
```

The suite runs offline using recorded CVE fixtures and mocked cloud and SSH connections. New tests must not require network access.

## Guidelines

- Keep changes focused; one logical change per pull request.
- Add or update unit tests, and property-based tests (Hypothesis) where they fit.
- Pin dependency versions exactly in `pyproject.toml`.
- Never log or commit credentials, tokens, or private keys.
- When a CLI option or config key changes, update `config.sample.yaml`, the docs, and `CHANGELOG.md` in the same change.
- Adding a Detection Pack: place the YAML under the packs directory with tests and fixtures.

## Pull requests

1. Fork and create a topic branch.
2. Make sure the full test suite passes.
3. Describe the change and link related issues.

## Reporting security issues

Do not open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md).
