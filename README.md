# CVE_Sentinel

CVE_Sentinel is a CVE-agnostic vulnerability scanning framework. Give it a CVE ID and it:

1. fetches the CVE JSON 5.x record (cache-first, rate limited),
2. normalizes it into a version-constraint model of the affected software,
3. scans on-prem and cloud targets (read-only) for software in the affected range,
4. reports findings as JSON, SARIF or HTML,
5. generates detection rules (Suricata, WAF, Sigma, osquery, YARA) and prints remediation text.

No CVE is hard-coded. CVE-specific knowledge lives in optional **Detection Packs** (YAML). A CVE
without a pack is scanned from the record alone ("generic fallback"). A pack for the Brotli decoder
CVE ships with the tool; see [its README](cve_sentinel/packs/builtin/brotli/README.md) for what it
covers, where its data came from and which values are unverified.

CVE_Sentinel never executes remediation. It prints commands and mitigations for you to review.

## Installation

Requires Python 3.11 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .                 # core: local, path, image and CVE fetching
pip install -e ".[aws,azure,gcp,k8s,ssh,winrm]"   # optional scanner groups
cve-sentinel --version
```

Each optional group only installs the SDK for the matching targets. Using a target whose group is
missing fails that target with the exact `pip install cve-sentinel[<group>]` command. See
[docs/SETUP.md](docs/SETUP.md) for virtualenv/Poetry setup, least-privilege cloud permissions and SSH.

## Quick start

```bash
# 1. Fetch and inspect a record (cached after the first call)
cve-sentinel fetch --cve-id CVE-2026-111497 -o record.json

# 2. Preview what a scan would do, without touching any target
cve-sentinel scan --cve-id CVE-2026-111497 --target local --target path:/srv/app --dry-run

# 3. Scan and write JSON + SARIF reports into ./reports
cve-sentinel scan --cve-id CVE-2026-111497 -t path:/srv/app -f json -f sarif

# 4. Generate detection rules and print remediation guidance
cve-sentinel rules --cve-id CVE-2026-111497 --output-dir ./rules-out
cve-sentinel remediate --cve-id CVE-2026-111497
```

Exit codes: `0` ok, `1` scan found vulnerabilities, `2` usage/configuration error, `3` runtime error.
Details in the [user guide](docs/USER_GUIDE.md#exit-codes).

## Documentation

| Document | Contents |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Design, data-flow diagrams, normalization pipeline, scanner and extension interfaces |
| [docs/SETUP.md](docs/SETUP.md) | Prerequisites, virtualenv/Poetry, least-privilege AWS/Azure/GCP/Kubernetes access, SSH and WinRM |
| [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | CLI reference, target syntax, scanning, rules, reports, exit codes, onboarding a new CVE, limits and false positives |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Every config key, environment variables, rate limits, proxy, Detection Pack YAML schema |
| [config.sample.yaml](config.sample.yaml) | Commented sample configuration |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to contribute |
| [LICENSE](LICENSE) | License |

## Repository layout

```text
.
├── README.md
├── pyproject.toml
├── config.sample.yaml
├── LICENSE, NOTICE, CONTRIBUTING.md, CODE_OF_CONDUCT.md, SECURITY.md, CHANGELOG.md
├── docs/
│   ├── ARCHITECTURE.md
│   ├── SETUP.md
│   ├── USER_GUIDE.md
│   └── CONFIGURATION.md
├── cve_sentinel/
│   ├── cli/            app.py (Typer commands), pipeline.py (orchestration), targets.py (--target parser)
│   ├── config/         model.py (config schema), loader.py (file < env < CLI layering)
│   ├── cve/            client.py (fetch, retry, 429), cache.py (sqlite/json), ratelimit.py, clock.py
│   ├── normalize/      normalizer.py + vendored CVE JSON 5.x schema
│   ├── model/          vulnerability, inventory, findings, canonical serialization
│   ├── versioning/     semver, pep440, rpm, deb, maven, generic schemes; AST build and evaluate
│   ├── packs/          schema.py, loader.py, builtin/brotli/ (pack.yaml, README.md)
│   ├── scan/           engine.py, matcher.py, scanner.py (protocol), binary.py, redactor.py
│   ├── scanners/       local, filesystem, image, ssh_linux, winrm_windows, aws, azure, gcp, k8s,
│   │                   lockfiles.py, sbom.py, hostinv.py, registry_common.py, remote.py, paths.py
│   ├── remediation/    engine.py, ecosystems.py, mitigations.py
│   ├── rules/          generator.py, validators.py
│   ├── report/         json_report.py, sarif_report.py, html_report.py, writer.py
│   ├── errors.py       error hierarchy and exit codes
│   └── log.py
└── tests/
    ├── unit/  property/  integration/
    └── fixtures/brotli/   synthetic, inert binaries and payloads
```

## Security in brief

- Scanning is read-only. Cloud scanners use only the provider's default credential chain; SSH uses
  an agent or key file and rejects unknown host keys. Secrets are never accepted from config files
  or `--target` values, and are redacted from logs and reports.
- Results are leads, not proof. See
  [security, limits and false positives](docs/USER_GUIDE.md#security-limits-and-false-positives).

## CVE Search API note

The CVE record endpoint and its verification date are recorded in
[docs/CONFIGURATION.md](docs/CONFIGURATION.md#cve-search-api-verification). Product and version data
for the two example CVE IDs used during development were supplied by the requester and are not
independently verified. The retrieved CVE record always takes precedence over pack data.
