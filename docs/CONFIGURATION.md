# Configuration

A commented sample with every key is in [`config.sample.yaml`](../config.sample.yaml). The JSON
Schema of the file is printed by `cve-sentinel config schema` (`-o FILE` to write it).

## Layers and precedence

Highest wins: **CLI options > environment variables > config file > defaults**.

```mermaid
flowchart LR
    D[Defaults] --> F[config.yaml]
    F --> E["Environment CVE_SENTINEL_SECTION__KEY"]
    E --> C[CLI options]
    C --> M[Validated ConfigModel]
```

- The file is chosen with `--config PATH` or `CVE_SENTINEL_CONFIG`. It is YAML (JSON also works).
  Without a file, defaults plus environment and CLI apply.
- Unknown keys are rejected at every level (exit code 2, with the key path).
- Any key whose name looks like a secret (`password`, `passwd`, `secret`, `token`, `api_key`,
  `credential`, `private_key`, `access_key`, `auth`, in any case) is rejected in the file and in CLI
  overrides. Provide secrets only through environment variables or provider credential chains.
- List values given through the environment are comma-separated: `CVE_SENTINEL_REPORT__FORMATS=json,sarif`.

## Environment variables

Setting any config key: `CVE_SENTINEL_<SECTION>__<KEY>` (double underscore between section and key,
case-insensitive). Examples:

```bash
export CVE_SENTINEL_CACHE__BACKEND=json
export CVE_SENTINEL_RATE_LIMIT__REQUESTS_PER_SECOND=0.5
export CVE_SENTINEL_CLOUD__AWS_REGIONS=us-east-1,eu-west-1
```

Variables without the double underscore are not config. Those the tool reads on their own:

| Variable | Purpose |
| --- | --- |
| `CVE_SENTINEL_CONFIG` | path of the config file (same as `--config`) |
| `CVE_SENTINEL_API_TOKEN` | optional bearer token sent to the CVE API |
| `CVE_SENTINEL_SSH_KEY_FILE`, `CVE_SENTINEL_SSH_KEY_PASSPHRASE` | SSH key for `linux` targets |
| `CVE_SENTINEL_WINRM_USER`, `CVE_SENTINEL_WINRM_PASSWORD` | WinRM login for `windows` targets |
| AWS / Azure / GCP / kubeconfig variables | consumed by the provider SDKs ([SETUP.md](SETUP.md)) |

## Keys

### `api`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `base_url` | string | `https://cveawg.mitre.org/api` | API base; the record URL is `<base_url>/cve/<CVE-ID>` |
| `timeout_s` | float > 0 | `30.0` | per-request timeout |
| `user_agent_suffix` | string | `""` | appended to the `User-Agent` (`CVE-Sentinel/<version> <suffix>`) |

CLI: `--api-base-url`.

### `rate_limit`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `requests_per_second` | float > 0 | `1.0` | token-bucket refill rate |
| `burst` | int >= 1 | `1` | bucket size |

Over any window of `w` seconds at most `burst + requests_per_second * w` requests are sent. The
client also handles server pushback: on HTTP 429 it waits for the `Retry-After` value, or backs off
exponentially from 1 s capped at 60 s without that header, and gives up with a rate-limit error
(exit 3) after 5 consecutive 429 responses. Network errors and 5xx responses are retried up to 3 times.
The defaults are conservative placeholders, not values taken from a published usage guide; check the
current CVE Services usage rules and adjust.

### `cache`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `backend` | `sqlite` or `json` | `sqlite` | storage |
| `path` | path | `.cve_sentinel_cache` | see below |
| `ttl_hours` | float >= 0 | `24.0` | fresh-record window; `--refresh` bypasses it |

`path` handling: for `json` it is a directory with one `<CVE-ID>.json` per record. For `sqlite`, a
directory (existing, or a path with no file suffix such as the default) holds
`cve_cache.sqlite`; a path with a suffix (for example `cache.db`) is the database file itself.
If the API is unreachable and a cached (even expired) record exists, it is used and a "stale"
warning is shown. CLI: `--cache-backend`, `--cache-path`, `--cache-ttl-hours`.
Manage with `cve-sentinel cache clear --cve-id ID | --all`.

### `proxy` (optional section)

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `http` | URL | unset | proxy for http requests |
| `https` | URL | unset | proxy for https requests |
| `no_proxy` | list of strings | `[]` | hosts that bypass the proxy |

Proxy URLs must not contain credentials (`user:pass@`). Applies to CVE API requests.

### `scan`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `concurrency` | int >= 1 | `4` | targets scanned in parallel |
| `connect_timeout_s` | float > 0 | `10.0` | connection timeout for SSH and WinRM |
| `ssh_known_hosts` | path | unset | extra known_hosts file for SSH host key checks |

CLI: `--concurrency`.

### `cloud`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `aws_regions` | list | `[]` | regions for AWS targets lacking `region=` |
| `azure_subscriptions` | list | `[]` | subscriptions for Azure targets lacking `subscription=` |
| `gcp_projects` | list | `[]` | projects for GCP targets lacking `project=` |

CLI: `--aws-region` (repeatable, `scan` only).

### `packs`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `directories` | list of paths | `[]` | extra directories searched recursively for `*.yaml` / `*.yml` packs |
| `python_pack_directories` | list of paths | `[]` | explicit allow-list of directories whose top-level `*.py` files are loaded as Python packs |

CLI: `--pack-dir` (repeatable; **replaces** `packs.directories`). Python packs execute code on load,
so list only directories you trust. They are never discovered anywhere else.

### `report`

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `output_dir` | path | `reports` | where reports are written; rules go to `<output_dir>/rules` by default |
| `formats` | list of `json`, `sarif`, `html` | `["json"]` | default report formats |

CLI: `scan --output-dir`, `scan -f/--output-format`; `rules --output-dir`. Output files are
`report.json`, `report.sarif`, `report.html`.

### Global CLI option without a config key

`--log-level DEBUG|INFO|WARNING|ERROR` (default `INFO`).

## CVE Search API verification

- Endpoint used: `GET <api.base_url>/cve/<CVE-ID>`, default base `https://cveawg.mitre.org/api`
  (the CVE Services record endpoint). It returns a CVE JSON 5.x record; the tool sends a
  `User-Agent` and an `Accept: application/json` header and, if `CVE_SENTINEL_API_TOKEN` is set, a
  bearer token. No credential is required for reading records in the checks below.
- **Verified on 2026-12-06** by requesting `https://cveawg.mitre.org/api/cve/CVE-2021-44228` and
  `https://cveawg.mitre.org/api/cve/CVE-2026-111497`: both returned `dataType: CVE_RECORD` JSON
  (`dataVersion` 5.1 and 5.2) without credentials.
- Not verified: published request-rate limits and the recommended usage policy. The `rate_limit`
  defaults are placeholders (see above).
- Product and version data for CVE-2026-111497 and CVE-2026-109618 that existed before the record
  was retrieved was **requester-supplied** and is treated as a hint. The built-in pack's provenance
  and unverified values are documented in
  [its README](../cve_sentinel/packs/builtin/brotli/README.md). On conflict, the retrieved record
  wins.

## Detection Pack YAML schema

A pack is a YAML file validated against a strict schema (unknown keys are errors). Print the JSON
Schema with Python: `python -c "from cve_sentinel.packs import pack_json_schema; import json; print(json.dumps(pack_json_schema(), indent=2))"`.
Check a file with `cve-sentinel packs validate FILE`.

Top level:

| Key | Type | Required | Meaning |
| --- | --- | --- | --- |
| `schema_version` | string | no (default `"1"`) | pack schema version |
| `name` | string | yes | pack name |
| `version` | string | yes | pack version |
| `cve_ids` | list of `CVE-YYYY-NNNN+` | yes, at least one | CVEs the pack applies to |
| `aliases` | list of strings | no | other names |
| `fingerprints` | list | no | what to look for ([below](#fingerprints)) |
| `rules` | mapping | no | detection rules ([below](#rules)) |
| `remediation` | mapping | no | fixes and mitigations ([below](#remediation)) |
| `notes` | mapping string to string | no | provenance and caveats |

### Fingerprints

Each entry needs at least one of `name`, `purl`, `cpe`, `cpes`.

| Key | Type | Meaning |
| --- | --- | --- |
| `name` | string | product or package name |
| `purl` | string | package URL, for example `pkg:pypi/brotlicffi` |
| `cpe`, `cpes` | string, list | CPE 2.3 names |
| `ecosystem` | string | for example `pypi`, `npm`, `generic` |
| `version_type` | string | version scheme hint |
| `ranges` | list | affected ranges |
| `shared_libs` | list of globs | library file names to search for on hosts and in images |
| `symbols` | list of strings | symbols for binary inspection |
| `binaries` | list of strings | executable names |
| `strings` | list of strings | marker strings that precede a version in a binary (used when no `version_pattern`) |
| `version_pattern` | regex string | binary heuristic: regex whose group 1 captures the version |

A range: `lower`, `upper` (strings), `lower_inclusive` (default true), `upper_inclusive` (default
false), `scheme` (`semver`, `pep440`, `cpe`, `generic`, `rpm`, `deb`, `maven`), `exclude` (default
false; marks a range as not affected).

### Rules

`rules` has one list per format: `suricata`, `waf`, `sigma`, `osquery`, `yara`. Each entry:

| Key | Type | Meaning |
| --- | --- | --- |
| `name` | string, required | rule name (part of the stable rule ID) |
| `body` | string, required | the rule text |
| `variant` | `alert` or `block` | `block` rewrites Suricata `alert` to `drop` and WAF actions to deny; default `alert` |
| `description`, `false_positives`, `reference` | string | copied into rule metadata |

### Remediation

| Key | Meaning |
| --- | --- |
| `fixed_versions` | list of `{line, version}`: fixed version per release line |
| `commands` | list of `{manager, command}`: upgrade commands (printed, never run) |
| `mitigations` | list of `{title, description, snippet, kind}`: interim mitigations, `kind` such as `nginx`, `envoy`, `apache`, `generic` |
| `notes` | list of strings |

### Minimal example

```yaml
schema_version: "1"
name: example-lib
version: "0.1.0"
cve_ids: [CVE-2030-0001]
fingerprints:
  - name: example-lib
    purl: pkg:pypi/example-lib
    ecosystem: pypi
    ranges:
      - {lower: "1.0.0", upper: "1.4.2", upper_inclusive: false, scheme: pep440}
remediation:
  fixed_versions:
    - {line: "1.4", version: "1.4.2"}
  commands:
    - {manager: pip, command: "pip install --upgrade 'example-lib>=1.4.2'"}
notes:
  provenance: "Ranges copied from the vendor advisory; verify against the CVE record."
```

(`CVE-2030-0001` is a placeholder for illustration.)

### Python packs

A `.py` file in a `packs.python_pack_directories` entry (not starting with `_`) that exposes
`get_pack() -> DetectionPack`, either at module level or on a module-level object named `plugin`.
See [ARCHITECTURE.md](ARCHITECTURE.md#extension-points).

### Pack discovery and precedence

Search order: built-in packs, then `packs.directories` (in order), then Python pack directories.
If several valid packs declare the same CVE ID, the **last one wins** and the others are reported as
shadowed. An invalid pack never aborts a run: it yields a warning naming the file and the failing
field, and scanning falls back to record-only.
