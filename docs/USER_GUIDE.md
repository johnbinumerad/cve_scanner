# User guide

All commands below were checked against `cve-sentinel --help` and each subcommand's `--help`.
Config keys, environment variables and the pack schema are in [CONFIGURATION.md](CONFIGURATION.md).

## Contents

- [CLI reference](#cli-reference)
- [Targets](#targets)
- [Scanning on-prem targets](#scanning-on-prem-targets)
- [Scanning cloud targets](#scanning-cloud-targets)
- [Rule generation](#rule-generation)
- [Remediation](#remediation)
- [Reports](#reports)
- [Exit codes](#exit-codes)
- [Onboarding a new CVE ID](#onboarding-a-new-cve-id)
- [Security, limits and false positives](#security-limits-and-false-positives)

## CLI reference

```text
cve-sentinel [GLOBAL OPTIONS] COMMAND [OPTIONS]
```

### Global options (before the command)

| Option | Meaning |
| --- | --- |
| `--config FILE` | config file (env `CVE_SENTINEL_CONFIG`) |
| `--log-level debug\|info\|warning\|error` | verbosity, default `INFO` (logs are JSON lines on stderr) |
| `--api-base-url TEXT` | overrides `api.base_url` |
| `--cache-backend sqlite\|json` | overrides `cache.backend` |
| `--cache-path PATH` | overrides `cache.path` |
| `--cache-ttl-hours FLOAT` | overrides `cache.ttl_hours` (>= 0) |
| `--concurrency INT` | overrides `scan.concurrency` (>= 1) |
| `--pack-dir PATH` | extra pack directory, repeatable; replaces `packs.directories` |
| `--version` | print the version |

Global options go **before** the command: `cve-sentinel --config my.yaml scan ...`.

### Commands

| Command | Options | Purpose |
| --- | --- | --- |
| `version` | | print the version |
| `fetch` | `--cve-id ID` (required), `--refresh`, `-o/--output FILE` | print or save the raw CVE JSON 5.x record |
| `scan` | `--cve-id ID` (required), `-t/--target SPEC` (required, repeatable), `--dry-run`, `-f/--output-format json\|sarif\|html` (repeatable), `--output-dir DIR`, `--aws-region TEXT` (repeatable), `--refresh` | scan targets and write reports |
| `rules` | `--cve-id ID` (required), `--format suricata\|waf\|sigma\|osquery\|yara` (repeatable, default all), `--output-dir DIR`, `--refresh` | generate and validate detection rules |
| `remediate` | `--cve-id ID` (required), `-t/--target SPEC` (repeatable, optional), `--refresh` | print upgrade commands and mitigations |
| `cache clear` | exactly one of `--cve-id ID` or `--all` | delete cached records |
| `packs list` | `--cve-id ID` (optional filter) | list built-in and configured packs |
| `packs validate FILE` | | validate a pack YAML file |
| `config schema` | `-o/--output FILE` | print the config JSON Schema |

CVE IDs must match `CVE-<4 digits>-<4 or more digits>`; anything else exits with code 2.
`--refresh` skips the cache and fetches a new record.

## Targets

A target is `kind[:value][,key=value...]`, passed with `-t/--target` (repeatable). Parsing is done
in `cve_sentinel/cli/targets.py`. Rules:

- The part after `:` is the kind's primary value. Extra `key=value` pairs follow after commas.
- Duplicate targets, duplicate keys, unknown kinds and a missing required value exit with code 2.
- Parameter names that look like credentials (`password`, `token`, `secret`, `key`, ...) are
  rejected. Credentials come from the environment or provider chains ([SETUP.md](SETUP.md)).

| Kind | Primary value | Extra keys | Example |
| --- | --- | --- | --- |
| `local` | optional project root (`path`) | `path`, `pip=true` | `local`, `local,path=/srv/app,pip=true` |
| `path` | directory or lockfile (`path`), required | `sbom=FILE` | `path:/srv/app`, `path:/srv/app,sbom=/srv/app/bom.json` |
| `image` | image reference, or tarball path (`.tar`, `.tar.gz`, `.tgz`, or starting with `/`, `./`, `../`, `~`) | | `image:repo/app:1.0`, `image:./img.tar` |
| `linux` | `[user@]host[:port]`, required | `user`, `host`, `port` | `linux:scan@host:22` |
| `windows` | `host[:port]`, required | `scheme=http\|https`, `auth` | `windows:win01,scheme=http` |
| `aws-ec2` | instance ID, required | `region` | `aws-ec2:i-0abc,region=us-east-1` |
| `ecr` | repository, required | `region`, `tag`, `digest`, `registry_id` | `ecr:team/app,tag=latest` |
| `lambda` | function name filter (optional) | `region`, `function` | `lambda,region=eu-west-1` |
| `azure-vm` | VM name (optional) | `subscription`, `resource_group`, `vm` | `azure-vm:vm1,subscription=SUB` |
| `acr` | registry (login server or name), required | `repository` | `acr:myregistry` |
| `gcp-gce` | instance (optional) | `project`, `zone` (required) | `gcp-gce:web-1,project=p,zone=z` |
| `gcp-ar` | repository (optional) | `project`, `location` (required) | `gcp-ar:repo,project=p,location=l` |
| `k8s` | kubeconfig context (optional) | `namespaces` | `k8s:my-context` |

Use `--dry-run` to check how targets parse and which scanner handles each:

```text
$ cve-sentinel scan --cve-id CVE-2026-111497 -t local -t path:/srv/app --dry-run
Dry run: scan plan for CVE-2026-111497 (no connections made)
  target local  kind=local  scanner=LocalScanner
  target path:/srv/app  kind=path  scanner=FilesystemScanner  params=path=/srv/app
  report formats: json
```

Known issue with `k8s`: the `namespaces=` value is split on `,` by the scanner, but a comma cannot
be written inside a `--target` value (it separates keys), and the CLI help suggests `;`. A `;` list
is therefore treated as one namespace name. Select a single namespace per target
(`-t "k8s:ctx,namespaces=prod" -t "k8s:ctx,namespaces=stage"`), or omit `namespaces` for all of them.
See also the `k8s` image-scan limitation in [SETUP.md](SETUP.md#kubernetes).

## Scanning on-prem targets

```bash
# the current host: system packages, plus lockfiles under a project root, plus pip packages
cve-sentinel scan --cve-id CVE-2026-111497 -t "local,path=/srv/app,pip=true"

# a project tree or an SBOM, without touching any host
cve-sentinel scan --cve-id CVE-2026-111497 -t path:/srv/app
cve-sentinel scan --cve-id CVE-2026-111497 -t "path:/srv/app,sbom=bom.json"

# a container image tarball, or an image known to the local Docker daemon
cve-sentinel scan --cve-id CVE-2026-111497 -t image:./app.tar
cve-sentinel scan --cve-id CVE-2026-111497 -t image:registry.example/app:1.2

# remote hosts
cve-sentinel scan --cve-id CVE-2026-111497 -t linux:scanner@host.example -t windows:win01
```

What is read:

- **Lockfiles** found recursively (the `.git` directory is skipped): `package-lock.json`,
  `yarn.lock`, `requirements*.txt`, `poetry.lock`, `Pipfile.lock`, `go.sum`, `Cargo.lock`,
  `*.deps.json`.
- **SBOMs**: CycloneDX or SPDX JSON, via `sbom=`.
- **Linux hosts** (`local`, `linux`): `dpkg-query` and `rpm` package lists, libraries matching the
  pack's `shared_libs` globs, optionally `pip list`.
- **Windows hosts**: registry uninstall entries.
- **Images**: OS package databases (dpkg, apk, rpm), lockfiles and SBOMs from each layer, with the
  image and layer digests recorded as evidence. Nothing in an image is executed. Image reading uses
  containment checks and a per-file size cap.
- **Binaries**: if the pack has `symbols` fingerprints, binaries are inspected with the pack's
  heuristic (see the [Brotli pack README](../cve_sentinel/packs/builtin/brotli/README.md)).

A target that cannot be reached is reported `failed` with a reason; the other targets continue.
Targets run in parallel up to `scan.concurrency`.

## Scanning cloud targets

Install the matching extra and set up read-only access first ([SETUP.md](SETUP.md)).

```bash
cve-sentinel scan --cve-id CVE-2026-111497 \
  -t aws-ec2:i-0abc123,region=us-east-1 \
  -t ecr:team/app,tag=latest,region=us-east-1 \
  -t lambda,region=us-east-1 \
  --aws-region us-east-1

cve-sentinel scan --cve-id CVE-2026-111497 -t azure-vm:vm1,subscription=SUB -t acr:myregistry
cve-sentinel scan --cve-id CVE-2026-111497 -t gcp-gce:web-1,project=p,zone=z -t gcp-ar:repo,project=p,location=l
```

- AWS EC2: inventory runs through Systems Manager; unmanaged or offline instances are `skipped`
  with the reason. ECR without `tag` or `digest` scans the most recently pushed image. Lambda lists
  every function in the selected regions (or the `function` filter) and records its runtime and
  package/image contents.
- Azure VMs: inventory through Run Command; ACR images are listed and pulled with `skopeo`.
- GCP Compute Engine: inventory from OS Config (no SSH); Artifact Registry images are pulled with `skopeo`.
- Failure in one region, VM, function or image becomes a warning and does not stop the others. A
  target fails only if every resource in it fails. A denied API call names the action and the target.
- A missing SDK group fails the target and prints `pip install cve-sentinel[<group>]`.

## Rule generation

```bash
cve-sentinel rules --cve-id CVE-2026-111497                     # all formats
cve-sentinel rules --cve-id CVE-2026-111497 --format suricata --format sigma --output-dir ./rules-out
```

- Rules come from the CVE's Detection Pack when it has any. Otherwise the tool prints a notice
  ("no behavioral rules available") and generates version-check rules from the record only, for
  osquery and YARA.
- Output files are named `<CVE-ID>_<rule-name>.<ext>`: `.rules` (Suricata), `.conf` (WAF), `.yml`
  (Sigma), `.sql` (osquery), `.yar` (YARA). Default directory: `<report.output_dir>/rules`.
- Each file starts with a comment header (CVE ID, pack version, rule ID, source, variant, a
  `generated` timestamp, description, and false-positive notes). Rule bodies contain no timestamps.
  Rule IDs are stable UUIDv5 values derived from CVE ID, format and rule name.
- Packs can define `alert` and `block` variants (for Suricata `drop`, for WAF a deny action).
  **Review block variants before enforcing them.**
- Every rule is validated per format. Invalid rules are excluded and reported on stderr, and the
  command exits with code 3 (valid rules are still written).
- Treat rules as starting points for tuning in your own environment; each rule lists its known
  false positives.

## Remediation

```bash
cve-sentinel remediate --cve-id CVE-2026-111497                 # generic guidance from the record and pack
cve-sentinel remediate --cve-id CVE-2026-111497 -t path:/srv/app   # per finding, using detected package managers
```

Output is text only: fixed versions, upgrade commands and interim mitigation snippets (for example
reverse-proxy settings). Nothing is executed. Without targets it exits 0; with targets it exits 3 if
any target failed, otherwise 0 (findings do not change this exit code).

## Reports

`scan` writes the formats from `-f/--output-format` (default: `report.formats`, which defaults to
`json`) into `--output-dir` (default `reports`): `report.json`, `report.sarif`, `report.html`. Writes
are atomic, and one failed format does not stop the others. Secrets are scrubbed from all text.

### JSON (`report.json`)

Canonical JSON with these top-level fields:

| Field | Meaning |
| --- | --- |
| `cve_id` | the CVE scanned |
| `retrieved_at`, `stale` | when the record was retrieved; `stale: true` means an expired cached record was used because the API was unreachable |
| `pack` | `{name, version}` of the pack used, or `null` for the generic fallback |
| `targets` | per target: `target_id`, `status` (`scanned`, `failed`, `skipped`), `reason` |
| `findings` | list of findings (below) |
| `warnings` | for example `no detection pack applies; using generic fallback from the CVE record` |
| `value_sources` | where CVSS and CWE values came from |

A finding has `target_id`, `item_name`, `detected_version`, `location`, `status`, `constraint` (the
rule that matched, with `source` of `record` or `pack`), `evidence` (matched package, image/layer
digests, Kubernetes namespace/pod/container where relevant), `raw_version` and `remediation`.

Finding `status`:

- `affected`: the detected version falls in an affected range.
- `indeterminate`: the version could not be compared (for example unknown or unparsable). Investigate manually.

Generated JSON parses back into the same structure and re-serializes identically.

### SARIF (`report.sarif`)

SARIF 2.1.0, one run. The CVE ID is the rule ID and each finding is a result. As the CLI writes it
today, no severity score is passed to the SARIF writer, so `affected` findings are level `error` and
`indeterminate` findings are level `warning`. Remediation and provenance are in result property bags. Upload it to code-scanning tools that read SARIF.

### HTML (`report.html`)

A single self-contained page (inline CSS, no external assets, all text escaped) with the findings
table, target statuses and warnings. Safe to open or attach as is.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | success: no findings, no failed targets |
| 1 | `scan` completed and found at least one finding |
| 2 | usage or configuration error (bad CVE ID, bad target, unknown config key, secret in config, ...) |
| 3 | runtime error: API failure or rate limiting, rule validation failure, missing optional SDK, report write failure, or failed targets with no findings |

Findings take priority: a scan with findings and a failed target exits 1; the failure is in the
report and on stderr. `--dry-run` exits 0. `packs validate` exits 3 for an invalid pack, 2 if the
file does not exist.

## Onboarding a new CVE ID

You do not change code. For any CVE:

```bash
cve-sentinel fetch --cve-id CVE-2030-0001            # inspect the record
cve-sentinel scan  --cve-id CVE-2030-0001 -t path:/srv/app
```

Without a pack the scan uses the **generic fallback**: it builds affected-version constraints from
the record's `affected` entries (and CPEs when present) and matches inventories against them.
Example: `CVE-2026-109618` has no built-in pack and scans this way.

When the record is not enough (it names no usable products or versions, you want behavioral rules,
or you need extra fingerprints such as library globs or symbols), add a Detection Pack:

```mermaid
flowchart TD
    A[fetch the record] --> B{Record has usable affected ranges?}
    B -- yes --> C[Scan with generic fallback]
    B -- no or want rules --> D[Write pack YAML]
    D --> E[packs validate FILE]
    E --> F[Put in a packs.directories entry]
    F --> G[packs list --cve-id ID]
    G --> H[scan / rules / remediate]
    C --> H
```

1. Copy the minimal example from
   [CONFIGURATION.md](CONFIGURATION.md#minimal-example) and set `cve_ids`, `fingerprints` and, if wanted,
   `rules` and `remediation`.
2. `cve-sentinel packs validate my-pack.yaml`. It prints `OK: <name> <version> (<ids>)`, or the
   failing file and field path with exit 3.
3. Put the file in a directory listed in `packs.directories` (or pass `--pack-dir DIR`) and check
   with `cve-sentinel --pack-dir DIR packs list --cve-id CVE-2030-0001`.
4. Run `scan`, `rules` and `remediate`. Pack range data are **hints**: if the pack and the
   retrieved record disagree, the record's ranges win and the discrepancy is noted.
5. Record where each fact came from in the pack's `notes`, and mark anything you did not verify.
   The built-in [Brotli pack README](../cve_sentinel/packs/builtin/brotli/README.md) is a worked
   example of that provenance and limits section.

Pack authoring notes:

- Keep rules specific. Put false-positive guidance in each rule's `false_positives`.
- Use `exclude: true` on a range to mark versions as not affected.
- Use `variant: block` only for rules you have tested for impact; ship an `alert` variant too.
- YAML packs are parsed with `safe_load`. Python packs run code, so only allow-list directories you control.
- An invalid pack never aborts the run; you get a warning with file and field, and the scan falls back.

## Security, limits and false positives

Security properties:

- Read-only: scanners issue read/list calls and fixed inventory queries. The two commands that run
  something remotely (SSM `SendCommand`, Azure Run Command) send fixed, read-only scripts, but the
  IAM permission itself is broad; see [SETUP.md](SETUP.md).
- Default credential chains only for cloud scanners; no inline credentials in config or targets.
- SSH host keys are verified and unknown hosts are refused.
- Secret redaction on logs, errors and reports.
- Image and archive contents are never executed, and extraction is path-contained and size-capped.
- Remediation and rule output are text for you to review.

Limits:

- Only software visible to the scanner is found: installed packages, lockfiles, SBOM entries,
  matching libraries, and (with a pack) binaries containing the fingerprinted symbols.
- Lockfiles show declared versions, not necessarily what is deployed or loaded at runtime.
- The binary heuristic reads files up to a bounded size (256 MiB by default), and the image scanner
  skips files over 64 MiB. Stripped, packed or renamed-symbol binaries can be missed. Distro
  backports can keep an old version string on patched code, giving a false positive.
- SSM output is capped at 24,000 characters; a truncated result is reported as a warning.
- The default `k8s` scanner cannot currently scan images (see [SETUP.md](SETUP.md#kubernetes)).
- A stale cached record is flagged (`stale: true`) but may be out of date.
- Vulnerable-range data come from the CVE record and the pack. They can be wrong or incomplete.

False positives and false negatives: treat every result as a lead for triage, not proof of
exposure or of safety. `indeterminate` findings need a human look. Generated rules list their own
expected false positives. For the built-in pack, the false-positive and false-negative cases are in
its [README](../cve_sentinel/packs/builtin/brotli/README.md).
