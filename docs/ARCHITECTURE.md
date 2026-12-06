# Architecture

CVE_Sentinel is a pipeline: record in, version-constraint model, inventory from targets, matching,
reports, rules and remediation text out. Nothing in the core refers to a specific CVE. CVE-specific
data is supplied by the record and, optionally, a Detection Pack.

## Components

```mermaid
flowchart LR
    CLI["cli/app.py<br/>Typer commands"] --> PIPE["cli/pipeline.py<br/>orchestration"]
    PIPE --> CFG["config/<br/>file, env, CLI layers"]
    PIPE --> CLIENT["cve/client.py<br/>retry, 429, stale fallback"]
    CLIENT --> RL["cve/ratelimit.py<br/>token bucket"]
    CLIENT --> CACHE["cve/cache.py<br/>sqlite or json"]
    CLIENT --> API[(CVE API)]
    PIPE --> NORM["normalize/<br/>CVE JSON 5.x to model"]
    PIPE --> PACKS["packs/<br/>loader + schema"]
    NORM --> AST["versioning/<br/>AffectedAST"]
    PACKS --> AST
    PIPE --> ENGINE["scan/engine.py<br/>concurrent, isolated"]
    AST --> ENGINE
    ENGINE --> SCANNERS["scanners/<br/>local, path, image, ssh, winrm,<br/>aws, azure, gcp, k8s"]
    ENGINE --> MATCH["scan/matcher.py"]
    MATCH --> REM["remediation/"]
    PIPE --> RULES["rules/<br/>generator + validators"]
    MATCH --> REPORT["report/<br/>json, sarif, html"]
```

## Scan data flow

```mermaid
sequenceDiagram
    actor U as User
    participant C as CLI
    participant P as Pipeline
    participant V as CVEClient
    participant N as Normalizer
    participant L as Pack loader
    participant E as ScanEngine
    participant S as Scanner (per kind)
    participant R as Reporters
    U->>C: scan --cve-id ID -t target
    C->>P: ScanRequest (config layered, targets parsed)
    P->>V: get(ID)
    V-->>P: record (cache, API, or stale cache)
    P->>N: normalize(record)
    N-->>P: VulnerabilityModel
    P->>L: load(ID)
    L-->>P: pack or none (warnings)
    P->>P: build_ast(model, pack)
    P->>E: run(model, ast, pack, targets, scanners)
    par each target, up to scan.concurrency
        E->>S: scan(target, ctx)
        S-->>E: ScanOutcome(items, status, warnings)
        E->>E: Matcher.match_all(items)
    end
    E-->>P: ScanResult
    P->>P: attach remediation per finding
    P->>R: write(result, formats, output_dir)
    P-->>C: exit code 0, 1 or 3
```

Fetching is cache-first. A fresh cached record (younger than `cache.ttl_hours`) is returned without
a request; `--refresh` bypasses this. On API failure after retries, an expired cached record is
returned and flagged `stale`.

## CVE JSON 5.x normalization pipeline

```mermaid
flowchart TD
    A[Raw record dict] --> B["Validate against vendored CVE JSON 5.x schema<br/>(Draft 7, state-specific branch)"]
    B -- invalid --> X[RecordValidationError with field path, exit 3]
    B --> C[Collect containers: CNA + each ADP]
    C --> D[descriptions: English preferred, source recorded]
    C --> E["affected: vendor, product, packageName, purl, cpes, versions<br/>status, lessThan / lessThanOrEqual, versionType, defaultStatus"]
    C --> F[metrics: CVSS 3.1 and 4.0, with source]
    C --> G[CWEs, references, dates, source]
    D & E & F & G --> H[VulnerabilityModel]
    H --> I["build_ast(model, pack)"]
```

- The vendored schema and its provenance are in `cve_sentinel/normalize/schema/`.
- Every value keeps its source (CNA or ADP container), so reports can state where CVSS and CWE
  values came from (`value_sources`).
- `build_ast` converts each `affected` entry into a `PackageNode`: identity (PURL, CPEs, name,
  vendor, ecosystem) plus version constraints. The comparison scheme is chosen from the PURL type
  and `versionType` (`semver`, `pep440`, `rpm`, `deb`, `maven`, `cpe`, `generic`).
  - `affected` statuses become affected ranges; `unaffected` statuses become exclusions, which are
    also the source of fixed versions. `unknown` statuses are skipped. `defaultStatus: affected`
    with no affected range means everything is affected unless excluded.
  - Pack fingerprints add identities, ranges, library globs, symbols and strings. When a pack range
    differs from the record's for the same package, the **record range is used** and a
    `Discrepancy` is reported as a warning.
- Matching (`versioning/evaluate.py`) returns `MATCH`, `NO_MATCH` or `INDETERMINATE`. An exclusion
  that holds wins. A version that cannot be compared produces `INDETERMINATE`, reported as a finding
  with status `indeterminate`.

### Generic fallback

With no valid pack for the CVE, the AST comes from the record alone, and the result carries the
warning `no detection pack applies; using generic fallback from the CVE record`. Rule generation
then falls back to version-check rules for osquery and YARA. No code change is needed per CVE.

## Scanner interface

`cve_sentinel/scan/scanner.py` defines the contract. A scanner declares the target `kind` it handles
and returns an outcome:

```python
@runtime_checkable
class Scanner(Protocol):
    kind: str
    def scan(self, target: Target, ctx: ScanContext) -> ScanOutcome: ...

@dataclass
class ScanOutcome:
    status: Literal["scanned", "failed", "skipped"]
    items: list[InventoryItem] = ...      # name, version, ecosystem, purl, location, digests, k8s ref
    reason: str | None = None
    warnings: list[str] = ...

@dataclass(frozen=True)
class ScanContext:
    ast: AffectedAST
    config: ConfigModel
    pack: Any | None
    binary_inspector: BinaryInspector | None
    def fingerprints(self, kind: str) -> list[str]: ...   # e.g. "shared_lib" globs from the AST
```

Scanners only collect inventory. They never decide what is vulnerable; the matcher does. The engine
runs targets in a thread pool (`scan.concurrency`) and wraps each call: an exception inside a
scanner becomes a `failed` target with a reason and does not affect other targets. Results keep
input order, so output is deterministic.

Built-in scanners (registry in `cli/pipeline.py`, `default_scanners()`):

| Kind | Class | Source of inventory |
| --- | --- | --- |
| `local` | `LocalScanner` | dpkg/rpm queries, library globs, optional pip, optional project lockfiles |
| `path` | `FilesystemScanner` | lockfiles and SBOM files |
| `image` | `ImageScanner` | OCI/docker tarballs, layouts, daemon export |
| `linux` | `SshLinuxScanner` | read-only commands over SSH |
| `windows` | `WinRmScanner` | registry uninstall query over WinRM |
| `aws-ec2`, `ecr`, `lambda` | AWS scanners | SSM, ECR API, Lambda API |
| `azure-vm`, `acr` | `AzureScanner` | Run Command, ACR |
| `gcp-gce`, `gcp-ar` | `GcpScanner` | OS Config inventory, Artifact Registry |
| `k8s` | `K8sScanner` | pod list, then image scans per digest |

Cloud SDKs, `paramiko` and `pywinrm` are imported lazily through `lazy_import`, so the core
installs without them. A missing SDK raises `MissingExtraError` with the exact install command.
SDK clients, SSH connectors and command runners are injected, which is how the test suite runs
without network access.

Parsing helpers: `scanners/lockfiles.py` (lockfile parsers with PURLs), `scanners/sbom.py`
(CycloneDX and SPDX JSON), `scanners/hostinv.py` (read-only inventory commands),
`scanners/registry_common.py` (shared registry pull and failure handling), `scanners/remote.py`
(credential lookup and rejection of inline secrets).

## Other interfaces

| Interface | Location | Purpose |
| --- | --- | --- |
| `Transport` | `cve/client.py` | one `get(url, headers, timeout)` method; the CLI uses `HttpxTransport`, tests use fakes |
| `Cache` | `cve/cache.py` | `get`, `put`, `purge`; `SqliteCache` and `JsonFileCache` |
| `Clock`, `Sleeper` | `cve/clock.py` | injected time sources for the rate limiter and retries |
| `BinaryInspector` | `scan/scanner.py` | `inspect(path) -> list[InventoryItem]`; used for pack `symbols` heuristics |
| `Dependencies` | `cli/pipeline.py` | bundle of transport, scanners, clocks, env and cache; pipeline functions accept it for tests |

## Extension points

Add a CVE (no code):
- Write a [Detection Pack](CONFIGURATION.md#detection-pack-yaml-schema) YAML file and put it in a
  `packs.directories` entry. Walkthrough: [USER_GUIDE.md](USER_GUIDE.md#onboarding-a-new-cve-id).

Add a Python pack:
- Put a `.py` file in a `packs.python_pack_directories` entry that exposes `get_pack()` returning a
  `DetectionPack` (module level, or on an object named `plugin`). The pack is re-validated against the
  schema after loading. An optional `scan_hooks()` returns binary-scan hook callables
  (`(path, data) -> list[str]`) as declared by `PythonPackPlugin` in `packs/schema.py`.
  Python packs execute arbitrary code at load time, which is why directories are an explicit allow-list.

Add a target kind (code):
1. Implement a class with `kind` and `scan()` following the interface above.
2. Register it in `default_scanners()` in `cli/pipeline.py`.
3. Add the kind and its primary-value rule to `TARGET_KINDS` and `_PRIMARY` in `cli/targets.py`.
4. Reject credential-like parameters with `reject_inline_secrets`, import any SDK with `lazy_import`,
   and add an optional dependency group in `pyproject.toml`.
5. Update [USER_GUIDE.md](USER_GUIDE.md) and [SETUP.md](SETUP.md) in the same change.

Add a lockfile format: add a parser and a `(glob, parser)` pair to `LOCKFILE_PARSERS` in
`scanners/lockfiles.py`.

Add a version scheme: add a module under `versioning/` and register it in `versioning/schemes.py`.

Add a report format: add a renderer under `report/` and register it in `FORMAT_FILES` and the
renderer table in `report/writer.py`, plus the `OutputFormat` enum and `report.formats` literal.

Add a rule format: add a generator path in `rules/generator.py` and a validator in
`rules/validators.py`, plus the `RuleFormat` enum and the pack schema's `PackRules`.

## Error handling and exit codes

All expected failures derive from `SentinelError` (`errors.py`). `UsageError` maps to exit 2 and
`RuntimeSentinelError` to 3; the scan outcome decides 0 versus 1 versus 3 (see
[USER_GUIDE.md](USER_GUIDE.md#exit-codes)). Optional-SDK errors carry the install command.

## Determinism and security design

- Canonical JSON serialization with sorted keys; scan results round-trip exactly.
- Rule IDs are UUIDv5 from `CVE|format|name`; rule bodies hold no timestamps.
- Credentials: environment and provider chains only. Config and target parameters are screened for
  secret-like names. Logs, errors and reports pass through a redactor.
- Scanners issue read-only calls. Archive and image extraction is path-contained and size-capped, and
  nothing from a target is executed locally.
