# Brotli Detection Pack (CVE-2026-111497)

Pre-built detection data for the Brotli decoder out-of-bounds write (CWE-787), also
tracked as Broccoli2Shell, Node2Shell and HTTP2Shell.

## Data provenance

- Version ranges for Google brotli (1.0.3-1.2.0), Node.js, Bun and brotlicffi were
  **supplied by the requester**. They are hints, not authoritative data.
- .NET, Istio and Envoy details come from third-party reporting (Semgrep, Red Hat
  RHSB-2026-015, Sysdig, Datadog Security Labs).
- CWE-787 and the CVSS score are attributed to the sources named in `pack.yaml`
  `notes`. Other aggregators report different scores.

## Unverified values

The official CVE record was not retrievable offline when this pack was authored. These
values are **unverified** and must be checked against the retrieved CVE record at
implementation time (Req 15.10):

- All CPEs and PURLs.
- The Python `brotli` range, and the .NET and Istio ranges.
- Fixed lines 1.0.10 and 1.1.1. Only the upstream fix 1.2.1 is confirmed by third parties.
- Envoy, FFmpeg, Apache Arrow and ClickHouse have no verified ranges.

On any conflict, the retrieved CVE record wins and the scanner reports a discrepancy.

## Binary scan heuristic

`cve_sentinel.scan.SymbolBinaryInspector` applies the pack `symbols` (and optional
`strings`) fingerprints to a binary. It reads the file in bounded chunks (default cap
256 MiB), looks for `BrotliDecoderDecompressStream`, then extracts a nearby
`brotli <major.minor.patch>` style version string. Each hit becomes an inventory item
with the binary path and matched version, and the Matcher decides affected, not
affected or indeterminate. A symbol with no recoverable version yields version
`unknown`, which is reported as indeterminate. The pack YARA rule uses the same signals.

## False-positive and false-negative limits

False positives:

- Documentation, test data or strings tables that mention a symbol and a version without
  linking the decoder.
- A version string belonging to another component that sits near the word `brotli`.
- Distro backports: a patched decoder may keep an old version string.

False negatives:

- Stripped or obfuscated binaries, or packed/compressed executables, with no readable symbol.
- Decoders built without a version string, or with a non-`x.y.z` format.
- Binaries larger than the read cap, where the symbol lies beyond it.
- Dynamically linked decoders: check the shared library (`libbrotlidec`) instead.
- Forks that rename symbols.

Treat results as leads for triage, not proof of exposure or safety.

## Fixtures

Synthetic, inert files live in `tests/fixtures/brotli/` (regenerate with
`build_fixtures.py`). They contain no real malware or working exploit.

| File | Expected result |
| --- | --- |
| `vulnerable_static.bin` | symbol + `brotli 1.1.0`: item version 1.1.0 (affected) |
| `fixed_static.bin` | symbol + `brotli 1.2.1`: item version 1.2.1 (not affected) |
| `symbol_no_version.bin` | version `unknown` (indeterminate) |
| `benign_no_brotli.bin`, `version_no_symbol.bin` | no item |
| `benign_payload.br` | small well-formed Brotli stream; must not trigger network rules |
| `malformed_payload.br` | structurally invalid header bytes; non-weaponized trigger sample |
