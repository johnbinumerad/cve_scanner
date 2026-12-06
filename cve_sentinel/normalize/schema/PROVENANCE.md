# Vendored CVE JSON 5.x schema

Offline copy of the CVE Record Format schema (JSON Schema draft-07) used by
`cve_sentinel.normalize` so validation needs no network access.

- Source: https://github.com/CVEProject/cve-schema (directory `schema/`)
- Files copied unmodified from branch `main`:
  - `CVE_Record_Format.json` (`dataVersion` default 5.2.0; last upstream change to this file
    at fetch time: commit 460248d4b0340eed5c87b9ac6c8e607c576bbc7d, 2025-09-03)
  - `imports/cvss/cvss-v{2.0,3.0,3.1,4.0}.json` (FIRST.org CVSS JSON schemas)
  - `tags/{adp,cna,reference}-tags.json`
- The main schema references the other files through `file:` URIs; the normalizer
  resolves them locally from this directory.
- To refresh: re-download the files above and re-run the unit tests.
