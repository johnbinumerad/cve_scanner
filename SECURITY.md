# Security Policy

## Supported versions

Only the latest released version receives security fixes.

## Reporting a vulnerability

Please do not report security vulnerabilities in public issues. Use the repository's private vulnerability reporting (GitHub Security Advisories) to contact the maintainers. Include:

- A description of the issue and its impact
- Steps to reproduce or a proof of concept
- Affected versions

We aim to acknowledge reports within 5 business days and to coordinate a fix and disclosure timeline with you.

## Scope notes

- CVE Sentinel never stores secrets in configuration files; credentials come from environment variables or provider credential chains.
- Logs must not contain credentials, tokens, or private key material. Report any case where they do.
- Remediation output is advisory text only; the tool does not execute remediation.
