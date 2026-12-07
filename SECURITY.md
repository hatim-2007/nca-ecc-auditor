# Security Policy

## Scope

`nca-ecc-auditor` is a **defensive GRC & configuration hardening tool** that evaluates JSON and YAML configuration snapshots against **Saudi NCA Essential Cybersecurity Controls (ECC)**.

- Uses `yaml.safe_load` exclusively to prevent unsafe YAML deserialization.
- Operates strictly in **read-only** mode; it never modifies host configurations or transmits data externally.
- Escapes all configuration values via `html.escape` when generating interactive HTML compliance dashboards.

## Reporting a Vulnerability

If you discover a security issue in `nca-ecc-auditor`, please report it privately via GitHub Security Advisories on this repository rather than opening a public issue.

We aim to acknowledge reports within 72 hours.
