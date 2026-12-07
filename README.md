# NCA-ECC-Auditor

[![CI](https://github.com/hatim-2007/nca-ecc-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/hatim-2007/nca-ecc-auditor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

**NCA-ECC-Auditor** is a Python GRC & configuration hardening CLI tool that evaluates system and web configuration files (**SSH**, **TLS**, **HTTP Security Headers**, **Password Policy**, and **Security Logging** in **JSON & YAML**) against the **Saudi National Cybersecurity Authority Essential Cybersecurity Controls (NCA ECC)** and generates interactive **HTML**, **Markdown**, and **JSON** compliance reports.

## Audited NCA ECC Domains & Controls

| Configuration Area | NCA ECC Reference | Domain | Key Checks |
| --- | --- | --- | --- |
| **SSH Hardening** | `ECC 2-2-3`, `2-3-3`, `2-5-3` | Identity & Access / Network / System Protection | Root login disabled, key-only auth, Protocol 2 & `MaxAuthTries <= 4`, idle timeout |
| **TLS & Cryptography** | `ECC 2-7-1`, `2-7-2` | Cryptography | Minimum TLS 1.2/1.3, deprecated SSL/TLS disabled, approved strong ciphers, HSTS `>= 1 year` |
| **Web Security Headers** | `ECC 2-13-1`, `2-13-2` | Web Application Security | Strict CSP, `X-Frame-Options`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `server_tokens: false` |
| **Password & IAM Policy** | `ECC 2-2-1`, `2-2-2` | Identity & Access Management | Minimum length `>= 12` & complexity, MFA enforced, account lockout `<= 5` |
| **Logging & Monitoring** | `ECC 2-11-1`, `2-11-2` | Event Logs & Monitoring Management | Audit logging enabled, centralized SIEM forwarding, `>= 365` days retention, NTP synchronization |

## Installation

```bash
git clone https://github.com/hatim-2007/nca-ecc-auditor.git
cd nca-ecc-auditor
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Usage

Audit a YAML or JSON configuration file and export HTML, Markdown, and JSON compliance reports:

```bash
nca-audit check examples/baseline_noncompliant.yaml --format all --output-dir ./reports
```

Enforce a compliance threshold in CI/CD pipelines (returns exit code `1` if below `--min-compliance`):

```bash
nca-audit check examples/hardened_compliant.json --min-compliance 95
```

## Example Configurations

Safe synthetic configurations are provided in `examples/`:
- `examples/baseline_noncompliant.yaml` — Sample legacy configuration with multiple NCA ECC gaps.
- `examples/hardened_compliant.json` — Sample hardened configuration achieving `100% COMPLIANT`.

## Running Tests

```bash
pytest -v
```

## Security Policy

See [SECURITY.md](SECURITY.md) for safe YAML parsing guarantees and vulnerability disclosure instructions.

## License

MIT License — see [LICENSE](LICENSE).
