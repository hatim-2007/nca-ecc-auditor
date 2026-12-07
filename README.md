# NCA-ECC-Auditor

[![CI](https://github.com/hatim-2007/nca-ecc-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/hatim-2007/nca-ecc-auditor/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**NCA-ECC-Auditor** is a Python GRC & configuration hardening CLI tool that evaluates system and web configuration files (**SSH**, **TLS**, **HTTP Security Headers**, **Password Policy**, and **Security Logging** in **JSON & YAML**) against the **Saudi National Cybersecurity Authority Essential Cybersecurity Controls (NCA ECC)** and generates interactive **HTML**, **Markdown**, and **JSON** compliance reports.

---

## Architecture

```mermaid
flowchart LR
    Cfg["System & Web Configs\n(JSON / YAML)"] --> Load["Safe Config Loader\n(json + yaml.safe_load)"]
    Load --> Eval["Hardening Evaluator\nSSH | TLS | Headers | IAM | Logging"]
    Eval --> Map["Saudi NCA ECC Mapper &\nDomain Compliance Scoring (%)"]
    Map --> HTML["Interactive HTML\nCompliance Dashboard"]
    Map --> MD["Markdown Gap &\nRemediation Report"]
    Map --> JSON["Structured JSON\n(CI/CD Policy Gate)"]
```

---

## Audited NCA ECC Domains & Controls

| Configuration Area | NCA ECC Reference | Domain | Key Checks |
| :--- | :--- | :--- | :--- |
| **SSH Hardening** | `ECC 2-2-3`, `2-3-3`, `2-5-3` | Identity & Access / Network / System Protection | Root login disabled, key-only auth, Protocol 2 & `MaxAuthTries <= 4`, idle timeout |
| **TLS & Cryptography** | `ECC 2-7-1`, `2-7-2` | Cryptography | Minimum TLS 1.2/1.3, deprecated SSL/TLS disabled, approved strong ciphers, HSTS `>= 1 year` |
| **Web Security Headers** | `ECC 2-13-1`, `2-13-2` | Web Application Security | Strict CSP, `X-Frame-Options`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `server_tokens: false` |
| **Password & IAM Policy** | `ECC 2-2-1`, `2-2-2` | Identity & Access Management | Minimum length `>= 12` & complexity, MFA enforced, account lockout `<= 5` |
| **Logging & Monitoring** | `ECC 2-11-1`, `2-11-2` | Event Logs & Monitoring Management | Audit logging enabled, centralized SIEM forwarding, `>= 365` days retention, NTP synchronization |

---

## Quick Start

```bash
git clone https://github.com/hatim-2007/nca-ecc-auditor.git
cd nca-ecc-auditor
python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e .

# Audit a YAML baseline and export HTML, Markdown, and JSON compliance reports
nca-audit check examples/baseline_noncompliant.yaml --format all --output-dir ./reports/noncompliant

# Enforce a compliance policy gate in CI/CD (exits with code 1 if below threshold)
nca-audit check examples/hardened_compliant.json --min-compliance 100 --format all --output-dir ./reports/compliant
```

### Sample CLI Output (`examples/`)

```text
$ nca-audit check examples/baseline_noncompliant.yaml --format all --output-dir ./reports/noncompliant
NCA-ECC-Auditor complete (legacy-web-portal-01): 9.4% (NON-COMPLIANT) across 16 controls. Reports written to reports/noncompliant

$ nca-audit check examples/hardened_compliant.json --min-compliance 100 --format all --output-dir ./reports/compliant
NCA-ECC-Auditor complete (hardened-gov-portal-01): 100.0% (COMPLIANT) across 16 controls. Reports written to reports/compliant
```

Generated artifacts:
- `nca_ecc_report.html` — Interactive GRC dashboard with domain progress bars, status/domain filters, and XSS-safe rendering
- `nca_ecc_report.md` — Executive compliance table, gap analysis, and prioritized remediation steps
- `nca_ecc_report.json` — Machine-readable compliance JSON for automated governance workflows

---

## Example Configurations

Safe synthetic configurations are provided in `examples/`:
- `examples/baseline_noncompliant.yaml` — Sample legacy configuration demonstrating NCA ECC compliance gaps (`9.4%`).
- `examples/hardened_compliant.json` — Sample hardened configuration achieving `100.0% COMPLIANT`.

---

## Testing

```bash
pip install -e ".[dev]"
pytest -v
```

## Security & License

See [SECURITY.md](SECURITY.md) for safe YAML parsing guarantees and vulnerability disclosure instructions. Released under the [MIT License](LICENSE).
