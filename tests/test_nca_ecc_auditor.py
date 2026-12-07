"""Unit and integration tests for NCA-ECC-Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from nca_ecc_auditor.auditor import audit_config
from nca_ecc_auditor.cli import main
from nca_ecc_auditor.models import ControlStatus
from nca_ecc_auditor.reporters import format_html, format_json, format_markdown

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


def test_hardened_json_achieves_100_percent_compliance() -> None:
    report = audit_config(EXAMPLES_DIR / "hardened_compliant.json")
    assert report.system_name == "hardened-gov-portal-01"
    assert report.applicable_count == 16
    assert report.compliance_percentage == 100.0
    assert report.compliance_grade == "COMPLIANT"
    assert report.status_counts()["FAIL"] == 0
    assert report.status_counts()["PARTIAL"] == 0


def test_noncompliant_yaml_identifies_all_major_gaps() -> None:
    report = audit_config(EXAMPLES_DIR / "baseline_noncompliant.yaml")
    assert report.system_name == "legacy-web-portal-01"
    assert report.compliance_percentage < 30.0
    assert report.compliance_grade == "NON-COMPLIANT"

    failed_ids = {r.control_id for r in report.results if r.status == ControlStatus.FAIL}
    assert "ECC-SSH-01" in failed_ids
    assert "ECC-TLS-01" in failed_ids
    assert "ECC-TLS-03" in failed_ids
    assert "ECC-WEB-01" in failed_ids
    assert "ECC-IAM-02" in failed_ids
    assert "ECC-LOG-02" in failed_ids


def test_partial_config_marks_missing_sections_not_applicable(tmp_path: Path) -> None:
    cfg = tmp_path / "ssh_only.yaml"
    cfg.write_text(
        "system_name: bastion-01\n"
        "ssh:\n"
        "  permit_root_login: false\n"
        "  password_authentication: false\n"
        "  protocol: 2\n"
        "  max_auth_tries: 3\n"
        "  client_alive_interval: 300\n",
        encoding="utf-8",
    )
    report = audit_config(cfg)
    assert report.applicable_count == 4
    assert report.compliance_percentage == 100.0
    assert report.status_counts()["N/A"] == 4


def test_html_report_escapes_untrusted_system_name(tmp_path: Path) -> None:
    cfg = tmp_path / "xss.json"
    cfg.write_text(
        json.dumps(
            {
                "system_name": "<script>alert('xss')</script>",
                "headers": {"content_security_policy": ""},
            }
        ),
        encoding="utf-8",
    )
    report = audit_config(cfg)
    html_out = format_html(report)
    assert "<script>alert('xss')</script>" not in html_out
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in html_out


def test_cli_generates_html_markdown_and_json_reports(tmp_path: Path) -> None:
    out_dir = tmp_path / "nca_reports"
    code = main(
        [
            "check",
            str(EXAMPLES_DIR / "baseline_noncompliant.yaml"),
            "--format",
            "all",
            "--output-dir",
            str(out_dir),
        ]
    )
    assert code == 0

    html_file = out_dir / "nca_ecc_report.html"
    md_file = out_dir / "nca_ecc_report.md"
    json_file = out_dir / "nca_ecc_report.json"
    assert html_file.exists()
    assert md_file.exists()
    assert json_file.exists()

    parsed = json.loads(json_file.read_text(encoding="utf-8"))
    assert parsed["framework"] == "Saudi NCA Essential Cybersecurity Controls (ECC)"
    assert "Identified Gaps" in md_file.read_text(encoding="utf-8")


def test_cli_min_compliance_gate_and_missing_file() -> None:
    assert (
        main(
            [
                "check",
                str(EXAMPLES_DIR / "baseline_noncompliant.yaml"),
                "--min-compliance",
                "80",
            ]
        )
        == 1
    )
    assert (
        main(
            [
                "check",
                str(EXAMPLES_DIR / "hardened_compliant.json"),
                "--min-compliance",
                "95",
            ]
        )
        == 0
    )
    assert main(["check", str(EXAMPLES_DIR / "does_not_exist.yaml")]) == 2
