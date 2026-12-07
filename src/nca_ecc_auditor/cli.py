"""Command-line interface for NCA-ECC-Auditor."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .auditor import audit_config
from .reporters import format_html, format_json, format_markdown


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nca-audit",
        description="GRC & Hardening CLI auditor mapping system/web configs to Saudi NCA ECC controls.",
    )
    parser.add_argument("--version", action="version", version=f"nca-ecc-auditor {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_cmd = subparsers.add_parser("check", help="Audit a JSON or YAML configuration file.")
    check_cmd.add_argument("config", help="Path to JSON or YAML system/web configuration file.")
    check_cmd.add_argument(
        "--format",
        choices=["all", "html", "md", "json"],
        default="all",
        help="Report format(s) to generate (default: all).",
    )
    check_cmd.add_argument(
        "--output-dir",
        default=None,
        help="Directory to write compliance reports (nca_ecc_report.{html,md,json}).",
    )
    check_cmd.add_argument(
        "--min-compliance",
        type=float,
        default=None,
        help="Return exit code 1 if overall compliance percentage is below this threshold (0-100).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "check":
        try:
            report = audit_config(args.config)
        except (FileNotFoundError, ValueError) as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 2

        if args.output_dir:
            out_dir = Path(args.output_dir)
            out_dir.mkdir(parents=True, exist_ok=True)
            if args.format in {"all", "html"}:
                (out_dir / "nca_ecc_report.html").write_text(
                    format_html(report), encoding="utf-8"
                )
            if args.format in {"all", "md"}:
                (out_dir / "nca_ecc_report.md").write_text(
                    format_markdown(report), encoding="utf-8"
                )
            if args.format in {"all", "json"}:
                (out_dir / "nca_ecc_report.json").write_text(
                    format_json(report), encoding="utf-8"
                )
            print(
                f"NCA-ECC-Auditor complete ({report.system_name}): "
                f"{report.compliance_percentage}% ({report.compliance_grade}) across "
                f"{report.applicable_count} controls. Reports written to {out_dir}"
            )
        else:
            if args.format == "json":
                print(format_json(report))
            elif args.format == "html":
                print(format_html(report))
            else:
                print(format_markdown(report))

        if args.min_compliance is not None and report.compliance_percentage < args.min_compliance:
            return 1
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
