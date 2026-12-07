"""Configuration loader and NCA ECC compliance audit runner."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from .controls import evaluate_all_controls
from .models import ComplianceReport


def load_config_file(config_path: str | Path) -> dict[str, Any]:
    """Load a JSON or YAML configuration file safely."""
    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    raw_text = path.read_text(encoding="utf-8")
    ext = path.suffix.lower()
    if ext == ".json":
        parsed = json.loads(raw_text)
    elif ext in {".yaml", ".yml"}:
        parsed = yaml.safe_load(raw_text)
    else:
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError:
            parsed = yaml.safe_load(raw_text)

    if not isinstance(parsed, dict):
        raise ValueError(f"Configuration root must be a mapping/object: {config_path}")
    return parsed


def audit_config(config_path: str | Path) -> ComplianceReport:
    """Audit a single JSON or YAML configuration file against NCA ECC controls."""
    config = load_config_file(config_path)
    system_name = str(config.get("system_name") or Path(config_path).stem)
    results = evaluate_all_controls(config)
    return ComplianceReport(
        target=str(config_path),
        system_name=system_name,
        results=results,
    )
