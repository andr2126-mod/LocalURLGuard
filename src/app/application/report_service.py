"""Report serialization in JSON, CSV and CEF."""
from __future__ import annotations

import csv
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from app.domain.config import AnalyzerConfig
from app.domain.models import AnalysisResult
from .analyze_batch import BatchItem

def _row(item: BatchItem) -> dict[str, Any]:
    if item.result:
        result = item.result
        return {
            "url": result.original_url, "normalized_url": result.normalized_url, "verdict": result.verdict,
            "score": result.score, "risk_level": result.risk_level,
            "probability": result.probability if result.probability is not None else "",
            "engine": result.engine,
            "triggered_rules": "; ".join(rule.title for rule in result.triggered_rules),
            "warnings": "; ".join(result.warnings), "analyzed_at": datetime.now(timezone.utc).isoformat(),
            "duration_ms": result.duration_ms,
        }
    return {"url": item.url, "normalized_url": "", "verdict": "ERROR", "score": "", "risk_level": "",
            "probability": "", "engine": "",
            "triggered_rules": "", "warnings": item.error, "analyzed_at": datetime.now(timezone.utc).isoformat(), "duration_ms": ""}

def write_json(items: list[BatchItem], path: str | Path, config: AnalyzerConfig) -> None:
    rows = [_row(item) for item in items]
    payload = {"metadata": {"app_name": config.app_name, "analyzer_version": config.analyzer_version,
        "generated_at": datetime.now(timezone.utc).isoformat(), "thresholds": {"safe": config.safe_threshold, "suspicious": config.suspicious_threshold}},
        "results": [item.result.to_dict() if item.result else {"original_url": item.url, "error": item.error} for item in items],
        "statistics": {"total": len(items), "errors": sum(item.result is None for item in items),
                        "verdicts": {value: sum(item.result is not None and item.result.verdict == value for item in items) for value in ("SAFE", "SUSPICIOUS", "PHISHING")}}}
    Path(path).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

def _safe_cell(value: Any) -> Any:
    """Stop spreadsheets from running input text as a formula."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value

def write_csv(items: list[BatchItem], path: str | Path, config: AnalyzerConfig | None = None) -> None:
    rows = [{key: _safe_cell(value) for key, value in _row(item).items()} for item in items]
    with Path(path).open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=["url", "normalized_url", "verdict", "score", "probability", "risk_level", "engine", "triggered_rules", "warnings", "analyzed_at", "duration_ms"])
        writer.writeheader()
        writer.writerows(rows)

def _cef_escape(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace("=", "\\=").replace("|", "\\|").replace("\n", "\\n").replace("\r", "\\r")

def write_cef(items: list[BatchItem], path: str | Path, config: AnalyzerConfig) -> None:
    lines = []
    for item in items:
        row = _row(item)
        severity = round((row.get("score") or 0) / 10)  # CEF severity is 0-10
        extension = " ".join(f"{key}={_cef_escape(value)}" for key, value in row.items())
        lines.append(f"CEF:0|{_cef_escape(config.app_name)}|LocalUrlGuard|{config.analyzer_version}|{row['verdict']}|URL analysis|{severity}|{extension}")
    Path(path).write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")

def write_report(items: list[BatchItem], path: str | Path, fmt: str, config: AnalyzerConfig) -> None:
    if fmt == "json": write_json(items, path, config)
    elif fmt == "csv": write_csv(items, path, config)
    elif fmt == "cef": write_cef(items, path, config)
    else: raise ValueError(f"Неподдерживаемый формат: {fmt}")
