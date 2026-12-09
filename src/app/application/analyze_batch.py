"""Batch analysis service with per-row error isolation."""
from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
import csv

from app.domain.analyzer import analyze_url
from app.domain.config import AnalyzerConfig, default_config
from app.domain.models import AnalysisResult

@dataclass(frozen=True)
class BatchItem:
    line_number: int
    url: str
    result: AnalysisResult | None = None
    error: str = ""

def read_input_file(path: str | Path, config: AnalyzerConfig) -> list[str]:
    file_path = Path(path)
    if file_path.stat().st_size > config.max_batch_file_size:
        raise ValueError(f"Файл превышает лимит {config.max_batch_file_size} байт")
    if file_path.suffix.lower() == ".csv":
        with file_path.open("r", encoding="utf-8-sig", newline="") as stream:
            rows = csv.DictReader(stream)
            if not rows.fieldnames or "url" not in [name.lower() for name in rows.fieldnames]:
                raise ValueError("CSV должен содержать колонку url")
            name = next(name for name in rows.fieldnames if name.lower() == "url")
            return [row.get(name, "") for row in rows]
    return [line.strip() for line in file_path.read_text(encoding="utf-8-sig").splitlines() if line.strip()]

def analyze_batch(urls: Iterable[str], config: AnalyzerConfig | None = None, on_progress: Callable[[int, int], None] | None = None, is_cancelled: Callable[[], bool] | None = None) -> list[BatchItem]:
    config = config or default_config()
    values = list(urls)
    items: list[BatchItem] = []
    total = len(values)
    for index, url in enumerate(values, start=1):
        if is_cancelled and is_cancelled():
            break
        try:
            item = BatchItem(index, url, analyze_url(url, config))
        except Exception as exc:  # isolated input errors are part of the report
            item = BatchItem(index, url, None, str(exc))
        items.append(item)
        if on_progress:
            on_progress(index, total)
    return items
