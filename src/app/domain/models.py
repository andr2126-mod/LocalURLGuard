"""Typed models returned by URL analysis."""
from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Any

@dataclass(frozen=True)
class UrlComponents:
    scheme: str = ""
    host: str = ""
    domain: str = ""
    subdomain: str = ""
    tld: str = ""
    port: int | None = None
    path: str = ""
    query: str = ""
    fragment: str = ""
    username: str = ""
    has_ip_host: bool = False

@dataclass(frozen=True)
class TriggeredRule:
    rule_id: str
    title: str
    explanation: str
    contribution: int
    severity: str

@dataclass(frozen=True)
class AnalysisResult:
    original_url: str
    normalized_url: str
    verdict: str
    score: int
    risk_level: str
    triggered_rules: tuple[TriggeredRule, ...]
    warnings: tuple[str, ...]
    components: UrlComponents
    duration_ms: float
    analyzer_version: str
    result_id: str
    engine: str = "local"
    probability: float | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["triggered_rules"] = [asdict(rule) for rule in self.triggered_rules]
        data["components"] = asdict(self.components)
        return data
