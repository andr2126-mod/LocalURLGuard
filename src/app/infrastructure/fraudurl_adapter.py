"""Adapter for the offline FraudURL model.

FraudURL exposes its most useful single-URL operation through its CLI module.
This adapter keeps that dependency behind a small application-level contract
and never enables the optional DNS/RDAP enrichment.
"""
from __future__ import annotations

from threading import Lock
from typing import Any

_INITIALIZE_LOCK = Lock()
_INITIALIZED = False


class FraudUrlUnavailable(RuntimeError):
    """Raised when the optional FraudURL engine is not installed."""


def _engine() -> Any:
    global _INITIALIZED
    try:
        from fraudurl import cli
    except ImportError as exc:
        raise FraudUrlUnavailable(
            "FraudURL не установлен. Выполните: python -m pip install -r requirements.txt"
        ) from exc

    if not _INITIALIZED:
        with _INITIALIZE_LOCK:
            if not _INITIALIZED:
                # False explicitly disables DNS/RDAP lookups.
                cli._init_worker(False, None, None)
                _INITIALIZED = True
    return cli


def analyze_offline(url: str) -> dict[str, Any]:
    """Analyze one URL with FraudURL's offline model and return a plain dict."""
    cli = _engine()
    result = cli.score_rows([url])[0]
    parsed = cli.ParsedURL(str(url)) if url and not result.get("error") else None
    if parsed is not None:
        result["registrable_domain"] = parsed.reg
        result["host"] = parsed.host
        result["scheme"] = parsed.scheme
    result["analysis_mode"] = "fraudurl-offline"
    return result
