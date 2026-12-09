"""Score normalization and verdict mapping."""
from .config import AnalyzerConfig

def calculate_score(contributions: list[int], config: AnalyzerConfig) -> int:
    """Normalize configured weights while retaining strong-signal impact.

    The factor keeps a small number of strong signals visible instead of allowing
    the full catalogue of disabled or unrelated rules to dilute the score.
    """
    total = sum(max(0, value) for value in contributions)
    return min(100, round(total * 2))

def classify(score: int, config: AnalyzerConfig) -> tuple[str, str]:
    if score <= config.safe_threshold:
        return "SAFE", "Низкий риск"
    if score <= config.suspicious_threshold:
        return "SUSPICIOUS", "Средний риск"
    return "PHISHING", "Высокий риск"
