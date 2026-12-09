"""Public analysis entry point."""
from __future__ import annotations

from functools import lru_cache
import re
import time
import uuid

from .config import AnalyzerConfig, default_config
from .heuristics import _brand_match, _popular_domain_typo, evaluate_heuristics
from .matching import domain_set, host_is_blocked, host_is_trusted, is_popular_root
from .models import AnalysisResult, TriggeredRule
from .scoring import calculate_score, classify
from .url_parser import UrlParseError, parse_url, registrable_domain, unicode_host

_RISK = {"SAFE": "Низкий риск", "SUSPICIOUS": "Средний риск", "PHISHING": "Высокий риск"}


def analyze_url(url: str, config: AnalyzerConfig | None = None) -> AnalysisResult:
    started = time.perf_counter()
    config = config or default_config()
    normalized, components = parse_url(url, config.max_input_length)
    threat_hit = _threat_match(url, normalized, components, config)
    if threat_hit:
        return _threat_result(url, normalized, components, config, started, threat_hit)
    if config.engine == "fraudurl":
        return _analyze_with_fraudurl(url, normalized, components, config, started)

    rules = evaluate_heuristics(url.strip(), normalized, components, config)
    score = calculate_score([rule.contribution for rule in rules], config)
    verdict, risk = classify(score, config)
    warnings: list[str] = []
    if components.scheme not in config.allowed_schemes:
        warnings.append("Схема не разрешена политикой анализа")
    if len(normalized) > config.max_url_length:
        warnings.append("URL превышает рекомендуемую длину")
    return _result(
        url, normalized, components, config, started,
        verdict=verdict, score=score, risk=risk, rules=tuple(rules), warnings=tuple(warnings),
    )


def _result(url, normalized, components, config, started, *, verdict, score, risk, rules,
            warnings=(), engine="local", probability=None) -> AnalysisResult:
    duration_ms = round((time.perf_counter() - started) * 1000, 3)
    result_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{config.analyzer_version}:{normalized}"))
    return AnalysisResult(
        original_url=url,
        normalized_url=normalized,
        verdict=verdict,
        score=score,
        risk_level=risk,
        triggered_rules=rules,
        warnings=warnings,
        components=components,
        duration_ms=duration_ms,
        analyzer_version=config.analyzer_version,
        result_id=result_id,
        engine=engine,
        probability=probability,
    )


def _analyze_with_fraudurl(url, normalized, components, config, started) -> AnalysisResult:
    policy = _policy_verdict(components.host, config)
    if policy:
        # The user's own lists decide; the model is not needed (and would
        # reject single-label hosts such as ``localhost``).
        blocked = policy == "FRAUD"
        verdict = "PHISHING" if blocked else "SAFE"
        reason = (
            "Хост находится в локальном списке блокировки."
            if blocked
            else "Хост находится в локальном доверенном списке."
        )
        return _result(
            url, normalized, components, config, started,
            verdict=verdict, score=100 if blocked else 0, risk=_RISK[verdict],
            rules=(TriggeredRule("local_policy", "Локальная политика", reason, 0,
                                 "high" if blocked else "info"),),
            engine="local-policy", probability=1.0 if blocked else 0.0,
        )

    from app.infrastructure.fraudurl_adapter import analyze_offline

    raw = analyze_offline(url)
    if raw.get("error"):
        raise UrlParseError(raw["error"])

    model_verdict = raw["fraud_verdict"]
    probability = float(raw["fraud_probability"])
    reasons = [
        reason
        for reason in raw.get("top_reasons", "").split("; ")
        if reason and "(raises risk)" in reason
    ]
    local_reason = _lookalike_reason(components, config) or (
        _user_content_reason(components, config) if model_verdict == "LEGITIMATE" else None
    )
    engine = "fraudurl"

    if local_reason:
        engine = "fraudurl+local-policy"
        if model_verdict == "LEGITIMATE":
            model_verdict = "REVIEW"
        probability = max(probability, 0.5)
        reasons.insert(0, local_reason)
    elif (
        config.popular_root_is_safe
        and model_verdict != "LEGITIMATE"
        and is_popular_root(components, config.popular_domains)
    ):
        engine = "fraudurl+local-policy"
        local_reason = (
            "Это главная страница популярного домена (список Tranco): "
            f"оценка модели {probability:.0%} понижена."
        )
        if model_verdict == "FRAUD":
            model_verdict, probability = "REVIEW", min(probability, 0.5)
            reasons.insert(0, local_reason)
        else:
            model_verdict, probability = "LEGITIMATE", min(probability, 0.1)
            reasons = [local_reason]

    verdict = {"LEGITIMATE": "SAFE", "REVIEW": "SUSPICIOUS", "FRAUD": "PHISHING"}.get(
        model_verdict, "SUSPICIOUS"
    )
    severity = {"SAFE": "info", "SUSPICIOUS": "medium", "PHISHING": "high"}[verdict]
    rules = tuple(
        TriggeredRule(
            rule_id="local_domain_policy" if reason == local_reason else f"fraudurl_reason_{index}",
            title="Локальная проверка" if reason == local_reason else "FraudURL",
            explanation=reason,
            contribution=0,
            severity=severity,
        )
        for index, reason in enumerate(reasons, start=1)
    )
    warnings = ("URL требует ручной проверки.",) if model_verdict == "REVIEW" else ()
    return _result(
        url, normalized, components, config, started,
        verdict=verdict, score=round(probability * 100), risk=_RISK[verdict], rules=rules,
        warnings=warnings, engine=engine, probability=probability,
    )


def _lookalike_reason(components, config: AnalyzerConfig) -> str | None:
    """Explain why a domain imitates a brand or a popular site, if it does."""
    if components.has_ip_host:
        return None
    domain = unicode_host(components.domain)
    registered = f"{components.domain}{components.tld}"
    # A domain that is popular in its own right (wire.com, inter.it) is not a typo.
    if domain.isascii() and registered in domain_set(config.popular_domains):
        return None
    brand = _brand_match(domain, config.brands)
    name = brand or _popular_domain_typo(domain, config.popular_domains)
    if not name:
        return None
    source = "бренд" if brand else "популярный сайт"
    return f"Домен похож на {source} {name}, но не является его официальным доменом."


def _user_content_reason(components, config: AnalyzerConfig) -> str | None:
    """A trusted platform does not vouch for the pages its users publish."""
    if components.host not in config.user_content_hosts:
        return None
    words = set(re.split(r"[^a-z0-9]+", f"{components.path} {components.query}".lower()))
    found = sorted(words & (set(config.brands) | set(config.suspicious_terms)))
    if not found:
        return None
    return (
        f"Пользовательская страница на {components.host} содержит слова: "
        f"{', '.join(found[:4])}."
    )


def _threat_result(url, normalized, components, config, started, match: str) -> AnalysisResult:
    rule = TriggeredRule(
        rule_id="local_threat_feed",
        title="Локальная база угроз",
        explanation=f"URL найден в локальном threat feed ({match}).",
        contribution=100,
        severity="high",
    )
    return _result(
        url, normalized, components, config, started,
        verdict="PHISHING", score=100, risk=_RISK["PHISHING"], rules=(rule,),
        engine="local-threat-feed", probability=1.0,
    )


@lru_cache(maxsize=4)
def _threat_sets(
    blocked_hosts: tuple[str, ...], blocked_urls: tuple[str, ...]
) -> tuple[frozenset[str], frozenset[str]]:
    return frozenset(blocked_hosts), frozenset(url.rstrip("/") for url in blocked_urls)


def _url_forms(url: str, normalized: str) -> set[str]:
    """Spellings of one address under which a feed may have recorded it."""
    original = url.strip()
    if "://" not in original:
        original = f"https://{original}"
    forms: set[str] = set()
    for value in (normalized.lower(), original.lower()):
        forms.add(value.rstrip("/"))
        forms.add(value.split("#", 1)[0].rstrip("/"))
    return forms


def _threat_match(url: str, normalized: str, components, config: AnalyzerConfig) -> str | None:
    hosts, urls = _threat_sets(config.blocked_hosts, config.blocked_urls)
    if not urls.isdisjoint(_url_forms(url, normalized)):
        return "URL"
    host = components.host.lower().rstrip(".")
    if host not in hosts or host_is_trusted(host, config.trusted_domains):
        return None
    # With private suffixes, name.vercel.app is judged on its own and does not
    # inherit the popularity of the hosting platform.
    registered = registrable_domain(host)
    if registered in domain_set(config.popular_domains) or registered in domain_set(config.trusted_domains):
        return None
    return "host"


def _policy_verdict(host: str, config: AnalyzerConfig) -> str | None:
    if host_is_blocked(host, config.blocked_domains):
        return "FRAUD"
    if host_is_trusted(host, config.trusted_domains):
        return "LEGITIMATE"
    return None


__all__ = ["analyze_url", "AnalyzerConfig", "UrlParseError"]
