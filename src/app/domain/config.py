"""Configuration loading and validation for the analyzer."""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
import json
from pathlib import Path
try:
    import tomllib
except ImportError:  # Python 3.10 compatibility
    import tomli as tomllib
from typing import Any

_PACKAGE_CONFIG_PATH = Path(__file__).resolve().parents[1] / "resources" / "default_config.toml"
_SOURCE_CONFIG_PATH = Path(__file__).resolve().parents[2] / "resources" / "default_config.toml"
DEFAULT_CONFIG_PATH = _PACKAGE_CONFIG_PATH if _PACKAGE_CONFIG_PATH.exists() else _SOURCE_CONFIG_PATH

@dataclass(frozen=True)
class AnalyzerConfig:
    app_name: str = "Local URL Guard"
    analyzer_version: str = "1.0.0"
    engine: str = "local"
    safe_threshold: int = 29
    suspicious_threshold: int = 69
    max_url_length: int = 2048
    max_batch_file_size: int = 20 * 1024 * 1024
    max_input_length: int = 8192
    suspicious_tlds: tuple[str, ...] = (".zip", ".mov", ".top", ".xyz", ".click", ".shop", ".live", ".gq", ".tk")
    allowed_schemes: tuple[str, ...] = ("http", "https")
    shortener_domains: tuple[str, ...] = ("bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly", "cutt.ly")
    suspicious_terms: tuple[str, ...] = ("login", "verify", "account", "secure", "update", "password", "wallet", "signin", "confirm", "bank", "invoice", "unlock")
    brands: tuple[str, ...] = ("google", "microsoft", "apple", "paypal", "amazon", "facebook", "instagram", "netflix", "docusign", "dropbox", "adobe", "linkedin", "twitter", "twitch", "github", "gitlab", "slack", "zoom", "steam", "spotify", "airbnb", "uber", "wise", "stripe", "shopify", "telegram", "whatsapp", "discord", "roblox", "ebay", "walmart", "samsung", "oracle", "intel", "nvidia", "protonmail", "okta", "coinbase", "binance", "revolut", "vk", "yandex", "tiktok", "aliexpress", "booking", "fedex", "dhl", "sberbank")
    user_content_hosts: tuple[str, ...] = (
        "sites.google.com", "docs.google.com", "drive.google.com", "storage.googleapis.com",
        "forms.gle", "forms.office.com", "raw.githubusercontent.com",
    )
    blocked_domains: tuple[str, ...] = ()
    blocked_hosts: tuple[str, ...] = ()
    blocked_urls: tuple[str, ...] = ()
    popular_domains: tuple[str, ...] = ()
    trusted_domains: tuple[str, ...] = (
        "example.com", "localhost", "google.com", "accounts.google.com", "login.google.com",
        "microsoft.com", "login.microsoftonline.com", "live.com", "account.live.com",
        "apple.com", "appleid.apple.com", "paypal.com", "amazon.com", "facebook.com",
        "instagram.com", "linkedin.com", "github.com", "githubusercontent.com",
    )
    weights: dict[str, int] = field(default_factory=lambda: {
        "ip_host": 30, "suspicious_tld": 18, "typosquatting": 35, "long_url": 12,
        "many_subdomains": 12, "at_symbol": 25, "punycode": 18, "suspicious_terms": 16,
        "entropy": 14, "many_separators": 10, "brand_mismatch": 25, "suspicious_port": 14,
        "many_parameters": 10, "double_encoding": 18, "unusual_scheme": 35, "shortener": 10,
        "homoglyph": 25, "hidden_host": 30, "deep_path": 8,
        "redirect_parameter": 12, "credential_path": 18, "numeric_ratio": 10,
        "repeated_characters": 8, "local_blocklist": 60,
    })
    enabled_rules: tuple[str, ...] = ()
    popular_root_is_safe: bool = True

    def validate(self) -> list[str]:
        errors: list[str] = []
        if not 0 <= self.safe_threshold < self.suspicious_threshold <= 100:
            errors.append("Пороги должны удовлетворять 0 <= SAFE < SUSPICIOUS <= 100")
        if self.max_url_length < 64 or self.max_input_length < self.max_url_length:
            errors.append("Ограничения длины URL заданы некорректно")
        if self.max_batch_file_size <= 0:
            errors.append("Размер пакетного файла должен быть положительным")
        if self.engine not in {"local", "fraudurl"}:
            errors.append("Движок должен быть local или fraudurl")
        if any(value < 0 for value in self.weights.values()):
            errors.append("Вес эвристики не может быть отрицательным")
        return errors

    @classmethod
    def from_mapping(cls, data: dict[str, Any]) -> "AnalyzerConfig":
        scoring = data.get("scoring", {})
        limits = data.get("limits", {})
        lists = data.get("lists", {})
        defaults = cls()
        config = cls(
            app_name=str(data.get("app_name", defaults.app_name)),
            analyzer_version=str(data.get("analyzer_version", defaults.analyzer_version)),
            engine=str(data.get("engine", defaults.engine)).lower(),
            safe_threshold=int(scoring.get("safe_threshold", defaults.safe_threshold)),
            suspicious_threshold=int(scoring.get("suspicious_threshold", defaults.suspicious_threshold)),
            max_url_length=int(limits.get("max_url_length", defaults.max_url_length)),
            max_batch_file_size=int(limits.get("max_batch_file_size", defaults.max_batch_file_size)),
            max_input_length=int(limits.get("max_input_length", defaults.max_input_length)),
            suspicious_tlds=tuple(lists.get("suspicious_tlds", defaults.suspicious_tlds)),
            allowed_schemes=tuple(lists.get("allowed_schemes", defaults.allowed_schemes)),
            shortener_domains=tuple(lists.get("shortener_domains", defaults.shortener_domains)),
            suspicious_terms=tuple(lists.get("suspicious_terms", defaults.suspicious_terms)),
            brands=tuple(lists.get("brands", defaults.brands)),
            user_content_hosts=tuple(lists.get("user_content_hosts", defaults.user_content_hosts)),
            blocked_domains=tuple(lists.get("blocked_domains", defaults.blocked_domains)),
            blocked_hosts=tuple(lists.get("blocked_hosts", defaults.blocked_hosts)),
            blocked_urls=tuple(lists.get("blocked_urls", defaults.blocked_urls)),
            popular_domains=tuple(lists.get("popular_domains", defaults.popular_domains)),
            trusted_domains=tuple(lists.get("trusted_domains", defaults.trusted_domains)),
            weights={**defaults.weights, **dict(data.get("weights", {}))},
            enabled_rules=tuple(data.get("enabled_rules", defaults.enabled_rules)),
            popular_root_is_safe=bool(data.get("popular_root_is_safe", defaults.popular_root_is_safe)),
        )
        errors = config.validate()
        if errors:
            raise ValueError("; ".join(errors))
        return config

def _read_toml(path: Path) -> dict[str, Any]:
    with path.open("rb") as stream:
        return tomllib.load(stream)

def _merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Overlay user settings on the defaults; tables merge, lists are replaced."""
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge(merged[key], value)
        else:
            merged[key] = value
    return merged

@lru_cache(maxsize=1)
def default_config() -> AnalyzerConfig:
    """The shipped configuration with local databases, loaded once."""
    return load_config()

def load_config(path: str | Path | None = None) -> AnalyzerConfig:
    data = _read_toml(DEFAULT_CONFIG_PATH) if DEFAULT_CONFIG_PATH.exists() else {}
    path = Path(path) if path else DEFAULT_CONFIG_PATH
    if path != DEFAULT_CONFIG_PATH:
        if not path.is_file():
            raise FileNotFoundError(f"Файл конфигурации не найден: {path}")
        data = _merge(data, _read_toml(path))
    config = AnalyzerConfig.from_mapping(data)
    # A local brands.json next to a custom TOML or in ./config extends the
    # built-in list without any code changes or network access.
    candidates = []
    if path and path != DEFAULT_CONFIG_PATH:
        candidates.append(path.parent / "brands.json")
    candidates.append(Path.cwd() / "config" / "brands.json")
    for dictionary in candidates:
        additions = load_json_dictionary(dictionary, "brands")
        if additions:
            config = AnalyzerConfig(**{**config.__dict__, "brands": tuple(dict.fromkeys((*config.brands, *additions)))})
            break
    popular_candidates = []
    if path and path != DEFAULT_CONFIG_PATH:
        popular_candidates.append(path.parent / "popular_domains.json")
    popular_candidates.append(Path(__file__).resolve().parents[1] / "resources" / "popular_domains.json")
    for dictionary in popular_candidates:
        additions = load_json_dictionary(dictionary, "domains")
        if additions:
            config = AnalyzerConfig(**{**config.__dict__, "popular_domains": additions})
            break
    threat_feed = Path(__file__).resolve().parents[1] / "resources" / "threat_feeds.json"
    if threat_feed.exists():
        hosts = load_json_dictionary(threat_feed, "hosts")
        urls = load_json_dictionary(threat_feed, "urls")
        config = AnalyzerConfig(
            **{
                **config.__dict__,
                "blocked_hosts": tuple(dict.fromkeys((*config.blocked_hosts, *hosts))),
                "blocked_urls": tuple(dict.fromkeys((*config.blocked_urls, *urls))),
            }
        )
    return config

def load_json_dictionary(path: str | Path, key: str) -> tuple[str, ...]:
    file_path = Path(path)
    if not file_path.exists():
        return ()
    payload = json.loads(file_path.read_text(encoding="utf-8"))
    values = payload if isinstance(payload, list) else payload.get(key, [])
    return tuple(str(value).lower() for value in values)





