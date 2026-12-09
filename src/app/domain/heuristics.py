"""Deterministic local heuristics used by the analyzer."""
from __future__ import annotations

import math
import re
import unicodedata
from difflib import SequenceMatcher
from functools import lru_cache
from urllib.parse import unquote

from .config import AnalyzerConfig
from .matching import domain_set, host_is_blocked, host_is_trusted
from .models import TriggeredRule, UrlComponents
from .url_parser import unicode_host

_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "ӏ": "l", "ο": "o", "ρ": "p",
    "ν": "v", "х": "x", "ｅ": "e",
})
_RULE_TITLES = {
    "ip_host": "IP-адрес вместо домена", "suspicious_tld": "Подозрительная доменная зона",
    "typosquatting": "Похожее на бренд имя", "long_url": "Слишком длинный URL",
    "many_subdomains": "Много поддоменов", "at_symbol": "Символ @ в URL",
    "punycode": "Punycode или IDN", "suspicious_terms": "Подозрительные слова",
    "entropy": "Высокая случайность домена", "many_separators": "Много дефисов и цифр",
    "brand_mismatch": "Несоответствие бренда домену", "suspicious_port": "Подозрительный порт",
    "many_parameters": "Слишком много параметров", "double_encoding": "Двойное кодирование",
    "unusual_scheme": "Необычная схема", "shortener": "Сервис сокращения ссылок",
    "homoglyph": "Похожие символы в домене", "hidden_host": "Скрытие настоящего хоста",
    "deep_path": "Глубокий путь",
    "redirect_parameter": "Параметр перенаправления", "credential_path": "Путь к данным входа",
    "numeric_ratio": "Много цифр в домене", "repeated_characters": "Повторяющиеся символы",
    "local_blocklist": "Локальный список угроз",
}

def _rule(rule_id: str, config: AnalyzerConfig, explanation: str, severity: str = "medium") -> TriggeredRule:
    return TriggeredRule(rule_id, _RULE_TITLES[rule_id], explanation, config.weights.get(rule_id, 0), severity)

def _entropy(value: str) -> float:
    if not value: return 0.0
    counts = {char: value.count(char) for char in set(value)}
    length = len(value)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())

def _fold_brand(value: str) -> str:
    """Return a local, Unicode-aware comparison form for a brand label."""
    normalized = unicodedata.normalize("NFKC", value).lower().translate(_CONFUSABLES)
    return "".join(character for character in normalized if character.isalnum())

def _edit_distance(left: str, right: str) -> int:
    previous = list(range(len(right) + 1))
    for row, left_char in enumerate(left, start=1):
        current = [row]
        for column, right_char in enumerate(right, start=1):
            current.append(min(current[-1] + 1, previous[column] + 1,
                               previous[column - 1] + (left_char != right_char)))
        previous = current
    return previous[-1]

def _brand_match(domain: str, brands: tuple[str, ...]) -> str | None:
    candidate = _fold_brand(domain)
    if not candidate:
        return None
    for brand in brands:
        if candidate == _fold_brand(brand):
            # Same letters after folding: the real name, unless it was spelled
            # with look-alike characters from another alphabet.
            return None if domain.isascii() else brand
    for brand in brands:
        folded = _fold_brand(brand)
        if not folded:
            continue
        distance = _edit_distance(candidate, folded)
        ratio = SequenceMatcher(None, candidate, folded).ratio()
        allowed_distance = max(1, round(len(folded) * 0.34))
        if distance <= allowed_distance and ratio >= 0.72:
            return brand
    return None


class _PopularTypoIndex:
    def __init__(self, names: tuple[str, ...]):
        self.names = frozenset(name for name in names if len(name) >= 5)
        self.deletes: dict[str, set[str]] = {}
        for name in self.names:
            self.deletes.setdefault(name, set()).add(name)
            for index in range(len(name)):
                self.deletes.setdefault(name[:index] + name[index + 1:], set()).add(name)

    def near(self, word: str) -> str | None:
        if len(word) < 5 or word in self.names:
            return None
        hits = set(self.deletes.get(word, ()))
        for index in range(len(word)):
            hits.update(self.deletes.get(word[:index] + word[index + 1:], ()))
        for candidate in sorted(hits):
            if abs(len(candidate) - len(word)) <= 1 and _edit_distance(candidate, word) <= 1:
                return candidate
        return None


@lru_cache(maxsize=4)
def _popular_name_index(domains: tuple[str, ...]) -> _PopularTypoIndex:
    names = tuple(
        sorted(
            {
                domain.split(".", 1)[0]
                for domain in domains
                if domain and "." in domain and len(domain.split(".", 1)[0]) >= 5
            }
        )
    )
    return _PopularTypoIndex(names)


def _popular_domain_typo(domain: str, popular_domains: tuple[str, ...]) -> str | None:
    """Find a one-edit typo of a domain name in the offline popularity database."""
    candidate = _fold_brand(domain)
    if not candidate:
        return None
    index = _popular_name_index(popular_domains)
    if not domain.isascii() and candidate in index.names:
        return candidate
    return index.near(candidate)

def _is_confusable_host(host: str) -> bool:
    """Detect labels that imitate Latin text with Cyrillic or Greek letters."""
    labels = host.split(".")
    if not labels[-1].isascii():  # national zones such as .рф are expected to be non-Latin
        return False
    for label in labels[:-1]:
        if label.isascii():
            continue
        has_latin = any(char.isascii() and char.isalpha() for char in label)
        has_other = any(unicodedata.name(char, "").startswith(("CYRILLIC", "GREEK")) for char in label)
        if (has_latin and has_other) or (has_other and _fold_brand(label).isascii()):
            return True
    return False

def evaluate_heuristics(original: str, normalized: str, c: UrlComponents, config: AnalyzerConfig) -> list[TriggeredRule]:
    text = f"{c.host}{c.path}?{c.query}".lower()
    decoded = unquote(text)
    rules: list[TriggeredRule] = []
    def add(rule_id: str, explanation: str, severity: str = "medium") -> None:
        if not config.enabled_rules or rule_id in config.enabled_rules:
            rules.append(_rule(rule_id, config, explanation, severity))
    if c.has_ip_host:
        add("ip_host", "Хост задан числовым IP-адресом, поэтому имя организации не подтверждается.", "high")
    if c.tld and c.tld in config.suspicious_tlds:
        add("suspicious_tld", f"Доменная зона {c.tld} часто встречается в злоумышленной регистрации.")
    trusted_host = host_is_trusted(c.host, config.trusted_domains)
    if host_is_blocked(c.host, config.blocked_domains):
        add("local_blocklist", "Хост найден в локальном списке подозрительных доменов.", "high")
    domain_text = unicode_host(c.domain)
    own_popular = domain_text.isascii() and f"{c.domain}{c.tld}" in domain_set(config.popular_domains)
    matched_brand = None if own_popular else _brand_match(domain_text, config.brands)
    if matched_brand:
        add("typosquatting", f"Домен похож на бренд {matched_brand}, но содержит опечатку или замену символа.", "high")
    if len(normalized) > config.max_url_length:
        add("long_url", f"Длина URL составляет {len(normalized)} символов при лимите {config.max_url_length}.")
    if c.subdomain and len(c.subdomain.split(".")) >= 3:
        add("many_subdomains", "В имени хоста обнаружено четыре и более уровня доменов.")
    if "@" in original:
        add("at_symbol", "Символ @ может скрывать настоящий хост от пользователя.", "high")
    if "xn--" in c.host:
        add("punycode", "Имя хоста использует ASCII-представление IDN (punycode).")
    if any(term in text for term in config.suspicious_terms) and not trusted_host:
        add("suspicious_terms", "В домене, пути или параметрах есть слова, характерные для страниц входа и выманивания данных.")
    path_text = c.path.lower()
    if any(term in path_text for term in ("login", "signin", "verify", "password", "credential", "auth")) and not trusted_host:
        add("credential_path", "Путь похож на страницу входа или запроса учётных данных.", "high")
    query_keys = {part.split("=", 1)[0].lower() for part in c.query.split("&") if part}
    if query_keys.intersection({"url", "uri", "redirect", "redirect_url", "next", "return", "continue", "target"}) and not trusted_host:
        add("redirect_parameter", "Параметры URL могут передавать адрес для скрытого перенаправления.")
    if _entropy(c.domain) >= 3.6 and len(c.domain) >= 12:
        add("entropy", "Имя домена выглядит случайным и трудно читаемым.")
    if c.domain.count("-") >= 2 or sum(char.isdigit() for char in c.domain) >= 4:
        add("many_separators", "В домене необычно много дефисов или цифр.")
    digit_count = sum(char.isdigit() for char in c.domain)
    if len(c.domain) >= 6 and digit_count / len(c.domain) >= 0.35:
        add("numeric_ratio", "В домене слишком велика доля цифр.")
    if re.search(r"(.)\1{2,}", c.domain):
        add("repeated_characters", "В домене есть длинная серия повторяющихся символов.")
    brand_in_text = next((brand for brand in config.brands if _fold_brand(brand) in _fold_brand(text)), None)
    if brand_in_text and _fold_brand(c.domain) != _fold_brand(brand_in_text):
        add("brand_mismatch", f"Название бренда {brand_in_text} встречается вне точного домена бренда.", "high")
    if c.port is not None and c.port not in {80, 443}:
        add("suspicious_port", f"Используется нестандартный порт {c.port}.")
    if c.query.count("&") >= 4 and not trusted_host:
        add("many_parameters", "URL содержит много параметров, что усложняет проверку назначения.")
    if "%25" in original.lower() or "%252f" in original.lower():
        add("double_encoding", "В URL обнаружены признаки повторного процентного кодирования.")
    if c.scheme not in config.allowed_schemes:
        add("unusual_scheme", f"Схема {c.scheme or 'отсутствует'} не входит в разрешённый список.", "high")
    if c.host in config.shortener_domains:
        add("shortener", "Короткая ссылка скрывает конечный адрес до перехода.")
    if _is_confusable_host(unicode_host(c.host)):
        add("homoglyph", "Имя хоста содержит символы, которые могут визуально подменять латинские.", "high")
    if c.username or ("@" in original and c.host):
        add("hidden_host", "Часть до @ может выглядеть как доверенный адрес, хотя настоящим хостом является другой домен.", "high")
    if len([part for part in c.path.split("/") if part]) >= 6:
        add("deep_path", "Путь содержит много вложенных сегментов.")
    return rules
