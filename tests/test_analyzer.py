import dataclasses
import socket

import pytest

from app.domain.analyzer import analyze_url
from app.domain.url_parser import UrlParseError


def verdict(url, config):
    return analyze_url(url, config).verdict


@pytest.mark.parametrize("url", ["https://example.com", "https://www.google.com", "localhost"])
def test_trusted_hosts_are_safe(url, config):
    assert verdict(url, config) == "SAFE"


@pytest.mark.parametrize("url", [
    "https://sites.google.com/view/paypal-secure-login-verify",
    "https://raw.githubusercontent.com/evil/x/main/login.html",
    "https://login.example.com/auth?redirect=https%3A%2F%2Fexample.net",
])
def test_trust_does_not_extend_to_subdomains(url, config):
    assert verdict(url, config) != "SAFE"


def test_wildcard_entry_trusts_subdomains(config):
    custom = dataclasses.replace(config, trusted_domains=("*.corp.example",))
    assert verdict("https://a.b.corp.example/login", custom) == "SAFE"


def test_blocked_domain_covers_subdomains_and_beats_trust(config):
    custom = dataclasses.replace(
        config, blocked_domains=("bad.example",), trusted_domains=("bad.example",)
    )
    assert verdict("https://x.bad.example/", custom) == "PHISHING"


@pytest.mark.parametrize("url", [
    "https://wellsfargo.com", "https://yandex.ru", "https://sberbank.ru",
    "https://wire.com", "https://inter.it",
])
def test_front_pages_of_popular_sites_are_safe(url, config):
    assert verdict(url, config) == "SAFE"


def test_popular_root_rule_can_be_disabled(config):
    strict = dataclasses.replace(config, popular_root_is_safe=False)
    assert verdict("https://yandex.ru", strict) == "SUSPICIOUS"


@pytest.mark.parametrize("url", [
    "https://gogle.com/login", "https://paypa1.com",
    "https://раypal.com",              # Cyrillic er and a
    "https://аррlе.com",     # imitation of apple
])
def test_lookalike_domains_are_flagged(url, config):
    result = analyze_url(url, config)
    assert result.verdict != "SAFE"
    assert any("похож" in rule.explanation for rule in result.triggered_rules)


def test_local_engine_detects_mixed_alphabets(config):
    local = dataclasses.replace(config, engine="local")
    rules = {r.rule_id for r in analyze_url("https://раypal.com", local).triggered_rules}
    assert {"homoglyph", "typosquatting"} <= rules


def test_feed_urls_with_fragment_or_unicode_match(config):
    custom = dataclasses.replace(
        config, blocked_urls=("https://evil.example.net/a#token", "https://ó.example.net"),
        blocked_hosts=(),
    )
    for url in ("https://evil.example.net/a#token", "https://Ó.example.net/"):
        assert analyze_url(url, custom).engine == "local-threat-feed"
    assert analyze_url("https://evil.example.net/a", custom).engine != "local-threat-feed"


def test_feed_host_on_hosting_platform_matches(config):
    custom = dataclasses.replace(config, blocked_hosts=("zz-test.vercel.app",), blocked_urls=())
    assert analyze_url("https://zz-test.vercel.app/page", custom).engine == "local-threat-feed"


def test_feed_host_on_popular_domain_does_not_block_it(config):
    custom = dataclasses.replace(config, blocked_hosts=("docs.google.com",), blocked_urls=())
    assert analyze_url("https://docs.google.com", custom).engine != "local-threat-feed"


def test_invalid_input(config):
    with pytest.raises(UrlParseError):
        analyze_url("not a url", config)


def test_analysis_uses_no_network(config, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("network access")

    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    analyze_url("https://unknown-site-for-test.net/login", config)
