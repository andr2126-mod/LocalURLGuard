"""Host matching rules shared by both analysis engines."""
from __future__ import annotations

from functools import lru_cache

from .models import UrlComponents


def _clean(value: str) -> str:
    return value.lower().strip().rstrip(".")


def host_is_blocked(host: str, blocked_domains: tuple[str, ...]) -> bool:
    """A blocked domain also covers all of its subdomains."""
    host = _clean(host)
    for entry in blocked_domains:
        domain = _clean(entry).removeprefix("*.")
        if domain and (host == domain or host.endswith("." + domain)):
            return True
    return False


def host_is_trusted(host: str, trusted_domains: tuple[str, ...]) -> bool:
    """Trust is exact (plus ``www.``); subdomains need an explicit ``*.`` entry.

    Many large domains host pages created by their users, so trusting every
    subdomain automatically would also trust phishing pages published there.
    """
    host = _clean(host)
    for entry in trusted_domains:
        domain = _clean(entry)
        if domain.startswith("*."):
            domain = domain[2:]
            if host == domain or host.endswith("." + domain):
                return True
        elif host in (domain, f"www.{domain}"):
            return True
    return False


@lru_cache(maxsize=4)
def domain_set(domains: tuple[str, ...]) -> frozenset[str]:
    return frozenset(domains)


def is_popular_root(components: UrlComponents, popular_domains: tuple[str, ...]) -> bool:
    """True for the bare front page of a domain from the popularity list."""
    popular = domain_set(popular_domains)
    host = components.host.rstrip(".")
    if host not in popular and host.removeprefix("www.") not in popular:
        return False
    return (
        components.path in ("", "/")
        and not components.query
        and not components.fragment
        and not components.username
        and components.port in (None, 80, 443)
        and components.scheme in ("http", "https")
    )
