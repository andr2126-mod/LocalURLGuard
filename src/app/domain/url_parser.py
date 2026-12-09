"""Safe URL parsing with no network access."""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from .models import UrlComponents

try:
    import tldextract
    _TLD_EXTRACTOR = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())
    _PRIVATE_EXTRACTOR = tldextract.TLDExtract(
        cache_dir=None, suffix_list_urls=(), include_psl_private_domains=True
    )
except ImportError:  # pragma: no cover - fallback keeps offline use possible
    tldextract = None

class UrlParseError(ValueError):
    """Raised when an input cannot be safely parsed."""

def unicode_host(host: str) -> str:
    """Decode punycode labels so look-alike characters can be compared."""
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except UnicodeError:
                pass
        labels.append(label)
    return ".".join(labels)

def registrable_domain(host: str) -> str:
    """The part of a host that one owner registered, counting hosting platforms."""
    if not tldextract:
        return ".".join(host.split(".")[-2:])
    for extractor in (_PRIVATE_EXTRACTOR, _TLD_EXTRACTOR):
        extracted = extractor(host)
        if extracted.domain and extracted.suffix:
            return f"{extracted.domain}.{extracted.suffix}"
    return host

def parse_url(value: str, max_length: int = 8192) -> tuple[str, UrlComponents]:
    if not isinstance(value, str):
        raise UrlParseError("URL должен быть строкой")
    original = value.strip()
    if not original:
        raise UrlParseError("URL не должен быть пустым")
    if any(character.isspace() for character in original):
        raise UrlParseError("URL не должен содержать пробелы")
    if len(original) > max_length:
        raise UrlParseError(f"URL превышает ограничение {max_length} символов")
    candidate = original if "://" in original else f"https://{original}"
    try:
        parsed = urlsplit(candidate)
        host = parsed.hostname or ""
        port = parsed.port
    except (ValueError, UnicodeError) as exc:
        raise UrlParseError("URL имеет повреждённый формат") from exc
    if not host:
        raise UrlParseError("В URL не найдено имя хоста")
    try:
        host_idna = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise UrlParseError("Имя хоста содержит недопустимые символы") from exc
    try:
        ipaddress.ip_address(host_idna)
        has_ip = True
    except ValueError:
        has_ip = False
    domain = subdomain = tld = ""
    if tldextract:
        try:
            extracted = _TLD_EXTRACTOR(host_idna)
            domain, subdomain, tld = extracted.domain, extracted.subdomain, extracted.suffix
        except Exception:
            # A frozen build may omit the optional PSL snapshot. Keep parsing
            # deterministic with the safe two-label fallback.
            pieces = host_idna.split(".")
            tld = pieces[-1] if len(pieces) > 1 else ""
            domain = pieces[-2] if len(pieces) > 1 else pieces[0]
            subdomain = ".".join(pieces[:-2])
    else:
        pieces = host_idna.split(".")
        tld = pieces[-1] if len(pieces) > 1 else ""
        domain = pieces[-2] if len(pieces) > 1 else pieces[0]
        subdomain = ".".join(pieces[:-2])
    normalized = candidate
    if parsed.hostname and parsed.hostname != host_idna:
        normalized = candidate.replace(parsed.hostname, host_idna, 1)
    components = UrlComponents(
        scheme=parsed.scheme.lower(), host=host_idna, domain=domain.lower(), subdomain=subdomain.lower(),
        tld=(f".{tld.lower()}" if tld and not tld.startswith(".") else tld.lower()), port=port,
        path=parsed.path, query=parsed.query, fragment=parsed.fragment,
        username=parsed.username or "", has_ip_host=has_ip,
    )
    return normalized, components




