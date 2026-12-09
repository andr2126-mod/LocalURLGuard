"""Refresh the offline list of popular domains from Tranco (uses the network).

    python tools/update_popular_domains.py
    python tools/update_popular_domains.py --input top-1m.csv.zip   # already downloaded
"""
from __future__ import annotations

import argparse
from datetime import date
import io
import json
from pathlib import Path
from urllib.request import Request, urlopen
import zipfile

SOURCE_URL = "https://tranco-list.eu/top-1m.csv.zip"
DEFAULT_OUTPUT = Path(__file__).resolve().parents[1] / "src" / "app" / "resources" / "popular_domains.json"


def read_domains(payload: bytes, limit: int) -> list[str]:
    """Accept the Tranco zip or plain ``rank,domain`` CSV."""
    if payload[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            payload = archive.read(archive.namelist()[0])
    domains: list[str] = []
    for line in payload.decode("utf-8-sig").splitlines():
        domain = line.split(",")[-1].strip().lower()
        if "." in domain:
            domains.append(domain)
        if len(domains) >= limit:
            break
    return domains


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--input", help="local top-1m.csv or .zip instead of downloading")
    parser.add_argument("--output", default=DEFAULT_OUTPUT, type=Path)
    parser.add_argument("--limit", default=100_000, type=int)
    args = parser.parse_args(argv)
    if args.input:
        payload = Path(args.input).read_bytes()
    else:
        request = Request(SOURCE_URL, headers={"User-Agent": "local-url-guard"})
        with urlopen(request, timeout=120) as response:
            payload = response.read()
    domains = read_domains(payload, args.limit)
    if len(domains) < min(args.limit, 1000):
        print(f"Получено только {len(domains)} доменов, база не изменена.")
        return 1
    document = {"source": "Tranco top sites", "source_url": SOURCE_URL,
                "retrieved_at": date.today().isoformat(), "limit": args.limit, "domains": domains}
    args.output.write_text(json.dumps(document, indent=2), encoding="utf-8")
    print(f"Сохранено доменов: {len(domains)} -> {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
