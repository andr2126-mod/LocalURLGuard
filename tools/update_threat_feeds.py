"""Refresh the offline phishing database from OpenPhish and PhishTank (uses the network).

    python tools/update_threat_feeds.py
    python tools/update_threat_feeds.py --openphish feed.txt --phishtank online-valid.csv
"""
from __future__ import annotations

import argparse
import csv
from datetime import date
import io
import json
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

OPENPHISH_URL = "https://openphish.com/feed.txt"
PHISHTANK_URL = "http://data.phishtank.com/data/online-valid.csv"
DEFAULT_OUTPUT = Path(__file__).resolve().parents[1] / "src" / "app" / "resources" / "threat_feeds.json"


def _load(local: str | None, url: str) -> str:
    if local:
        return Path(local).read_text(encoding="utf-8-sig")
    # PhishTank asks every client to identify itself.
    request = Request(url, headers={"User-Agent": "phishtank/local-url-guard"})
    with urlopen(request, timeout=120) as response:
        return response.read().decode("utf-8", "replace")


def _is_url(value: str) -> bool:
    return value.lower().startswith(("http://", "https://"))


def build(openphish: str, phishtank: str) -> dict:
    first = [line.strip() for line in openphish.splitlines() if _is_url(line.strip())]
    second = [row["url"].strip() for row in csv.DictReader(io.StringIO(phishtank))
              if _is_url((row.get("url") or "").strip())]
    urls = sorted({url.lower().rstrip("/") for url in first + second})
    hosts = set()
    for url in urls:
        try:
            host = urlsplit(url).hostname
            if host:
                hosts.add(host.encode("idna").decode("ascii"))
        except (ValueError, UnicodeError):
            continue
    return {"source": "OpenPhish + PhishTank", "retrieved_at": date.today().isoformat(),
            "feed_counts": {"openphish": len(first), "phishtank": len(second)},
            "urls": urls, "hosts": sorted(hosts)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--openphish", help="local feed.txt instead of downloading")
    parser.add_argument("--phishtank", help="local online-valid.csv instead of downloading")
    parser.add_argument("--output", default=DEFAULT_OUTPUT, type=Path)
    args = parser.parse_args(argv)
    document = build(_load(args.openphish, OPENPHISH_URL), _load(args.phishtank, PHISHTANK_URL))
    counts = document["feed_counts"]
    if not all(counts.values()):
        print(f"Один из источников пуст ({counts}), база не изменена.")
        return 1
    args.output.write_text(json.dumps(document, indent=2), encoding="utf-8")
    print(f"Сохранено URL: {len(document['urls'])}, хостов: {len(document['hosts'])} -> {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
