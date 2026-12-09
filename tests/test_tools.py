import json

import update_popular_domains
import update_threat_feeds


def test_popular_domains_from_local_file(tmp_path):
    source = tmp_path / "top.csv"
    source.write_text("".join(f"{i},site{i}.com\n" for i in range(1, 1201)), encoding="utf-8")
    output = tmp_path / "popular.json"
    args = ["--input", str(source), "--output", str(output), "--limit", "1100"]
    assert update_popular_domains.main(args) == 0
    assert len(json.loads(output.read_text(encoding="utf-8"))["domains"]) == 1100


def test_threat_feeds_from_local_files(tmp_path):
    (tmp_path / "feed.txt").write_text("http://A.bad.net/x/\n", encoding="utf-8")
    (tmp_path / "pt.csv").write_text("phish_id,url\n1,https://b.bad.net/\n", encoding="utf-8")
    output = tmp_path / "feeds.json"
    args = ["--openphish", str(tmp_path / "feed.txt"), "--phishtank", str(tmp_path / "pt.csv"),
            "--output", str(output)]
    assert update_threat_feeds.main(args) == 0
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["urls"] == ["http://a.bad.net/x", "https://b.bad.net"]
    assert data["hosts"] == ["a.bad.net", "b.bad.net"]


def test_empty_feed_does_not_overwrite(tmp_path):
    (tmp_path / "empty").write_text("", encoding="utf-8")
    output = tmp_path / "feeds.json"
    args = ["--openphish", str(tmp_path / "empty"), "--phishtank", str(tmp_path / "empty"),
            "--output", str(output)]
    assert update_threat_feeds.main(args) == 1
    assert not output.exists()
