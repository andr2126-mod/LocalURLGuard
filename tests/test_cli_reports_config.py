import csv
import json

import pytest

from app.application.analyze_batch import analyze_batch
from app.application.report_service import write_cef, write_csv
from app.cli.main import main
from app.domain.config import load_config


def test_partial_config_keeps_default_engine(tmp_path):
    path = tmp_path / "my.toml"
    path.write_text('[lists]\nblocked_domains = ["bad.example"]\n', encoding="utf-8")
    config = load_config(path)
    assert config.engine == "fraudurl"
    assert config.blocked_domains == ("bad.example",)
    assert config.trusted_domains


def test_missing_config_is_an_error(tmp_path):
    assert main(["analyze", "https://example.com", "--config", str(tmp_path / "no.toml")]) == 3


def test_missing_input_file_is_an_error(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["analyze", "urls.txt"]) == 2
    assert main(["analyze", "data/urls.csv"]) == 2
    assert main(["analyze", "example.com/robots.txt", "--quiet"]) in (0, 10)


def test_exit_codes():
    assert main(["analyze", "https://example.com", "--quiet"]) == 0
    assert main(["analyze", "http://192.168.10.5/login", "--quiet"]) == 10


def test_single_url_report(tmp_path):
    report = tmp_path / "r.json"
    assert main(["analyze", "https://example.com", "-o", str(report), "--quiet"]) == 0
    assert json.loads(report.read_text(encoding="utf-8"))["statistics"]["total"] == 1


def test_csv_neutralises_formulas(tmp_path, config):
    path = tmp_path / "r.csv"
    write_csv(analyze_batch(["=1+1"], config), path)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        assert next(csv.DictReader(stream))["url"] == "'=1+1"


def test_cef_severity_range(tmp_path, config):
    path = tmp_path / "r.cef"
    write_cef(analyze_batch(["http://192.168.10.5/login", "https://example.com"], config), path, config)
    severities = [int(line.split("|")[6]) for line in path.read_text(encoding="utf-8").splitlines()]
    assert severities == [10, 0]
