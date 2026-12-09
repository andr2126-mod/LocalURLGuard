"""Command line interface for Local URL Guard."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from app import __version__
from app.application.analyze_batch import BatchItem, analyze_batch, read_input_file
from app.application.report_service import write_report
from app.domain.analyzer import analyze_url
from app.domain.config import load_config
from app.domain.url_parser import UrlParseError

EXIT_OK = 0
EXIT_FINDING = 10
EXIT_INPUT_ERROR = 2
EXIT_CONFIG_ERROR = 3

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="url-guard", description="Локальный анализатор фишинговых URL без сетевых запросов")
    sub = parser.add_subparsers(dest="command", required=True)
    analyze = sub.add_parser("analyze", help="Проверить один URL или файл TXT/CSV")
    analyze.add_argument("input", help="URL, путь к TXT или CSV")
    analyze.add_argument("--output", "-o", help="Файл отчёта")
    analyze.add_argument("--format", choices=["json", "csv", "cef"], default="json")
    analyze.add_argument("--config", help="Путь к TOML-конфигурации")
    analyze.add_argument("--force", action="store_true", help="Разрешить перезапись отчёта")
    analyze.add_argument("--quiet", action="store_true", help="Не печатать подробности")
    analyze.add_argument("--debug", action="store_true", help="Показывать traceback при ошибке")
    sub.add_parser("version", help="Показать версию")
    validate = sub.add_parser("config", help="Проверить конфигурацию")
    validate.add_argument("action", choices=["validate"])
    validate.add_argument("--config", help="Путь к TOML-конфигурации")
    return parser

def _print_result(result) -> None:
    print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))

def _is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:  # a long URL is not a valid file name
        return False

def _looks_like_file(value: str) -> bool:
    if "://" in value:
        return False
    if "\\" in value:
        return True
    if not value.lower().endswith((".txt", ".csv")):
        return False
    parts = value.split("/")
    return len(parts) == 1 or parts[0] in ("", ".", "..") or "." not in parts[0]

def main(argv: list[str] | None = None) -> int:
    interactive_session = argv is None and len(sys.argv) == 1 and sys.stdin.isatty()
    if interactive_session:
        print("Local URL Guard CLI")
        print("Введите URL для проверки или нажмите Ctrl+C для выхода.")
        try:
            value = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return EXIT_INPUT_ERROR
        if value:
            exit_code = main(["analyze", value])
            try:
                input("\nНажмите Enter, чтобы закрыть окно... ")
            except (EOFError, KeyboardInterrupt):
                pass
            return exit_code
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "version":
        print(__version__)
        return EXIT_OK
    try:
        config = load_config(getattr(args, "config", None))
    except Exception as exc:
        print(f"Ошибка конфигурации: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    if args.command == "config":
        print(f"Конфигурация корректна. Пороги: SAFE <= {config.safe_threshold}, SUSPICIOUS <= {config.suspicious_threshold}")
        return EXIT_OK
    source = Path(args.input)
    try:
        if not _is_file(source) and _looks_like_file(args.input):
            print(f"Файл не найден: {args.input}", file=sys.stderr)
            return EXIT_INPUT_ERROR
        if _is_file(source):
            items = analyze_batch(read_input_file(source, config), config)
            if args.output:
                output = Path(args.output)
                if output.exists() and not args.force:
                    print("Файл отчёта уже существует. Используйте --force.", file=sys.stderr)
                    return EXIT_INPUT_ERROR
                write_report(items, output, args.format, config)
            if not args.quiet:
                for item in items:
                    if item.result: print(f"{item.result.verdict:10} {item.result.score:3} {item.url}")
                    else: print(f"ERROR      {item.error} {item.url}")
            return EXIT_FINDING if any(item.result and item.result.verdict == "PHISHING" for item in items) else EXIT_OK
        result = analyze_url(args.input, config)
        if args.output:
            output = Path(args.output)
            if output.exists() and not args.force:
                print("Файл отчёта уже существует. Используйте --force.", file=sys.stderr)
                return EXIT_INPUT_ERROR
            write_report([BatchItem(1, result.original_url, result)], output, args.format, config)
        if not args.quiet: _print_result(result)
        return EXIT_FINDING if result.verdict == "PHISHING" else EXIT_OK
    except Exception as exc:
        if args.debug: raise
        print(f"Ошибка анализа: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

if __name__ == "__main__":
    raise SystemExit(main())
