"""Command-line interface: scan / rules, CI-friendly exit codes.

Exit codes: 0 = pass, 1 = below threshold (a security finding at/above
--fail-on, or overall score under --min-score), 2 = usage/file error.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .report import render_json, render_rules, render_text
from .rules import RULES
from .scanner import ScanError, scan_project


def _parse_rule_list(raw: str | None) -> set[str] | None:
    if not raw:
        return None
    return {part.strip().upper() for part in raw.split(",") if part.strip()}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="covseeker",
        description="CovSeeker — offline Python code-quality scorer "
        "(coverage, test quality, security).",
    )
    parser.add_argument("--version", action="version", version=f"CovSeeker {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="Scan a Python project directory or single .py file")
    scan.add_argument("path", help="Project directory or .py file to scan")
    scan.add_argument("--format", choices=("text", "json"), default="text",
                      help="Report format (default: text)")
    scan.add_argument("--output", help="Write the report to this file instead of stdout")
    scan.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "none"),
                      default="high",
                      help="Exit 1 if a security finding is at/above this severity (default: high)")
    scan.add_argument("--min-score", type=float, default=0.0,
                      help="Exit 1 if the overall score is below this value (default: 0)")
    scan.add_argument("--rules", help="Only run these rules, comma-separated (e.g. CS-001,CS-005)")
    scan.add_argument("--exclude-rules", help="Skip these rules, comma-separated")
    scan.add_argument("--skip-tests", action="store_true",
                      help="Do not run the project's tests (coverage counted as 0)")
    scan.add_argument("--timeout", type=int, default=120,
                      help="Seconds to allow the project's test run (default: 120)")

    sub.add_parser("rules", help="List all numbered rules (CS-001 … CS-013)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        print(render_rules())
        return 0
    if args.command != "scan":
        parser.print_help()
        return 2

    only = _parse_rule_list(args.rules)
    excluded = _parse_rule_list(args.exclude_rules) or set()
    unknown = ((only or set()) | excluded) - set(RULES)
    if unknown:
        print(f"error: unknown rule(s): {', '.join(sorted(unknown))}", file=sys.stderr)
        return 2
    enabled = (only if only is not None else set(RULES)) - excluded

    try:
        result = scan_project(
            Path(args.path),
            enabled_rules=enabled,
            skip_tests=args.skip_tests,
            timeout=args.timeout,
        )
    except ScanError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    rendered = render_json(result) if args.format == "json" else render_text(result)
    if args.output:
        try:
            Path(args.output).write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"error: could not write output: {exc}", file=sys.stderr)
            return 2
    else:
        print(rendered)

    if args.fail_on != "none" and result.findings_at_or_above(args.fail_on):
        return 1
    if result.overall_score < args.min_score:
        return 1
    return 0
