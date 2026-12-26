"""Command-line interface for remmap-ci-audit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional, Sequence

from . import __version__
from .engine import audit_paths, save_baseline
from .fixer import generate_unified_diff
from .mcp_server import serve_stdio
from .report import compute_exit_code, render_report
from .rules import RULES_LIST


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="remmap-ci-audit",
        description=(
            "Zero-dependency offline security auditor for GitHub Actions, GitLab CI, "
            "CircleCI, Azure Pipelines, and Bitbucket Pipelines workflows."
        ),
    )
    parser.add_argument("--version", action="version", version=f"remmap-ci-audit {__version__}")
    parser.add_argument("--mcp", action="store_true", help="Start offline read-only stdio MCP server.")

    sub = parser.add_subparsers(dest="command")

    p_audit = sub.add_parser("audit", help="Audit workflow files or directories.")
    p_audit.add_argument("paths", nargs="+", help="Workflow file(s) or directory path(s).")
    p_audit.add_argument(
        "--platform",
        choices=["auto", "github", "gitlab", "circleci", "azure", "bitbucket"],
        default="auto",
        help="Force CI platform or auto-detect (default: auto).",
    )
    p_audit.add_argument(
        "--format",
        choices=["text", "json", "markdown", "sarif", "asff"],
        default="text",
        help="Output format (default: text).",
    )
    p_audit.add_argument("--aws-account-id", default="000000000000", help="AWS account ID for --format asff.")
    p_audit.add_argument("--aws-region", default="us-east-1", help="AWS region for --format asff.")
    p_audit.add_argument("--output", "-o", default="", help="Write report to file instead of stdout.")
    p_audit.add_argument(
        "--fail-on",
        choices=["error", "warning", "info", "none", "never"],
        default="error",
        help="Minimum severity that causes a non-zero exit code (default: error).",
    )
    p_audit.add_argument("--baseline", default="", help="Baseline JSON file of known finding fingerprints to suppress.")
    p_audit.add_argument("--write-baseline", default="", help="Write current finding fingerprints to a baseline JSON file.")
    p_audit.add_argument(
        "--ignore-rule",
        action="append",
        default=[],
        help="Rule ID to ignore (can be specified multiple times).",
    )
    p_audit.add_argument(
        "--changed-since",
        default="",
        metavar="GIT_REF",
        help="Only audit workflow files added or modified since GIT_REF (PR diff mode).",
    )
    p_audit.add_argument(
        "--fix",
        action="store_true",
        help="Output a unified diff of deterministic security fixes without modifying files.",
    )
    p_audit.add_argument(
        "--fix-apply",
        action="store_true",
        help="Apply deterministic security fixes in-place and output the unified diff.",
    )

    sub.add_parser("list-rules", help=f"List all {len(RULES_LIST)} CI/CD security rules.")
    sub.add_parser("mcp-server", help="Start offline read-only stdio MCP server (JSON-RPC 2.0).")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.mcp or args.command == "mcp-server":
        return serve_stdio()

    if args.command == "list-rules":
        for r in RULES_LIST:
            print(f"{r.id} [{r.severity.upper():7s}] ({r.platform:9s}) {r.title} ({r.cwe})")
        return 0

    if args.command == "audit":
        try:
            res = audit_paths(
                args.paths,
                platform=args.platform,
                baseline_path=args.baseline or None,
                ignore_rules=set(args.ignore_rule or []),
                changed_since=args.changed_since or None,
            )
        except (FileNotFoundError, RuntimeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

        if args.write_baseline:
            save_baseline(args.write_baseline, res["findings"])

        if args.fix or args.fix_apply:
            diff_text, changed_count = generate_unified_diff(res["findings"], apply=bool(args.fix_apply))
            if args.output:
                Path(args.output).write_text(diff_text, encoding="utf-8")
            else:
                if diff_text:
                    sys.stdout.write(diff_text)
                else:
                    sys.stdout.write("No deterministic auto-fixes available.\n")
            if args.fix_apply:
                print(f"Applied deterministic fixes to {changed_count} file(s).", file=sys.stderr)
            return 0

        rendered = render_report(res, args.format, aws_account_id=args.aws_account_id, aws_region=args.aws_region)
        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)

        return compute_exit_code(res["findings"], args.fail_on)

    parser.print_help()
    return 0
