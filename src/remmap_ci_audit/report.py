"""Output formatters (text, json, markdown, sarif 2.1.0) for remmap-ci-audit."""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
from typing import Any, Dict, List

from . import __version__
from .rules import Finding, RULES, SEVERITY_ORDER

SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}
BT = chr(96)


def count_severities(findings: List[Finding]) -> Dict[str, int]:
    counts = {"error": 0, "warning": 0, "info": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def compute_exit_code(findings: List[Finding], fail_on: str) -> int:
    if fail_on in ("none", "never"):
        return 0
    threshold = SEVERITY_ORDER.get(fail_on, 3)
    for f in findings:
        if SEVERITY_ORDER.get(f.severity, 0) >= threshold:
            return 1
    return 0


def format_text(result: Dict[str, Any]) -> str:
    findings: List[Finding] = result["findings"]
    counts = count_severities(findings)
    lines: List[str] = []
    if not findings:
        lines.append(
            f"remmap-ci-audit {__version__}: 0 findings across {result['files_scanned']} workflow file(s)."
        )
        if result.get("suppressed_by_baseline"):
            lines.append(f"  ({result['suppressed_by_baseline']} suppressed by baseline)")
        return "\n".join(lines) + "\n"

    for f in findings:
        sev = f.severity.upper().ljust(7)
        lines.append(f"[{sev}] {f.rule_id} ({f.platform}) {f.file}:{f.line}")
        lines.append(f"  {f.message}")
        if f.evidence:
            lines.append(f"  evidence: {f.evidence}")
        if f.remediation:
            lines.append(f"  fix: {f.remediation}")
    lines.append("")
    lines.append(
        f"Summary: {len(findings)} finding(s) "
        f"({counts['error']} error, {counts['warning']} warning, {counts['info']} info) "
        f"across {result['files_scanned']} file(s)."
    )
    if result.get("suppressed_by_baseline"):
        lines.append(f"Suppressed by baseline: {result['suppressed_by_baseline']}")
    return "\n".join(lines) + "\n"


def format_json(result: Dict[str, Any]) -> str:
    findings: List[Finding] = result["findings"]
    payload = {
        "tool": "remmap-ci-audit",
        "version": __version__,
        "files_scanned": result["files_scanned"],
        "scanned": result["scanned"],
        "suppressed_by_baseline": result.get("suppressed_by_baseline", 0),
        "summary": count_severities(findings),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2) + "\n"


def format_markdown(result: Dict[str, Any]) -> str:
    findings: List[Finding] = result["findings"]
    counts = count_severities(findings)
    lines = [
        f"# remmap-ci-audit Report (v{__version__})",
        "",
        f"- **Files scanned:** {result['files_scanned']}",
        f"- **Findings:** {len(findings)} ({counts['error']} error, {counts['warning']} warning, {counts['info']} info)",
        "",
    ]
    if not findings:
        lines.append("No security findings detected.")
        return "\n".join(lines) + "\n"

    lines.append("| Severity | Rule | Platform | Location | Message |")
    lines.append("|---|---|---|---|---|")
    for f in findings:
        msg = f.message.replace("|", "\\|")
        loc = f"{BT}{f.file}:{f.line}{BT}"
        rid = f"{BT}{f.rule_id}{BT}"
        lines.append(f"| **{f.severity.upper()}** | {rid} | {f.platform} | {loc} | {msg} |")
    return "\n".join(lines) + "\n"


def format_sarif(result: Dict[str, Any]) -> str:
    findings: List[Finding] = result["findings"]
    sarif_rules = []
    for r in RULES.values():
        sarif_rules.append(
            {
                "id": r.id,
                "name": r.title,
                "shortDescription": {"text": r.title},
                "fullDescription": {"text": r.description},
                "help": {"text": r.remediation},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(r.severity, "warning")},
                "properties": {"category": r.category, "platform": r.platform, "cwe": r.cwe},
            }
        )

    sarif_results = []
    for f in findings:
        item: Dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file.replace("\\", "/")},
                        "region": {"startLine": max(1, f.line)},
                    }
                }
            ],
            "partialFingerprints": {"primaryLocationLineHash": f.fingerprint()},
        }
        if f.fix is not None:
            item["fixes"] = [f.fix.to_sarif()]
        sarif_results.append(item)

    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "remmap-ci-audit",
                        "version": __version__,
                        "informationUri": "https://github.com/remmapai/remmap-ci-audit",
                        "rules": sarif_rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(doc, indent=2) + "\n"




ASFF_SEVERITY = {
    "error": ("HIGH", 70),
    "warning": ("MEDIUM", 40),
    "info": ("LOW", 20),
}


def format_asff(
    result: Dict[str, Any],
    *,
    aws_account_id: str = "000000000000",
    aws_region: str = "us-east-1",
) -> str:
    """Format findings as AWS Security Finding Format (ASFF 2018-10-08) JSON."""
    findings: List[Finding] = result["findings"]
    now = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    product_arn = f"arn:aws:securityhub:{aws_region}:{aws_account_id}:product/{aws_account_id}/default"
    asff_findings = []
    for f in findings:
        rule = RULES.get(f.rule_id)
        label, normalized = ASFF_SEVERITY.get(f.severity, ("MEDIUM", 40))
        loc = f"{f.file}:{f.line}"
        digest = hashlib.sha256(f"{f.rule_id}|{loc}|{f.message}".encode("utf-8")).hexdigest()[:32]
        asff_findings.append(
            {
                "SchemaVersion": "2018-10-08",
                "Id": f"remmap-ci-audit/{f.rule_id}/{digest}",
                "ProductArn": product_arn,
                "GeneratorId": f"remmap-ci-audit/{f.rule_id}",
                "AwsAccountId": aws_account_id,
                "Types": ["Software and Configuration Checks/Industry and Regulatory Standards/RemMap CI Security"],
                "FirstObservedAt": now,
                "LastObservedAt": now,
                "CreatedAt": now,
                "UpdatedAt": now,
                "Severity": {
                    "Label": label,
                    "Normalized": normalized,
                    "Original": f.severity,
                },
                "Title": f"{f.rule_id}: {rule.title if rule else 'CI workflow security finding'}",
                "Description": f.message,
                "Remediation": {
                    "Recommendation": {
                        "Text": f.remediation or (rule.remediation if rule else "Review and harden the CI workflow."),
                        "Url": "https://github.com/remmapai/remmap-ci-audit",
                    }
                },
                "ProductFields": {
                    "remmap/tool": "remmap-ci-audit",
                    "remmap/version": __version__,
                    "remmap/platform": f.platform,
                    "remmap/cwe": rule.cwe if rule else "",
                },
                "Resources": [
                    {
                        "Type": "Other",
                        "Id": loc,
                        "Region": aws_region,
                        "Details": {
                            "Other": {
                                "file": f.file,
                                "line": str(f.line),
                                "platform": f.platform,
                                "ruleId": f.rule_id,
                            }
                        },
                    }
                ],
                "Compliance": {"Status": "FAILED"},
                "Workflow": {"Status": "NEW"},
                "RecordState": "ACTIVE",
            }
        )
    return json.dumps({"Findings": asff_findings}, indent=2) + chr(10)


def render_report(
    result: Dict[str, Any],
    fmt: str,
    *,
    aws_account_id: str = "000000000000",
    aws_region: str = "us-east-1",
) -> str:
    if fmt == "json":
        return format_json(result)
    if fmt == "markdown":
        return format_markdown(result)
    if fmt == "sarif":
        return format_sarif(result)
    if fmt == "asff":
        return format_asff(result, aws_account_id=aws_account_id, aws_region=aws_region)
    return format_text(result)
