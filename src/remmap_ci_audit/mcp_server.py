"""Offline read-only stdio MCP server (JSON-RPC 2.0) for remmap-ci-audit."""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional, TextIO

from . import __version__
from .engine import audit_content, audit_paths
from .report import count_severities
from .rules import RULES_LIST

PROTOCOL_VERSION = "2025-03-26"
SUPPORTED_PROTOCOLS = {"2025-03-26", "2024-11-05"}

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "audit_workflow",
        "description": "Audit raw GitHub Actions, GitLab CI, CircleCI, Azure Pipelines, or Bitbucket Pipelines YAML content offline and return structured security findings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Raw YAML workflow content."},
                "filename": {"type": "string", "description": "Optional virtual filename (e.g. .github/workflows/ci.yml).", "default": ".github/workflows/workflow.yml"},
                "platform": {"type": "string", "enum": ["auto", "github", "gitlab", "circleci", "azure", "bitbucket"], "default": "auto"},
            },
            "required": ["content"],
        },
    },
    {
        "name": "audit_path",
        "description": "Audit a local CI workflow file or repository directory offline.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to workflow file or directory."},
                "platform": {"type": "string", "enum": ["auto", "github", "gitlab", "circleci", "azure", "bitbucket"], "default": "auto"},
                "changed_since": {"type": "string", "description": "Optional git ref to audit only changed workflow files."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "list_rules",
        "description": "List all remmap-ci-audit rules with severity, platform, CWE, and remediation.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _handle_tool_call(name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    if name == "list_rules":
        payload = [
            {
                "id": r.id,
                "title": r.title,
                "severity": r.severity,
                "platform": r.platform,
                "category": r.category,
                "cwe": r.cwe,
                "remediation": r.remediation,
            }
            for r in RULES_LIST
        ]
        return {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}]}

    if name == "audit_workflow":
        content = str(args.get("content", ""))
        filename = str(args.get("filename", ".github/workflows/workflow.yml"))
        platform = str(args.get("platform", "auto"))
        detected, findings = audit_content(content, file_path=filename, platform=platform)
        payload = {
            "platform": detected,
            "summary": count_severities(findings),
            "findings": [f.to_dict() for f in findings],
        }
        return {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}]}

    if name == "audit_path":
        path = str(args.get("path", "."))
        platform = str(args.get("platform", "auto"))
        changed_since = str(args.get("changed_since", "")).strip() or None
        res = audit_paths([path], platform=platform, changed_since=changed_since)
        payload = {
            "files_scanned": res["files_scanned"],
            "scanned": res["scanned"],
            "summary": count_severities(res["findings"]),
            "findings": [f.to_dict() for f in res["findings"]],
        }
        return {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}]}

    return {"isError": True, "content": [{"type": "text", "text": f"Unknown tool: {name}"}]}


def handle_message(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        req_proto = params.get("protocolVersion", PROTOCOL_VERSION)
        proto = req_proto if req_proto in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "remmap-ci-audit", "version": __version__},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        res = _handle_tool_call(str(params.get("name", "")), params.get("arguments") or {})
        return {"jsonrpc": "2.0", "id": req_id, "result": res}
    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> int:
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
            continue
        resp = handle_message(msg)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
    return 0


def main() -> int:
    return serve_stdio()
