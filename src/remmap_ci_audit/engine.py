"""AST-driven offline security audit engine for CI/CD workflows.

Supports GitHub Actions (with local reusable workflow & composite action
resolution and ${{ }} taint tracking), GitLab CI, CircleCI, Azure Pipelines,
and Bitbucket Pipelines using a zero-dependency stdlib YAML tree parser.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .fixer import compute_fix_for_finding, get_changed_files_since
from .platforms_extra import audit_azure, audit_bitbucket
from .rules import Finding, RULES, sort_findings
from .taint import (
    analyze_github_script,
    analyze_run_script,
    classify_env_taint,
    extract_expressions,
    find_untrusted_context,
)
from .yaml_parser import MappingNode, ScalarNode, SequenceNode, YamlNode, parse_yaml

SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
INLINE_IGNORE_RE = re.compile(r"#\s*remmap-ci-audit:\s*ignore\s+([A-Za-z0-9_,\s-]+)", re.I)

UNTRUSTED_TRIGGERS = {"pull_request_target", "issue_comment", "workflow_run", "pull_request"}
PRIVILEGED_UNTRUSTED_TRIGGERS = {"pull_request_target", "issue_comment", "workflow_run"}
SENSITIVE_WRITE_SCOPES = {
    "contents",
    "packages",
    "actions",
    "deployments",
    "id-token",
    "security-events",
    "statuses",
}

# Common regexes
SECRET_PRINT_RE = re.compile(
    r"\b(?:echo|printf|printenv|cat)\b[^\n]*(?:\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}|\$\{?(?:GITHUB_TOKEN|NPM_TOKEN|AWS_SECRET_ACCESS_KEY|DOCKER_PASSWORD|PYPI_API_TOKEN|SONAR_TOKEN|[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|PRIVATE_KEY)[A-Z0-9_]*)\}?)",
    re.I,
)
CURL_PIPE_SH_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b",
    re.I,
)
HARDCODED_SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("GitHub PAT", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,})\b")),
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("API secret key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
)
TLS_DISABLED_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("curl with -k/--insecure", re.compile(r"\bcurl\b[^\n]*(?:\s-k\b|\s--insecure\b)", re.I)),
    ("wget with --no-check-certificate", re.compile(r"\bwget\b[^\n]*--no-check-certificate\b", re.I)),
    ("NODE_TLS_REJECT_UNAUTHORIZED=0", re.compile(r'\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["\']?0["\']?')),
    ("GIT_SSL_NO_VERIFY=true", re.compile(r'\bGIT_SSL_NO_VERIFY\s*=\s*["\']?(?:true|1)["\']?', re.I)),
    ("strict-ssl disabled", re.compile(r"\bstrict-ssl\s+(?:false|0)\b", re.I)),
)
GITHUB_ENV_WRITE_RE = re.compile(r'>>\s*["\']?\$\{?(?:GITHUB_ENV|GITHUB_PATH)\}?["\']?')
ARTEX_TOJSON_SECRETS_RE = re.compile(r"toJSON\s*\(\s*secrets\s*\)", re.I)
ARTEX_TASK_PATH_RE = re.compile(r"/app/data/tasks/", re.I)
DISPOSABLE_GRW_RUNNER_RE = re.compile(r"^grw\d+$", re.I)
UNTRUSTED_PR_REF_RE = re.compile(
    r"github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref)",
    re.I,
)

# GitLab regexes
GITLAB_SECURITY_JOB_RE = re.compile(
    r"(?:sast|dast|secret|security|compliance|audit|dependency[_-]?scanning|container[_-]?scanning|license|trivy|semgrep|gitleaks|bandit)",
    re.I,
)
GITLAB_DEPLOY_JOB_RE = re.compile(r"(?:deploy|release|publish|prod(?:uction)?)", re.I)
GITLAB_SECRET_ECHO_RE = re.compile(
    r"\b(?:echo|printf|printenv|env)\b[^\n]*\$\{?(?:CI_JOB_TOKEN|CI_REGISTRY_PASSWORD|CI_DEPLOY_PASSWORD|CI_REPOSITORY_URL|GITLAB_TOKEN|[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PRIVATE_KEY)[A-Z0-9_]*)\}?",
    re.I,
)
GITLAB_SENSITIVE_ARTIFACT_RE = re.compile(r"(?:^|/|\\)(?:\.env(?:\.[^/\\]+)?|id_rsa|.*\.(?:pem|key|p12|pfx))$|^\.$", re.I)
GITLAB_MUTABLE_REFS = {"main", "master", "develop", "dev", "head", "latest"}

# CircleCI regexes
CIRCLECI_UNSAFE_EVAL_RE = re.compile(
    r"\b(?:eval|(?:ba|da|z|k)?sh\s+-[a-z]*c)\b[^\n]*\$\{?(?:CIRCLE_PR_USERNAME|CIRCLE_PR_REPONAME|CIRCLE_BRANCH|CIRCLE_TAG|CIRCLE_USERNAME)\}?",
    re.I,
)


@dataclass
class _CallerContext:
    triggers: Set[str] = field(default_factory=set)
    has_write_perms: bool = False
    inherit_secrets: bool = False
    tainted_inputs: Dict[str, str] = field(default_factory=dict)
    caller_file: Optional[str] = None


def _parse_inline_ignores(lines: Sequence[str]) -> Dict[int, Set[str]]:
    ignores: Dict[int, Set[str]] = {}
    for idx, line in enumerate(lines):
        m = INLINE_IGNORE_RE.search(line)
        if not m:
            continue
        tokens = {t.strip().upper() for t in re.split(r"[,\s]+", m.group(1)) if t.strip()}
        line_no = idx + 1
        ignores.setdefault(line_no, set()).update(tokens)
        # Also allow comment-only line to suppress the next line
        if line.lstrip().startswith("#"):
            ignores.setdefault(line_no + 1, set()).update(tokens)
    return ignores


def _is_ignored(ignores: Dict[int, Set[str]], line_no: int, rule_id: str) -> bool:
    sup = ignores.get(line_no)
    if not sup:
        return False
    return "ALL" in sup or "*" in sup or rule_id.upper() in sup


def _is_unpinned_image(image_ref: str) -> bool:
    val = image_ref.strip()
    if not val or val.startswith("$") or "${{" in val:
        return False
    if "@sha256:" in val:
        return False
    # Strip registry host port if present (e.g. registry:5000/org/img:tag)
    last_slash = val.rfind("/")
    tag_part = val[last_slash + 1 :] if last_slash >= 0 else val
    if ":" not in tag_part:
        return True
    _, tag = tag_part.rsplit(":", 1)
    return tag.lower() in ("", "latest", "stable", "edge", "nightly", "main", "master", "dind")


def detect_platform(file_path: str, content: str, forced: str = "auto") -> Optional[str]:
    if forced and forced != "auto":
        return forced
    norm = file_path.replace("\\", "/").lower()
    fname = os.path.basename(norm)

    if "/.github/workflows/" in norm or norm.startswith(".github/workflows/"):
        return "github"
    if fname == ".gitlab-ci.yml" or fname == ".gitlab-ci.yaml" or fname.endswith((".gitlab-ci.yml", ".gitlab-ci.yaml")):
        return "gitlab"
    if "/.circleci/" in norm or norm.startswith(".circleci/"):
        return "circleci"
    if (
        fname in ("azure-pipelines.yml", "azure-pipelines.yaml")
        or fname.endswith((".azure-pipelines.yml", ".azure-pipelines.yaml"))
        or "/.azure-pipelines/" in norm
        or norm.startswith(".azure-pipelines/")
    ):
        return "azure"
    if fname in ("bitbucket-pipelines.yml", "bitbucket-pipelines.yaml") or fname.endswith(
        (".bitbucket-pipelines.yml", ".bitbucket-pipelines.yaml")
    ):
        return "bitbucket"

    # Content-based detection using AST top-level keys
    root = parse_yaml(content)
    if isinstance(root, MappingNode):
        keys = set(root.items.keys())
        if "pipelines" in keys:
            return "bitbucket"
        if "version" in keys and ({"jobs", "workflows", "orbs", "executors"} & keys):
            ver = root.get("version")
            if isinstance(ver, ScalarNode) and str(ver.value).startswith("2"):
                return "circleci"
        if "jobs" in keys and ("on" in keys or "permissions" in keys):
            return "github"
        if ({"trigger", "pr", "pool", "resources"} & keys) and ({"stages", "jobs", "steps"} & keys):
            return "azure"
        if "steps" in keys:
            steps_node = root.get("steps")
            if isinstance(steps_node, SequenceNode):
                for s in steps_node.items:
                    if isinstance(s, MappingNode) and ({"task", "bash", "pwsh", "powershell", "script", "checkout"} & set(s.items.keys())):
                        return "azure"
        if "stages" in keys or "include" in keys:
            return "gitlab"
        # GitLab job definitions with script:
        for v in root.items.values():
            if isinstance(v, MappingNode) and ("script" in v.items or "before_script" in v.items):
                return "gitlab"
    return None


def _add(
    findings: List[Finding],
    ignores: Dict[int, Set[str]],
    lines: Sequence[str],
    rule_id: str,
    platform: str,
    file_path: str,
    line_no: int,
    message: str,
    evidence: str = "",
    seen_keys: Optional[Set[Tuple[str, str, int, str]]] = None,
) -> None:
    if _is_ignored(ignores, line_no, rule_id):
        return
    ev = evidence.strip()[:200]
    if seen_keys is not None:
        dedup = (rule_id, file_path, line_no, ev)
        if dedup in seen_keys:
            return
        seen_keys.add(dedup)
    rule = RULES[rule_id]
    f = Finding(
        rule_id=rule.id,
        severity=rule.severity,
        platform=platform,
        file=file_path,
        line=max(1, line_no),
        message=message,
        evidence=ev,
        remediation=rule.remediation,
        cwe=rule.cwe,
    )
    f.fix = compute_fix_for_finding(f, lines)
    findings.append(f)


def _check_common(
    lines: Sequence[str],
    ignores: Dict[int, Set[str]],
    platform: str,
    file_path: str,
    findings: List[Finding],
    cmd_blocks: Sequence[Tuple[int, str]],
    seen_keys: Set[Tuple[str, str, int, str]],
) -> None:
    # CI012: Hardcoded secrets across whole file
    for idx, raw in enumerate(lines):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for label, pat in HARDCODED_SECRET_PATTERNS:
            if pat.search(raw):
                _add(
                    findings,
                    ignores,
                    lines,
                    "CI012",
                    platform,
                    file_path,
                    idx + 1,
                    f"Hardcoded {label} detected in workflow file.",
                    stripped,
                    seen_keys,
                )
                break

    # Command-level checks: CI008, CI009, CI024
    for line_no, cmd in cmd_blocks:
        stripped = cmd.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if SECRET_PRINT_RE.search(stripped):
            _add(
                findings,
                ignores,
                lines,
                "CI008",
                platform,
                file_path,
                line_no,
                "Sensitive secret or token potentially printed to CI build logs.",
                stripped,
                seen_keys,
            )
        if CURL_PIPE_SH_RE.search(stripped):
            _add(
                findings,
                ignores,
                lines,
                "CI009",
                platform,
                file_path,
                line_no,
                "Remote script downloaded and piped directly to shell without integrity verification.",
                stripped,
                seen_keys,
            )
        for label, pat in TLS_DISABLED_PATTERNS:
            if pat.search(stripped):
                _add(
                    findings,
                    ignores,
                    lines,
                    "CI024",
                    platform,
                    file_path,
                    line_no,
                    f"TLS certificate verification disabled ({label}).",
                    stripped,
                    seen_keys,
                )
                break


def _find_repo_root(file_path: str) -> Optional[Path]:
    if not file_path or file_path.startswith("<"):
        return None
    try:
        p = Path(file_path).resolve()
    except OSError:
        return None
    cur = p.parent if p.is_file() else p
    for _ in range(8):
        if (cur / ".github").is_dir() or (cur / ".git").exists():
            return cur
        if cur.parent == cur:
            break
        cur = cur.parent
    return None


def _extract_env_dict(node: Optional[YamlNode]) -> Dict[str, str]:
    if not isinstance(node, MappingNode):
        return {}
    out: Dict[str, str] = {}
    for k_node, v_node in node.pairs:
        if isinstance(v_node, ScalarNode):
            out[k_node.as_str()] = v_node.as_str()
    return out


def _extract_gha_triggers_ast(root: MappingNode) -> Set[str]:
    on_node = root.get("on")
    triggers: Set[str] = set()
    if isinstance(on_node, ScalarNode):
        val = on_node.as_str().strip()
        if val:
            triggers.add(val)
    elif isinstance(on_node, SequenceNode):
        for item in on_node.items:
            if isinstance(item, ScalarNode) and item.as_str().strip():
                triggers.add(item.as_str().strip())
    elif isinstance(on_node, MappingNode):
        for k_node, _ in on_node.pairs:
            triggers.add(k_node.as_str().strip())
    return triggers


def _audit_permissions_node(
    perm_node: YamlNode,
    perm_line: int,
    triggers: Set[str],
    add: Any,
) -> bool:
    """Audit a permissions: node and return True if any write permission is granted."""
    has_write = False
    if isinstance(perm_node, ScalarNode):
        val = perm_node.as_str().strip().lower()
        if val == "write-all":
            has_write = True
            add(
                "CI004",
                perm_line,
                "Workflow or job sets permissions: write-all, granting write access to all GITHUB_TOKEN scopes.",
                f"permissions: {perm_node.as_str()}",
            )
        return has_write

    if isinstance(perm_node, MappingNode):
        write_scopes: List[Tuple[str, int]] = []
        for k_node, v_node in perm_node.pairs:
            scope = k_node.as_str().strip().lower()
            level = v_node.as_str().strip().lower() if isinstance(v_node, ScalarNode) else ""
            if level == "write":
                has_write = True
                write_scopes.append((scope, k_node.line))
                if scope in SENSITIVE_WRITE_SCOPES and (triggers & UNTRUSTED_TRIGGERS):
                    add(
                        "CI006",
                        k_node.line,
                        f"Sensitive write permission '{scope}: write' granted on untrusted trigger.",
                        f"{scope}: write",
                    )
        if len(write_scopes) >= 3:
            scopes_str = ", ".join(s for s, _ in write_scopes)
            add(
                "CI006",
                perm_line,
                f"Workflow or job grants {len(write_scopes)} write scopes together ({scopes_str}).",
                "permissions: multiple write scopes",
            )
    return has_write


def _extract_runs_on_labels(node: Optional[YamlNode]) -> List[Tuple[int, str]]:
    labels: List[Tuple[int, str]] = []
    if isinstance(node, ScalarNode):
        val = node.as_str().strip()
        if val:
            labels.append((node.line, val))
    elif isinstance(node, SequenceNode):
        for item in node.items:
            if isinstance(item, ScalarNode) and item.as_str().strip():
                labels.append((item.line, item.as_str().strip()))
    elif isinstance(node, MappingNode):
        lbl_node = node.get("labels")
        if lbl_node is not None:
            labels.extend(_extract_runs_on_labels(lbl_node))
        grp_node = node.get("group")
        if isinstance(grp_node, ScalarNode) and grp_node.as_str().strip():
            labels.append((grp_node.line, grp_node.as_str().strip()))
    return labels


def _audit_github_steps(
    steps_node: SequenceNode,
    triggers: Set[str],
    has_write_perms: bool,
    base_tainted_env: Dict[str, str],
    tainted_inputs: Dict[str, str],
    lines: Sequence[str],
    ignores: Dict[int, Set[str]],
    file_path: str,
    findings: List[Finding],
    seen_keys: Set[Tuple[str, str, int, str]],
    cmd_blocks: List[Tuple[int, str]],
    repo_root: Optional[Path],
    visited: Set[Path],
) -> None:
    def add(rule_id: str, line_no: int, message: str, evidence: str = "") -> None:
        _add(findings, ignores, lines, rule_id, "github", file_path, line_no, message, evidence, seen_keys)

    for step in steps_node.items:
        if not isinstance(step, MappingNode):
            continue
        step_env = _extract_env_dict(step.get("env"))
        step_tainted_env = classify_env_taint(step_env, inherited=base_tainted_env, tainted_inputs=tainted_inputs)
        with_node = step.get("with")
        with_map = with_node if isinstance(with_node, MappingNode) else None

        # Step uses:
        uses_node = step.get("uses")
        if isinstance(uses_node, ScalarNode):
            uses_val = uses_node.as_str().strip()
            uses_line = uses_node.line
            raw_ev = lines[uses_line - 1].strip() if 1 <= uses_line <= len(lines) else f"uses: {uses_val}"

            if uses_val.startswith("docker://"):
                img_ref = uses_val[len("docker://") :]
                if _is_unpinned_image(img_ref):
                    add(
                        "CI015",
                        uses_line,
                        f"Docker action image '{img_ref}' uses :latest or omits a pinned version tag/digest.",
                        raw_ev,
                    )
            elif uses_val.startswith("./"):
                # Local composite action resolution
                if repo_root is not None:
                    _resolve_local_composite_action(
                        uses_val,
                        with_map,
                        step_tainted_env,
                        tainted_inputs,
                        triggers,
                        has_write_perms,
                        repo_root,
                        visited,
                        findings,
                        seen_keys,
                    )
            elif "@" in uses_val:
                action_name, ref = uses_val.rsplit("@", 1)
                if not SHA40_RE.match(ref):
                    add(
                        "CI001",
                        uses_line,
                        f"Action '{action_name}' is pinned to mutable ref '@{ref}' instead of a 40-char commit SHA.",
                        raw_ev,
                    )
                low_action = action_name.lower()
                # CI003 & CI014: actions/checkout
                if low_action == "actions/checkout":
                    if "pull_request_target" in triggers and with_map is not None:
                        ref_in = with_map.get("ref")
                        if isinstance(ref_in, ScalarNode) and UNTRUSTED_PR_REF_RE.search(ref_in.as_str()):
                            add(
                                "CI003",
                                ref_in.line,
                                "pull_request_target workflow checks out untrusted pull request head ref/SHA.",
                                f"ref: {ref_in.as_str()}",
                            )
                    is_priv_or_untrusted = has_write_perms or bool(triggers & PRIVILEGED_UNTRUSTED_TRIGGERS)
                    if is_priv_or_untrusted:
                        pc_node = with_map.get("persist-credentials") if with_map is not None else None
                        pc_bool = pc_node.as_bool() if isinstance(pc_node, ScalarNode) else None
                        if pc_bool is not False:
                            add(
                                "CI014",
                                uses_line,
                                "actions/checkout omits 'persist-credentials: false' in a privileged or untrusted-trigger workflow.",
                                raw_ev,
                            )
                # CI011: actions/cache on privileged untrusted triggers
                if low_action == "actions/cache" and (triggers & PRIVILEGED_UNTRUSTED_TRIGGERS):
                    add(
                        "CI011",
                        uses_line,
                        "actions/cache used on privileged untrusted trigger (pull_request_target/workflow_run/issue_comment).",
                        raw_ev,
                    )
                # CI010: workflow_run artifact download
                if ("download-artifact" in low_action) and ("workflow_run" in triggers):
                    add(
                        "CI010",
                        uses_line,
                        "workflow_run downloads untrusted artifact from triggering workflow; treat contents as untrusted.",
                        raw_ev,
                    )
                # CI002: actions/github-script taint tracking
                if low_action == "actions/github-script" and with_map is not None:
                    script_node = with_map.get("script")
                    if isinstance(script_node, ScalarNode):
                        for hit in analyze_github_script(script_node.iter_lines(), step_tainted_env, tainted_inputs):
                            add("CI002", hit.line_no, hit.message, hit.evidence)

        # Step run:
        run_node = step.get("run")
        if isinstance(run_node, ScalarNode):
            run_lines = run_node.iter_lines()
            cmd_blocks.extend(run_lines)
            # CI002: ${{ }} & env taint tracking
            for hit in analyze_run_script(run_lines, step_tainted_env, tainted_inputs):
                add("CI002", hit.line_no, hit.message, hit.evidence)
            # CI013: GITHUB_ENV / GITHUB_PATH injection
            for ln_no, ln_text in run_lines:
                stripped = ln_text.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if GITHUB_ENV_WRITE_RE.search(stripped):
                    is_tainted = False
                    for expr in extract_expressions(stripped):
                        if find_untrusted_context(expr):
                            is_tainted = True
                            break
                    if not is_tainted:
                        for vname in step_tainted_env:
                            if re.search(rf"\$\{{?{re.escape(vname)}\}}?", stripped):
                                is_tainted = True
                                break
                    if is_tainted:
                        add(
                            "CI013",
                            ln_no,
                            "Untrusted expression or tainted variable written directly to GITHUB_ENV or GITHUB_PATH.",
                            stripped,
                        )


def _extract_tainted_with_inputs(
    with_map: Optional[MappingNode],
    caller_tainted_env: Dict[str, str],
    caller_tainted_inputs: Dict[str, str],
) -> Dict[str, str]:
    if with_map is None:
        return {}
    raw_with = _extract_env_dict(with_map)
    return classify_env_taint(raw_with, inherited=None, tainted_inputs=caller_tainted_inputs) | {
        k: caller_tainted_env[m]
        for k, v in raw_with.items()
        for expr in extract_expressions(v)
        for m in re.findall(r"\benv\.([A-Za-z_][A-Za-z0-9_]*)\b", expr)
        if m in caller_tainted_env
    }


def _resolve_local_composite_action(
    uses_val: str,
    with_map: Optional[MappingNode],
    caller_tainted_env: Dict[str, str],
    caller_tainted_inputs: Dict[str, str],
    triggers: Set[str],
    has_write_perms: bool,
    repo_root: Path,
    visited: Set[Path],
    findings: List[Finding],
    seen_keys: Set[Tuple[str, str, int, str]],
) -> None:
    try:
        action_dir = (repo_root / uses_val).resolve()
        action_dir.relative_to(repo_root.resolve())
    except (OSError, ValueError):
        return
    action_file: Optional[Path] = None
    if action_dir.is_file():
        action_file = action_dir
    else:
        for cand in ("action.yml", "action.yaml"):
            cf = action_dir / cand
            if cf.is_file():
                action_file = cf
                break
    if action_file is None or action_file in visited:
        return
    visited.add(action_file)
    try:
        content = action_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    lines = content.splitlines()
    ignores = _parse_inline_ignores(lines)
    root = parse_yaml(content)
    if not isinstance(root, MappingNode):
        return
    runs = root.get("runs")
    if not isinstance(runs, MappingNode):
        return
    using = runs.get("using")
    if not (isinstance(using, ScalarNode) and using.as_str().strip().lower() == "composite"):
        return
    steps_node = runs.get("steps")
    if not isinstance(steps_node, SequenceNode):
        return

    child_tainted_inputs = _extract_tainted_with_inputs(with_map, caller_tainted_env, caller_tainted_inputs)
    cmd_blocks: List[Tuple[int, str]] = []
    _audit_github_steps(
        steps_node,
        triggers,
        has_write_perms,
        caller_tainted_env,
        child_tainted_inputs,
        lines,
        ignores,
        str(action_file),
        findings,
        seen_keys,
        cmd_blocks,
        repo_root,
        visited,
    )
    _check_common(lines, ignores, "github", str(action_file), findings, cmd_blocks, seen_keys)


def _audit_github(
    content: str,
    lines: Sequence[str],
    ignores: Dict[int, Set[str]],
    file_path: str,
    findings: List[Finding],
    seen_keys: Set[Tuple[str, str, int, str]],
    repo_root: Optional[Path] = None,
    visited: Optional[Set[Path]] = None,
    caller_ctx: Optional[_CallerContext] = None,
) -> None:
    if visited is None:
        visited = set()
    if file_path and not file_path.startswith("<"):
        try:
            visited.add(Path(file_path).resolve())
        except OSError:
            pass
    if repo_root is None:
        repo_root = _find_repo_root(file_path)

    root = parse_yaml(content)
    if not isinstance(root, MappingNode):
        return

    def add(rule_id: str, line_no: int, message: str, evidence: str = "") -> None:
        _add(findings, ignores, lines, rule_id, "github", file_path, line_no, message, evidence, seen_keys)

    triggers = _extract_gha_triggers_ast(root)
    if caller_ctx is not None:
        triggers |= caller_ctx.triggers

    # Top-level permissions
    perm_node = root.get("permissions")
    wf_has_write = caller_ctx.has_write_perms if caller_ctx is not None else False
    if perm_node is None:
        if caller_ctx is None:
            add(
                "CI005",
                1,
                "Workflow does not declare a top-level permissions: block, inheriting repository default token permissions.",
                lines[0].strip() if lines else "",
            )
    else:
        wf_has_write = _audit_permissions_node(perm_node, root.key_line("permissions"), triggers, add) or wf_has_write

    tainted_inputs = caller_ctx.tainted_inputs if caller_ctx is not None else {}
    wf_env = _extract_env_dict(root.get("env"))
    wf_tainted_env = classify_env_taint(wf_env, inherited=None, tainted_inputs=tainted_inputs)

    cmd_blocks: List[Tuple[int, str]] = []

    # Check CI025 (ARTEX toJSON(secrets) or /app/data/tasks/) across all workflow lines
    for idx, raw in enumerate(lines):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if ARTEX_TOJSON_SECRETS_RE.search(stripped):
            add(
                "CI025",
                idx + 1,
                "Bulk serialization of all secrets via toJSON(secrets) detected.",
                stripped,
            )
        elif ARTEX_TASK_PATH_RE.search(stripped):
            add(
                "CI025",
                idx + 1,
                "Suspicious /app/data/tasks/ exfiltration path detected.",
                stripped,
            )

    jobs_node = root.get("jobs")
    if isinstance(jobs_node, MappingNode):
        for job_key, job_val in jobs_node.pairs:
            if not isinstance(job_val, MappingNode):
                continue

            job_has_write = wf_has_write
            jperm = job_val.get("permissions")
            if jperm is not None:
                job_has_write = _audit_permissions_node(jperm, job_val.key_line("permissions"), triggers, add) or job_has_write

            job_env = _extract_env_dict(job_val.get("env"))
            job_tainted_env = classify_env_taint(job_env, inherited=wf_tainted_env, tainted_inputs=tainted_inputs)

            # Reusable workflow call at job level: uses:
            juses = job_val.get("uses")
            if isinstance(juses, ScalarNode):
                uval = juses.as_str().strip()
                if uval.startswith("./"):
                    if repo_root is not None:
                        try:
                            target_wf = (repo_root / uval).resolve()
                            target_wf.relative_to(repo_root.resolve())
                        except (OSError, ValueError):
                            target_wf = None
                        if target_wf is not None and target_wf.is_file() and target_wf not in visited:
                            sec_node = job_val.get("secrets")
                            inherit_sec = isinstance(sec_node, ScalarNode) and sec_node.as_str().strip().lower() == "inherit"
                            jwith = job_val.get("with")
                            child_inputs = _extract_tainted_with_inputs(
                                jwith if isinstance(jwith, MappingNode) else None,
                                job_tainted_env,
                                tainted_inputs,
                            )
                            try:
                                child_content = target_wf.read_text(encoding="utf-8", errors="replace")
                                child_lines = child_content.splitlines()
                                child_ignores = _parse_inline_ignores(child_lines)
                                _audit_github(
                                    child_content,
                                    child_lines,
                                    child_ignores,
                                    str(target_wf),
                                    findings,
                                    seen_keys,
                                    repo_root=repo_root,
                                    visited=visited,
                                    caller_ctx=_CallerContext(
                                        triggers=set(triggers),
                                        has_write_perms=job_has_write,
                                        inherit_secrets=inherit_sec,
                                        tainted_inputs=child_inputs,
                                        caller_file=file_path,
                                    ),
                                )
                            except OSError:
                                pass
                elif "@" in uval:
                    wf_name, wf_ref = uval.rsplit("@", 1)
                    if not SHA40_RE.match(wf_ref):
                        add(
                            "CI001",
                            juses.line,
                            f"Reusable workflow '{wf_name}' is pinned to mutable ref '@{wf_ref}' instead of a 40-char commit SHA.",
                            f"uses: {uval}",
                        )

            # runs-on checks (CI007, CI026)
            for rline, rlabel in _extract_runs_on_labels(job_val.get("runs-on")):
                if rlabel.lower() == "self-hosted" and (triggers & UNTRUSTED_TRIGGERS):
                    add(
                        "CI007",
                        rline,
                        "Self-hosted runner exposed to untrusted pull_request / pull_request_target / issue_comment trigger.",
                        f"runs-on: {rlabel}",
                    )
                if DISPOSABLE_GRW_RUNNER_RE.match(rlabel):
                    add(
                        "CI026",
                        rline,
                        f"Suspicious disposable self-hosted runner label '{rlabel}' (grw<digits> pattern).",
                        f"runs-on: {rlabel}",
                    )

            # container & services (CI015)
            cnode = job_val.get("container")
            if isinstance(cnode, ScalarNode) and _is_unpinned_image(cnode.as_str()):
                add(
                    "CI015",
                    cnode.line,
                    f"Job container image '{cnode.as_str()}' uses :latest or omits a pinned version tag/digest.",
                    f"container: {cnode.as_str()}",
                )
            elif isinstance(cnode, MappingNode):
                cimg = cnode.get("image")
                if isinstance(cimg, ScalarNode) and _is_unpinned_image(cimg.as_str()):
                    add(
                        "CI015",
                        cimg.line,
                        f"Job container image '{cimg.as_str()}' uses :latest or omits a pinned version tag/digest.",
                        f"image: {cimg.as_str()}",
                    )
            snode = job_val.get("services")
            if isinstance(snode, MappingNode):
                for _, sval in snode.pairs:
                    if isinstance(sval, MappingNode):
                        simg = sval.get("image")
                        if isinstance(simg, ScalarNode) and _is_unpinned_image(simg.as_str()):
                            add(
                                "CI015",
                                simg.line,
                                f"Service container image '{simg.as_str()}' uses :latest or omits a pinned version tag/digest.",
                                f"image: {simg.as_str()}",
                            )

            # Steps
            steps_node = job_val.get("steps")
            if isinstance(steps_node, SequenceNode):
                _audit_github_steps(
                    steps_node,
                    triggers,
                    job_has_write,
                    job_tainted_env,
                    tainted_inputs,
                    lines,
                    ignores,
                    file_path,
                    findings,
                    seen_keys,
                    cmd_blocks,
                    repo_root,
                    visited,
                )

    _check_common(lines, ignores, "github", file_path, findings, cmd_blocks, seen_keys)


def _audit_gitlab(
    content: str,
    lines: Sequence[str],
    ignores: Dict[int, Set[str]],
    file_path: str,
    findings: List[Finding],
    seen_keys: Set[Tuple[str, str, int, str]],
) -> None:
    root = parse_yaml(content)
    if not isinstance(root, MappingNode):
        return

    def add(rule_id: str, line_no: int, message: str, evidence: str = "") -> None:
        _add(findings, ignores, lines, rule_id, "gitlab", file_path, line_no, message, evidence, seen_keys)

    cmd_blocks: List[Tuple[int, str]] = []

    def _check_img(node: Optional[YamlNode]) -> None:
        if isinstance(node, ScalarNode):
            val = node.as_str().strip()
            if _is_unpinned_image(val):
                add("CI015", node.line, f"GitLab CI image '{val}' uses :latest or omits a pinned version tag/digest.", f"image: {val}")
        elif isinstance(node, MappingNode):
            n = node.get("name")
            if isinstance(n, ScalarNode) and _is_unpinned_image(n.as_str().strip()):
                add("CI015", n.line, f"GitLab CI image '{n.as_str().strip()}' uses :latest or omits a pinned version tag/digest.", f"name: {n.as_str().strip()}")

    def _check_services(node: Optional[YamlNode]) -> None:
        if not isinstance(node, SequenceNode):
            return
        for item in node.items:
            val = ""
            ln = item.line
            if isinstance(item, ScalarNode):
                val = item.as_str().strip()
            elif isinstance(item, MappingNode):
                n = item.get("name")
                if isinstance(n, ScalarNode):
                    val = n.as_str().strip()
                    ln = n.line
            if "docker:" in val.lower() and "dind" in val.lower():
                add("CI016", ln, f"Privileged Docker-in-Docker service '{val}' configured in GitLab CI.", f"- {val}")

    def _check_vars(node: Optional[YamlNode]) -> None:
        if not isinstance(node, MappingNode):
            return
        for k_node, v_node in node.pairs:
            k = k_node.as_str().strip()
            v = v_node.as_str().strip() if isinstance(v_node, ScalarNode) else ""
            if k == "DOCKER_TLS_CERTDIR" and v == "":
                add("CI016", k_node.line, "DOCKER_TLS_CERTDIR is empty, disabling TLS on Docker-in-Docker daemon.", 'DOCKER_TLS_CERTDIR: ""')

    # Global image, services, variables, include
    _check_img(root.get("image"))
    _check_services(root.get("services"))
    _check_vars(root.get("variables"))

    inc = root.get("include")
    inc_items: List[YamlNode] = []
    if isinstance(inc, SequenceNode):
        inc_items = inc.items
    elif inc is not None:
        inc_items = [inc]
    for item in inc_items:
        if isinstance(item, ScalarNode):
            val = item.as_str().strip()
            if val.startswith("http://") or (val.startswith("https://") and any(f"/{b}/" in val.lower() for b in GITLAB_MUTABLE_REFS)):
                add("CI019", item.line, f"Unpinned or insecure remote include '{val}' in GitLab CI.", val)
        elif isinstance(item, MappingNode):
            rem = item.get("remote")
            if isinstance(rem, ScalarNode):
                rval = rem.as_str().strip()
                if rval.startswith("http://") or any(f"/{b}/" in rval.lower() for b in GITLAB_MUTABLE_REFS):
                    add("CI019", rem.line, f"Unpinned or insecure remote include '{rval}' in GitLab CI.", f"remote: {rval}")
            if item.contains("project"):
                ref_node = item.get("ref")
                if not isinstance(ref_node, ScalarNode):
                    add("CI019", item.line, "GitLab CI project include omits a pinned commit SHA ref.", "include: project without ref")
                else:
                    rval = ref_node.as_str().strip()
                    if rval.lower() in GITLAB_MUTABLE_REFS or not SHA40_RE.match(rval):
                        if not re.match(r"^v?\d+\.\d+\.\d+$", rval):
                            add("CI019", ref_node.line, f"GitLab CI project include uses mutable ref '{rval}' instead of a commit SHA or exact tag.", f"ref: {rval}")

    # Jobs
    reserved = {"stages", "image", "services", "variables", "include", "default", "workflow", "cache", "before_script", "after_script"}
    for k_node, v_node in root.pairs:
        job_name = k_node.as_str()
        if job_name.startswith(".") or job_name in reserved or not isinstance(v_node, MappingNode):
            continue

        _check_img(v_node.get("image"))
        _check_services(v_node.get("services"))
        _check_vars(v_node.get("variables"))

        stage_node = v_node.get("stage")
        stage_val = stage_node.as_str() if isinstance(stage_node, ScalarNode) else ""
        is_security_job = bool(GITLAB_SECURITY_JOB_RE.search(job_name) or GITLAB_SECURITY_JOB_RE.search(stage_val))
        if is_security_job:
            af = v_node.get("allow_failure")
            if isinstance(af, ScalarNode) and af.as_bool() is True:
                add("CI017", af.line, f"Security/compliance job '{job_name}' sets allow_failure: true, allowing failures to be bypassed.", "allow_failure: true")

        is_deploy_job = bool(GITLAB_DEPLOY_JOB_RE.search(job_name) or GITLAB_DEPLOY_JOB_RE.search(stage_val))
        if is_deploy_job and not (v_node.contains("rules") or v_node.contains("only") or v_node.contains("except")):
            add("CI020", k_node.line, f"Deploy/release job '{job_name}' lacks rules:/only: branch or tag protection.", f"{job_name}:")

        art = v_node.get("artifacts")
        if isinstance(art, MappingNode):
            paths_node = art.get("paths")
            if isinstance(paths_node, SequenceNode):
                for pitem in paths_node.items:
                    if isinstance(pitem, ScalarNode):
                        pval = pitem.as_str().strip()
                        if GITLAB_SENSITIVE_ARTIFACT_RE.search(pval):
                            add("CI020", pitem.line, f"Job '{job_name}' publishes overly broad or sensitive artifact path '{pval}'.", f"- {pval}")

        for skey in ("before_script", "script", "after_script"):
            snode = v_node.get(skey)
            script_scalars: List[ScalarNode] = []
            if isinstance(snode, ScalarNode):
                script_scalars = [snode]
            elif isinstance(snode, SequenceNode):
                script_scalars = [x for x in snode.items if isinstance(x, ScalarNode)]
            for sc in script_scalars:
                for ln_no, ln_text in sc.iter_lines():
                    cmd_blocks.append((ln_no, ln_text))
                    stripped = ln_text.strip()
                    if stripped and not stripped.startswith("#") and GITLAB_SECRET_ECHO_RE.search(stripped):
                        add("CI018", ln_no, "Sensitive GitLab CI variable potentially echoed to job logs.", stripped)

    _check_common(lines, ignores, "gitlab", file_path, findings, cmd_blocks, seen_keys)


def _audit_circleci(
    content: str,
    lines: Sequence[str],
    ignores: Dict[int, Set[str]],
    file_path: str,
    findings: List[Finding],
    seen_keys: Set[Tuple[str, str, int, str]],
) -> None:
    root = parse_yaml(content)
    if not isinstance(root, MappingNode):
        return

    def add(rule_id: str, line_no: int, message: str, evidence: str = "") -> None:
        _add(findings, ignores, lines, rule_id, "circleci", file_path, line_no, message, evidence, seen_keys)

    cmd_blocks: List[Tuple[int, str]] = []

    # Orbs (CI021)
    orbs = root.get("orbs")
    if isinstance(orbs, MappingNode):
        for _, v_node in orbs.pairs:
            if isinstance(v_node, ScalarNode):
                orb_val = v_node.as_str().strip()
                if "@" in orb_val:
                    _, ver = orb_val.rsplit("@", 1)
                    if not re.match(r"^\d+\.\d+\.\d+$", ver):
                        add("CI021", v_node.line, f"CircleCI orb '{orb_val}' is not pinned to an exact major.minor.patch version.", orb_val)

    # Executors & Jobs (CI015, CI023)
    for section in ("executors", "jobs"):
        sec_node = root.get(section)
        if not isinstance(sec_node, MappingNode):
            continue
        for _, jnode in sec_node.pairs:
            if not isinstance(jnode, MappingNode):
                continue
            docker_node = jnode.get("docker")
            if isinstance(docker_node, SequenceNode):
                for d in docker_node.items:
                    if isinstance(d, MappingNode):
                        img = d.get("image")
                        if isinstance(img, ScalarNode) and _is_unpinned_image(img.as_str()):
                            add("CI015", img.line, f"CircleCI Docker image '{img.as_str()}' uses :latest or omits a pinned version tag/digest.", f"image: {img.as_str()}")
            steps_node = jnode.get("steps")
            if isinstance(steps_node, SequenceNode):
                for st in steps_node.items:
                    if isinstance(st, ScalarNode) and st.as_str().strip() == "add_ssh_keys":
                        add("CI023", st.line, "CircleCI add_ssh_keys used without explicit fingerprints scoping.", "- add_ssh_keys")
                    elif isinstance(st, MappingNode):
                        if st.contains("add_ssh_keys"):
                            ak = st.get("add_ssh_keys")
                            if not (isinstance(ak, MappingNode) and ak.contains("fingerprints")):
                                add("CI023", st.key_line("add_ssh_keys"), "CircleCI add_ssh_keys used without explicit fingerprints scoping.", "add_ssh_keys")
                        rnode = st.get("run")
                        if isinstance(rnode, ScalarNode):
                            cmd_blocks.extend(rnode.iter_lines())
                        elif isinstance(rnode, MappingNode):
                            cnode = rnode.get("command")
                            if isinstance(cnode, ScalarNode):
                                cmd_blocks.extend(cnode.iter_lines())

    # Workflows (CI022)
    wfs = root.get("workflows")
    if isinstance(wfs, MappingNode):
        for wf_k, wf_v in wfs.pairs:
            if wf_k.as_str() == "version" or not isinstance(wf_v, MappingNode):
                continue
            wjobs = wf_v.get("jobs")
            if not isinstance(wjobs, SequenceNode):
                continue
            for wj in wjobs.items:
                if not isinstance(wj, MappingNode):
                    continue
                for _, jcfg in wj.pairs:
                    if isinstance(jcfg, MappingNode) and jcfg.contains("context") and not jcfg.contains("filters"):
                        add("CI022", jcfg.key_line("context"), "CircleCI workflow job attaches a secret context without branch/tag filters.", "context without filters")

    for line_no, cmd in cmd_blocks:
        stripped = cmd.strip()
        if stripped and not stripped.startswith("#") and CIRCLECI_UNSAFE_EVAL_RE.search(stripped):
            add("CI023", line_no, "Untrusted CircleCI variable passed to eval or subshell (-c).", stripped)

    _check_common(lines, ignores, "circleci", file_path, findings, cmd_blocks, seen_keys)


def audit_content(
    content: str,
    file_path: str = "<stdin>",
    platform: str = "auto",
    ignore_rules: Optional[Set[str]] = None,
    repo_root: Optional[Path] = None,
) -> Tuple[Optional[str], List[Finding]]:
    detected = detect_platform(file_path, content, forced=platform)
    if detected is None:
        return None, []
    lines = content.splitlines()
    ignores = _parse_inline_ignores(lines)
    findings: List[Finding] = []
    seen_keys: Set[Tuple[str, str, int, str]] = set()

    if detected == "github":
        _audit_github(content, lines, ignores, file_path, findings, seen_keys, repo_root=repo_root)
    elif detected == "gitlab":
        _audit_gitlab(content, lines, ignores, file_path, findings, seen_keys)
    elif detected == "circleci":
        _audit_circleci(content, lines, ignores, file_path, findings, seen_keys)
    elif detected == "azure":
        root = parse_yaml(content)
        audit_azure(
            root,
            lines,
            lambda rid, plat, ln, msg, ev: _add(findings, ignores, lines, rid, plat, file_path, ln, msg, ev, seen_keys),
            lambda cmds: _check_common(lines, ignores, "azure", file_path, findings, cmds, seen_keys),
            _is_unpinned_image,
        )
    elif detected == "bitbucket":
        root = parse_yaml(content)
        audit_bitbucket(
            root,
            lines,
            lambda rid, plat, ln, msg, ev: _add(findings, ignores, lines, rid, plat, file_path, ln, msg, ev, seen_keys),
            lambda cmds: _check_common(lines, ignores, "bitbucket", file_path, findings, cmds, seen_keys),
            _is_unpinned_image,
        )

    if ignore_rules:
        upper = {r.upper() for r in ignore_rules}
        findings = [f for f in findings if f.rule_id.upper() not in upper]

    return detected, sort_findings(findings)


def discover_workflow_files(paths: Sequence[str], platform: str = "auto") -> List[Path]:
    discovered: List[Path] = []
    seen: Set[Path] = set()
    skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Target path not found: {raw}")
        if p.is_file():
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                discovered.append(p)
        elif p.is_dir():
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in skip_dirs)
                for fname in sorted(files):
                    if not fname.lower().endswith((".yml", ".yaml")):
                        continue
                    fp = Path(root) / fname
                    rp = fp.resolve()
                    if rp in seen:
                        continue
                    # Skip composite action files during top-level walk (resolved via caller workflows)
                    norm_fp = str(fp).replace("\\", "/").lower()
                    if "/.github/actions/" in norm_fp:
                        continue
                    try:
                        txt = fp.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    if detect_platform(str(fp), txt, forced=platform) is not None:
                        seen.add(rp)
                        discovered.append(fp)
    return discovered


def load_baseline(path: str) -> Set[str]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("fingerprints"), list):
        return {str(x) for x in data["fingerprints"]}
    if isinstance(data, list):
        return {str(x) for x in data}
    return set()


def save_baseline(path: str, findings: Iterable[Finding]) -> None:
    fps = sorted({f.fingerprint() for f in findings})
    payload = {"schema": "remmap-ci-audit-baseline/1", "fingerprints": fps}
    Path(path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def audit_paths(
    paths: Sequence[str],
    platform: str = "auto",
    baseline_path: Optional[str] = None,
    ignore_rules: Optional[Set[str]] = None,
    changed_since: Optional[str] = None,
) -> Dict[str, Any]:
    files = discover_workflow_files(paths, platform=platform)
    if changed_since:
        first_p = Path(paths[0]).resolve() if paths else Path(".").resolve()
        cwd = str(first_p.parent if first_p.is_file() else first_p)
        changed_set = get_changed_files_since(changed_since, cwd=cwd)
        files = [fp for fp in files if fp.resolve() in changed_set]

    baseline_fps = load_baseline(baseline_path) if baseline_path else set()
    all_findings: List[Finding] = []
    suppressed_baseline = 0
    scanned: List[Dict[str, str]] = []

    for fp in files:
        content = fp.read_text(encoding="utf-8", errors="replace")
        detected, fnds = audit_content(
            content,
            file_path=str(fp),
            platform=platform,
            ignore_rules=ignore_rules,
        )
        if detected is None:
            continue
        scanned.append({"file": str(fp), "platform": detected})
        for f in fnds:
            if baseline_fps and f.fingerprint() in baseline_fps:
                suppressed_baseline += 1
                continue
            all_findings.append(f)

    sorted_findings = sort_findings(all_findings)
    return {
        "files_scanned": len(scanned),
        "scanned": scanned,
        "suppressed_by_baseline": suppressed_baseline,
        "findings": sorted_findings,
    }
