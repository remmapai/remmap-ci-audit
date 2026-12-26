"""Deterministic offline CI/CD workflow parser and rule engine (Python 3.9+ stdlib)."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .rules import Finding, RULES, sort_findings

IGNORE_RE = re.compile(r"#\s*remmap-ci-audit:\s*ignore(?:\s+([A-Za-z0-9_,\s-]+))?", re.IGNORECASE)
FULL_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")

UNTRUSTED_GHA_EXPR_RE = re.compile(
    r"\$\{\{\s*("
    r"github\.head_ref"
    r"|github\.event\.issue\.(?:title|body)"
    r"|github\.event\.pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)"
    r"|github\.event\.comment\.body"
    r"|github\.event\.review\.body"
    r"|github\.event\.review_comment\.body"
    r"|github\.event\.discussion\.(?:title|body)"
    r"|github\.event\.head_commit\.(?:message|author\.name|author\.email)"
    r"|github\.event\.commits\[[^\]]*\]\.(?:message|author\.name|author\.email)"
    r"|github\.event\.pages\[[^\]]*\]\.page_name"
    r"|github\.event\.workflow_run\.(?:head_branch|head_commit\.message|head_repository\.full_name)"
    r")\s*\}\}"
)

PR_HEAD_REF_RE = re.compile(
    r"(github\.event\.pull_request\.head\.(?:sha|ref)|refs/pull/\$\{\{[^}]*\}\}/(?:merge|head)|github\.head_ref)"
)

REMOTE_PIPE_SH_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n|;&]*\|\s*(?:sudo\s+)?(?:env\s+)?(?:sh|bash|zsh|dash|ksh|ash|python3?|perl|ruby|node|pwsh|powershell)\b",
    re.IGNORECASE,
)

POWERSHELL_IEX_RE = re.compile(
    r"\b(?:iwr|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b",
    re.IGNORECASE,
)

TLS_DISABLE_PATTERNS = [
    (re.compile(r"\bcurl\b[^\n]*(?:\s-k(?:\s|$)|\s--insecure\b)"), "curl with -k/--insecure"),
    (re.compile(r"\bwget\b[^\n]*--no-check-certificate\b"), "wget with --no-check-certificate"),
    (re.compile(r"\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0['\"]?"), "NODE_TLS_REJECT_UNAUTHORIZED=0"),
    (re.compile(r"\bGIT_SSL_NO_VERIFY\s*=\s*['\"]?(?:true|1)['\"]?", re.IGNORECASE), "GIT_SSL_NO_VERIFY=true"),
    (re.compile(r"\bgit\s+config\b[^\n]*http\.sslVerify\s+false\b", re.IGNORECASE), "git http.sslVerify false"),
    (re.compile(r"\bnpm\s+config\s+set\s+strict-ssl\s+false\b", re.IGNORECASE), "npm strict-ssl false"),
    (re.compile(r"\bPIP_TRUSTED_HOST\s*="), "PIP_TRUSTED_HOST"),
]

HARDCODED_SECRET_PATTERNS = [
    (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"), "GitHub classic personal access token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "GitHub fine-grained personal access token"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key ID"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "Slack token"),
    (re.compile(r"\bsk-(?:live|proj|ant-api03)-[A-Za-z0-9_-]{20,}\b"), "API secret key"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "PEM private key"),
]

SECRET_PRINT_PATTERNS = [
    (re.compile(r"\b(?:echo|printf)\b[^\n]*\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}"), "echo/printf of GitHub secret expression"),
    (re.compile(r"\b(?:echo|printf)\b[^\n]*\$\{?(?:[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*)\}?"), "echo/printf of secret-like environment variable"),
    (re.compile(r"^\s*(?:env|printenv)\s*(?:$|[|;>&])"), "unfiltered env/printenv dump"),
    (re.compile(r"\bcurl\b[^\n]*[?&][^=\s]+=\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}"), "secret passed in curl URL query string"),
]

GITLAB_SECRET_PRINT_RE = re.compile(
    r"\b(?:echo|printf)\b[^\n]*\$\{?(?:CI_JOB_TOKEN|CI_REGISTRY_PASSWORD|CI_DEPLOY_PASSWORD|CI_REPOSITORY_URL)\b"
)

GITHUB_ENV_PATH_WRITE_RE = re.compile(r">>\s*\"?\$\{?GITHUB_(?:ENV|PATH)\}?\"?")

CIRCLECI_UNSAFE_EVAL_RE = re.compile(
    r"\b(?:eval|sh\s+-c|bash\s+-c)\b[^\n]*\$\{?(?:CIRCLE_PR_USERNAME|CIRCLE_BRANCH|CIRCLE_TAG|CIRCLE_PR_REPONAME)\b"
)

SENSITIVE_WRITE_SCOPES = {
    "contents",
    "packages",
    "actions",
    "security-events",
    "id-token",
    "deployments",
    "pages",
}

UNTRUSTED_TRIGGERS = {"pull_request", "pull_request_target", "issue_comment", "fork"}
PRIVILEGED_UNTRUSTED_TRIGGERS = {"pull_request_target", "workflow_run", "issue_comment"}

SECURITY_JOB_NAME_RE = re.compile(
    r"(?:sec|sast|dast|secret|audit|scan|compliance|vuln|trivy|semgrep|gitleaks|bandit|dependency)",
    re.IGNORECASE,
)
DEPLOY_JOB_NAME_RE = re.compile(
    r"(?:deploy|release|publish|prod|production)",
    re.IGNORECASE,
)

GHA_EXPR_OPEN = "$" + "{{"


def _strip_inline_comment(line: str) -> str:
    in_s = False
    in_d = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == "#" and not in_s and not in_d:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx].rstrip()
    return line.rstrip()


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _unquote(val: str) -> str:
    v = val.strip()
    if len(v) >= 2 and ((v[0] == '"' and v[-1] == '"') or (v[0] == "'" and v[-1] == "'")):
        return v[1:-1]
    return v


def _parse_inline_ignores(lines: Sequence[str]) -> Dict[int, Set[str]]:
    ignores: Dict[int, Set[str]] = {}
    for idx, raw in enumerate(lines, start=1):
        m = IGNORE_RE.search(raw)
        if not m:
            continue
        ids_raw = (m.group(1) or "").strip()
        if not ids_raw:
            rule_set = {"*"}
        else:
            rule_set = {tok.strip().upper() for tok in re.split(r"[,\s]+", ids_raw) if tok.strip()}
        ignores.setdefault(idx, set()).update(rule_set)
        if raw.lstrip().startswith("#"):
            nxt = idx + 1
            while nxt <= len(lines) and not lines[nxt - 1].strip():
                nxt += 1
            if nxt <= len(lines):
                ignores.setdefault(nxt, set()).update(rule_set)
    return ignores


def _is_ignored(ignores: Dict[int, Set[str]], line_no: int, rule_id: str) -> bool:
    s = ignores.get(line_no)
    if not s:
        return False
    return "*" in s or rule_id.upper() in s


def _is_unpinned_image(image_ref: str) -> bool:
    ref = _unquote(image_ref).strip()
    if not ref or ref.startswith("$") or GHA_EXPR_OPEN in ref:
        return False
    if "@sha256:" in ref:
        return False
    last_slash = ref.rfind("/")
    after_slash = ref[last_slash + 1 :] if last_slash != -1 else ref
    if ":" not in after_slash:
        return True
    tag = after_slash.split(":", 1)[1].strip().lower()
    return tag in ("", "latest", "main", "master", "edge", "nightly")


def detect_platform(file_path: str, content: str, forced: str = "auto") -> Optional[str]:
    if forced in ("github", "gitlab", "circleci"):
        return forced
    norm = file_path.replace("\\", "/").lower()
    base = os.path.basename(norm)
    if ".github/workflows/" in norm or base in ("action.yml", "action.yaml"):
        return "github"
    if ".circleci/" in norm or "circleci" in base:
        return "circleci"
    if ".gitlab-ci" in base or "gitlab-ci" in base:
        return "gitlab"
    has_on = bool(re.search(r"(?m)^(?:\"on\"|'on'|on)\s*:", content))
    has_jobs = bool(re.search(r"(?m)^jobs\s*:", content))
    if has_on and has_jobs:
        return "github"
    if re.search(r"(?m)^runs\s*:\s*$", content) and re.search(r"(?m)^\s+using\s*:\s*['\"]?composite", content):
        return "github"
    if re.search(r"(?m)^version\s*:\s*['\"]?2(?:\.1)?['\"]?\s*$", content) and (
        re.search(r"(?m)^(?:orbs|workflows|executors|jobs)\s*:", content)
    ):
        return "circleci"
    if re.search(r"(?m)^(?:stages|variables|default|workflow)\s*:", content) and re.search(
        r"(?m)^\s+script\s*:", content
    ):
        return "gitlab"
    if re.search(r"(?m)^\s+script\s*:", content) and (
        re.search(r"(?m)^\s+(?:stage|artifacts|allow_failure|services)\s*:", content)
    ):
        return "gitlab"
    return None


def _extract_command_blocks(lines: Sequence[str], key_names: Tuple[str, ...]) -> List[Tuple[int, str]]:
    out: List[Tuple[int, str]] = []
    key_re = re.compile(
        r"^(\s*)(?:-\s+)?(?:" + "|".join(re.escape(k) for k in key_names) + r")\s*:\s*(.*)$"
    )
    i = 0
    n = len(lines)
    while i < n:
        raw = lines[i]
        stripped = _strip_inline_comment(raw)
        m = key_re.match(stripped)
        if not m:
            i += 1
            continue
        base_indent = len(m.group(1))
        if raw.lstrip().startswith("- "):
            base_indent += 2
        rest = m.group(2).strip()
        if rest in ("|", "|-", "|+", ">", ">-", ">+"):
            i += 1
            block_indent: Optional[int] = None
            while i < n:
                ln = lines[i]
                if not ln.strip():
                    i += 1
                    continue
                ind = _indent_of(ln)
                if block_indent is None:
                    if ind <= base_indent:
                        break
                    block_indent = ind
                elif ind < block_indent:
                    break
                out.append((i + 1, ln.strip()))
                i += 1
            continue
        elif rest == "":
            i += 1
            while i < n:
                ln = lines[i]
                if not ln.strip() or ln.lstrip().startswith("#"):
                    i += 1
                    continue
                ind = _indent_of(ln)
                if ind <= base_indent:
                    break
                s = _strip_inline_comment(ln).strip()
                if s.startswith("- "):
                    out.append((i + 1, _unquote(s[2:].strip())))
                else:
                    out.append((i + 1, s))
                i += 1
            continue
        else:
            out.append((i + 1, _unquote(rest)))
            i += 1
    return out


def _add(
    findings: List[Finding],
    ignores: Dict[int, Set[str]],
    rule_id: str,
    platform: str,
    file_path: str,
    line: int,
    message: str,
    evidence: str,
) -> None:
    if _is_ignored(ignores, line, rule_id):
        return
    rule = RULES[rule_id]
    findings.append(
        Finding(
            rule_id=rule.id,
            severity=rule.severity,
            platform=platform,
            file=file_path,
            line=line,
            message=message,
            evidence=evidence.strip()[:200],
            remediation=rule.remediation,
            cwe=rule.cwe,
        )
    )


def _check_common(
    lines: Sequence[str],
    ignores: Dict[int, Set[str]],
    platform: str,
    file_path: str,
    findings: List[Finding],
    cmd_blocks: List[Tuple[int, str]],
) -> None:
    for line_no, raw in enumerate(lines, start=1):
        if raw.lstrip().startswith("#"):
            continue
        code = _strip_inline_comment(raw)
        if not code:
            continue
        for pat, desc in HARDCODED_SECRET_PATTERNS:
            if pat.search(code):
                _add(
                    findings,
                    ignores,
                    "CI012",
                    platform,
                    file_path,
                    line_no,
                    f"Hardcoded {desc} detected in workflow file.",
                    code,
                )
                break

    seen_xtrace_warned = False
    has_secret_ref = any("secrets." in ln or "SECRET" in ln or "TOKEN" in ln for ln in lines)
    for line_no, cmd in cmd_blocks:
        if cmd.lstrip().startswith("#"):
            continue
        for pat, desc in SECRET_PRINT_PATTERNS:
            if pat.search(cmd):
                _add(
                    findings,
                    ignores,
                    "CI008",
                    platform,
                    file_path,
                    line_no,
                    f"Potential secret leak to logs ({desc}).",
                    cmd,
                )
                break
        if has_secret_ref and not seen_xtrace_warned and re.search(r"\bset\s+-[a-zA-Z]*x", cmd):
            seen_xtrace_warned = True
            _add(
                findings,
                ignores,
                "CI008",
                platform,
                file_path,
                line_no,
                "Shell xtrace (set -x) enabled in workflow referencing secrets, which can print secret values to logs.",
                cmd,
            )

        if REMOTE_PIPE_SH_RE.search(cmd) or POWERSHELL_IEX_RE.search(cmd):
            _add(
                findings,
                ignores,
                "CI009",
                platform,
                file_path,
                line_no,
                "Unverified remote script piped directly to shell/interpreter.",
                cmd,
            )

        for pat, desc in TLS_DISABLE_PATTERNS:
            if pat.search(cmd):
                _add(
                    findings,
                    ignores,
                    "CI024",
                    platform,
                    file_path,
                    line_no,
                    f"TLS certificate verification disabled ({desc}).",
                    cmd,
                )
                break


def _extract_gha_triggers(lines: Sequence[str]) -> Set[str]:
    triggers: Set[str] = set()
    i = 0
    n = len(lines)
    while i < n:
        raw = lines[i]
        code = _strip_inline_comment(raw)
        m = re.match(r"^(?:\"on\"|'on'|on)\s*:\s*(.*)$", code)
        if m:
            rest = m.group(1).strip()
            if rest:
                cleaned = rest.strip("[]")
                for part in cleaned.split(","):
                    tok = _unquote(part.strip())
                    if tok:
                        triggers.add(tok)
                break
            i += 1
            while i < n:
                ln = lines[i]
                if not ln.strip() or ln.lstrip().startswith("#"):
                    i += 1
                    continue
                ind = _indent_of(ln)
                if ind == 0:
                    break
                s = _strip_inline_comment(ln).strip()
                if ind == 2:
                    if s.startswith("- "):
                        triggers.add(_unquote(s[2:].strip()))
                    elif ":" in s:
                        triggers.add(_unquote(s.split(":", 1)[0].strip()))
                i += 1
            break
        i += 1
    return triggers


def _audit_github(
    lines: Sequence[str],
    ignores: Dict[int, Set[str]],
    file_path: str,
    findings: List[Finding],
) -> None:
    is_composite_action = any(re.match(r"^runs\s*:", ln) for ln in lines) and not any(
        re.match(r"^jobs\s*:", ln) for ln in lines
    )
    triggers = _extract_gha_triggers(lines) if not is_composite_action else set()
    has_untrusted_trigger = bool(triggers & UNTRUSTED_TRIGGERS)
    has_priv_untrusted_trigger = bool(triggers & PRIVILEGED_UNTRUSTED_TRIGGERS)

    cmd_blocks = _extract_command_blocks(lines, ("run",))
    _check_common(lines, ignores, "github", file_path, findings, cmd_blocks)

    has_top_level_permissions = False
    write_scopes_all: List[Tuple[int, str]] = []
    i = 0
    n = len(lines)
    while i < n:
        raw = lines[i]
        code = _strip_inline_comment(raw)
        if not code:
            i += 1
            continue
        m_perm = re.match(r"^(\s*)permissions\s*:\s*(.*)$", code)
        if m_perm:
            p_ind = len(m_perm.group(1))
            p_val = _unquote(m_perm.group(2).strip())
            if p_ind == 0:
                has_top_level_permissions = True
            if p_val == "write-all":
                _add(
                    findings,
                    ignores,
                    "CI004",
                    "github",
                    file_path,
                    i + 1,
                    "Workflow/job grants permissions: write-all to GITHUB_TOKEN.",
                    code,
                )
            elif p_val == "":
                j = i + 1
                block_writes: List[Tuple[int, str]] = []
                while j < n:
                    ln = lines[j]
                    if not ln.strip() or ln.lstrip().startswith("#"):
                        j += 1
                        continue
                    j_ind = _indent_of(ln)
                    if j_ind <= p_ind:
                        break
                    sc = _strip_inline_comment(ln).strip()
                    if ":" in sc:
                        k, v = [x.strip() for x in sc.split(":", 1)]
                        if _unquote(v) == "write":
                            block_writes.append((j + 1, k))
                            write_scopes_all.append((j + 1, k))
                    j += 1
                sensitive = [k for _, k in block_writes if k in SENSITIVE_WRITE_SCOPES]
                if (has_priv_untrusted_trigger and sensitive) or len(block_writes) >= 3:
                    first_line = block_writes[0][0]
                    reason = (
                        f"Sensitive write scopes ({', '.join(sensitive)}) granted with untrusted trigger ({', '.join(sorted(triggers & PRIVILEGED_UNTRUSTED_TRIGGERS))})."
                        if (has_priv_untrusted_trigger and sensitive)
                        else f"Excessive write scopes ({len(block_writes)}: {', '.join(k for _, k in block_writes)}) granted in a single permissions block."
                    )
                    _add(findings, ignores, "CI006", "github", file_path, first_line, reason, code)
        i += 1


    # CI025: ARTEX / bulk secret exfiltration (toJSON(secrets) or /app/data/tasks/)
    # CI026: Disposable self-hosted runner labels matching grw<digits>
    artex_tojson_re = re.compile(r"toJSON\s*\(\s*secrets\s*\)", re.IGNORECASE)
    artex_task_path_re = re.compile(r"/app/data/tasks/", re.IGNORECASE)
    artex_runner_re = re.compile(
        r"^\s*runs-on\s*:\s*(?:\[[^\]]*\bgrw\d{2,}\b[^\]]*\]|['\"]?grw\d{2,}['\"]?\s*$)",
        re.IGNORECASE,
    )
    artex_runner_item_re = re.compile(r"^\s*-\s*['\"]?grw\d{2,}['\"]?\s*$", re.IGNORECASE)

    in_runs_on_list = False
    runs_on_indent = -1
    for line_no, raw in enumerate(lines, start=1):
        if raw.lstrip().startswith("#"):
            continue
        code = _strip_inline_comment(raw)
        if not code:
            continue
        ind = _indent_of(raw)
        if in_runs_on_list and ind <= runs_on_indent:
            in_runs_on_list = False

        if artex_tojson_re.search(code):
            _add(
                findings,
                ignores,
                "CI025",
                "github",
                file_path,
                line_no,
                "Bulk secret serialization via toJSON(secrets) detected (high-risk exfiltration / ARTEX AOF pattern).",
                code,
            )
        elif artex_task_path_re.search(code):
            _add(
                findings,
                ignores,
                "CI025",
                "github",
                file_path,
                line_no,
                "ARTEX Agentic Offensive Framework task output path (/app/data/tasks/) detected in workflow.",
                code,
            )

        if re.match(r"^\s*runs-on\s*:\s*$", code):
            in_runs_on_list = True
            runs_on_indent = ind
        elif artex_runner_re.match(code) or (in_runs_on_list and artex_runner_item_re.match(code)):
            _add(
                findings,
                ignores,
                "CI026",
                "github",
                file_path,
                line_no,
                "Suspicious disposable self-hosted runner label (grw<digits>) associated with ARTEX AOF supply-chain attacks.",
                code,
            )

    if not is_composite_action and not has_top_level_permissions:
        _add(
            findings,
            ignores,
            "CI005",
            "github",
            file_path,
            1,
            "GitHub Actions workflow does not declare a top-level permissions: block.",
            lines[0] if lines else "",
        )

    for line_no, cmd in cmd_blocks:
        if cmd.lstrip().startswith("#"):
            continue
        m_inj = UNTRUSTED_GHA_EXPR_RE.search(cmd)
        if m_inj:
            if GITHUB_ENV_PATH_WRITE_RE.search(cmd):
                _add(
                    findings,
                    ignores,
                    "CI013",
                    "github",
                    file_path,
                    line_no,
                    f"Untrusted expression '{m_inj.group(1)}' written to GITHUB_ENV or GITHUB_PATH.",
                    cmd,
                )
            else:
                _add(
                    findings,
                    ignores,
                    "CI002",
                    "github",
                    file_path,
                    line_no,
                    f"Untrusted expression '{m_inj.group(1)}' interpolated directly inside run: script.",
                    cmd,
                )

    has_download_artifact = False
    download_artifact_line = 0
    has_any_write = bool(write_scopes_all) or any("write-all" in ln for ln in lines)

    for idx, raw in enumerate(lines):
        line_no = idx + 1
        code = _strip_inline_comment(raw)
        if not code:
            continue

        m_uses = re.match(r"^\s*(?:-\s+)?uses\s*:\s*(.+)$", code)
        if m_uses:
            action_ref = _unquote(m_uses.group(1).strip())
            if action_ref.startswith("docker://"):
                img = action_ref[len("docker://") :]
                if _is_unpinned_image(img):
                    _add(
                        findings,
                        ignores,
                        "CI015",
                        "github",
                        file_path,
                        line_no,
                        f"Docker action image '{action_ref}' is not pinned to a version tag or digest.",
                        code,
                    )
            elif not action_ref.startswith("./") and not action_ref.startswith("../"):
                if "@" not in action_ref:
                    _add(
                        findings,
                        ignores,
                        "CI001",
                        "github",
                        file_path,
                        line_no,
                        f"Action '{action_ref}' has no version or commit SHA pin.",
                        code,
                    )
                else:
                    action_name, ref = action_ref.rsplit("@", 1)
                    if not FULL_SHA_RE.match(ref):
                        _add(
                            findings,
                            ignores,
                            "CI001",
                            "github",
                            file_path,
                            line_no,
                            f"Action '{action_name}' is pinned to mutable ref '@{ref}' instead of a 40-char commit SHA.",
                            code,
                        )
                    if action_name.lower() == "actions/checkout":
                        step_indent = _indent_of(raw)
                        has_persist_false = False
                        pr_head_line = 0
                        pr_head_ev = ""
                        j = idx + 1
                        while j < n:
                            ln = lines[j]
                            if not ln.strip() or ln.lstrip().startswith("#"):
                                j += 1
                                continue
                            j_ind = _indent_of(ln)
                            if j_ind <= step_indent or (
                                ln.lstrip().startswith("- ") and j_ind <= step_indent + 2
                            ):
                                break
                            sc = _strip_inline_comment(ln).strip()
                            if re.match(r"^persist-credentials\s*:\s*['\"]?false['\"]?$", sc, re.IGNORECASE):
                                has_persist_false = True
                            if re.match(r"^ref\s*:", sc) and PR_HEAD_REF_RE.search(sc):
                                pr_head_line = j + 1
                                pr_head_ev = sc
                            j += 1
                        if "pull_request_target" in triggers and pr_head_line:
                            _add(
                                findings,
                                ignores,
                                "CI003",
                                "github",
                                file_path,
                                pr_head_line,
                                "pull_request_target workflow checks out untrusted PR head ref/SHA.",
                                pr_head_ev,
                            )
                        if not has_persist_false and (has_any_write or has_priv_untrusted_trigger):
                            _add(
                                findings,
                                ignores,
                                "CI014",
                                "github",
                                file_path,
                                line_no,
                                "actions/checkout omits 'persist-credentials: false' in a privileged or untrusted-trigger workflow.",
                                code,
                            )
                    elif action_name.lower() == "actions/download-artifact":
                        has_download_artifact = True
                        download_artifact_line = line_no
                    elif action_name.lower() == "actions/cache" and has_priv_untrusted_trigger:
                        _add(
                            findings,
                            ignores,
                            "CI011",
                            "github",
                            file_path,
                            line_no,
                            "actions/cache used on privileged untrusted trigger (pull_request_target/workflow_run/issue_comment).",
                            code,
                        )

        m_runs = re.match(r"^\s*runs-on\s*:\s*(.+)$", code)
        if m_runs and has_untrusted_trigger:
            runs_val = m_runs.group(1)
            if "self-hosted" in runs_val.lower():
                _add(
                    findings,
                    ignores,
                    "CI007",
                    "github",
                    file_path,
                    line_no,
                    "Self-hosted runner used in workflow triggered by untrusted pull requests/comments.",
                    code,
                )

        m_img = re.match(r"^\s*(?:container|image)\s*:\s*([^\s{#]+)\s*$", code)
        if m_img:
            img_val = _unquote(m_img.group(1))
            if _is_unpinned_image(img_val):
                _add(
                    findings,
                    ignores,
                    "CI015",
                    "github",
                    file_path,
                    line_no,
                    f"Container image '{img_val}' uses :latest or has no pinned version tag/digest.",
                    code,
                )

    if "workflow_run" in triggers and has_download_artifact and cmd_blocks:
        _add(
            findings,
            ignores,
            "CI010",
            "github",
            file_path,
            download_artifact_line,
            "workflow_run downloads untrusted artifacts in a workflow that also executes shell run: commands.",
            lines[download_artifact_line - 1],
        )
    elif "workflow_run" in triggers:
        for line_no, cmd in cmd_blocks:
            if "gh run download" in cmd:
                _add(
                    findings,
                    ignores,
                    "CI010",
                    "github",
                    file_path,
                    line_no,
                    "workflow_run downloads untrusted artifacts via 'gh run download' inside a shell script.",
                    cmd,
                )


def _audit_gitlab(
    lines: Sequence[str],
    ignores: Dict[int, Set[str]],
    file_path: str,
    findings: List[Finding],
) -> None:
    cmd_blocks = _extract_command_blocks(lines, ("script", "before_script", "after_script"))
    _check_common(lines, ignores, "gitlab", file_path, findings, cmd_blocks)

    RESERVED = {
        "stages",
        "variables",
        "default",
        "workflow",
        "include",
        "image",
        "services",
        "before_script",
        "after_script",
        "cache",
        "spec",
    }

    current_job: Optional[str] = None
    job_start_line = 1
    job_has_rules_or_only = False

    def _flush_job() -> None:
        if current_job and not current_job.startswith(".") and DEPLOY_JOB_NAME_RE.search(current_job):
            if not job_has_rules_or_only:
                _add(
                    findings,
                    ignores,
                    "CI020",
                    "gitlab",
                    file_path,
                    job_start_line,
                    f"Deploy/release job '{current_job}' has no rules:/only: branch protection.",
                    lines[job_start_line - 1],
                )

    in_include = False
    in_artifacts_paths = False
    artifacts_indent = 0

    for idx, raw in enumerate(lines):
        line_no = idx + 1
        code = _strip_inline_comment(raw)
        if not code:
            continue
        ind = _indent_of(raw)

        if ind == 0 and ":" in code and not code.startswith("-"):
            _flush_job()
            key = _unquote(code.split(":", 1)[0].strip())
            in_include = key == "include"
            in_artifacts_paths = False
            if key not in RESERVED:
                current_job = key
                job_start_line = line_no
                job_has_rules_or_only = False
            else:
                current_job = None

        if re.search(r"docker\s*:\s*[^\s'\"]*dind", code, re.IGNORECASE) or "--privileged" in code:
            _add(
                findings,
                ignores,
                "CI016",
                "gitlab",
                file_path,
                line_no,
                "Privileged Docker-in-Docker (docker:dind or --privileged) detected in GitLab CI.",
                code,
            )
        if re.search(r"DOCKER_TLS_CERTDIR\s*:\s*(?:['\"]\s*['\"])\s*$", code):
            _add(
                findings,
                ignores,
                "CI016",
                "gitlab",
                file_path,
                line_no,
                "DOCKER_TLS_CERTDIR is set to empty string, disabling TLS for Docker-in-Docker.",
                code,
            )

        m_img = re.match(r"^\s*(?:-\s+)?(?:image|name)\s*:\s*([^\s{#]+)\s*$", code)
        if m_img:
            img_val = _unquote(m_img.group(1))
            if "dind" not in img_val.lower() and _is_unpinned_image(img_val):
                _add(
                    findings,
                    ignores,
                    "CI015",
                    "gitlab",
                    file_path,
                    line_no,
                    f"Container image '{img_val}' uses :latest or has no pinned version tag/digest.",
                    code,
                )

        if current_job and SECURITY_JOB_NAME_RE.search(current_job):
            if re.match(r"^\s+allow_failure\s*:\s*true\s*$", code, re.IGNORECASE):
                _add(
                    findings,
                    ignores,
                    "CI017",
                    "gitlab",
                    file_path,
                    line_no,
                    f"Security job '{current_job}' sets allow_failure: true.",
                    code,
                )

        if current_job and re.match(r"^\s+(?:rules|only)\s*:", code):
            job_has_rules_or_only = True

        if in_include:
            m_rem = re.match(r"^\s*(?:-\s+)?remote\s*:\s*(.+)$", code)
            if m_rem:
                url = _unquote(m_rem.group(1).strip())
                if url.startswith("http://") or any(
                    seg in url for seg in ("/main/", "/master/", "/HEAD/", "/-/raw/main/", "/-/raw/master/")
                ):
                    _add(
                        findings,
                        ignores,
                        "CI019",
                        "gitlab",
                        file_path,
                        line_no,
                        f"GitLab CI remote include '{url}' uses insecure HTTP or a mutable branch ref.",
                        code,
                    )
            m_ref = re.match(r"^\s*(?:-\s+)?ref\s*:\s*(.+)$", code)
            if m_ref:
                ref_val = _unquote(m_ref.group(1).strip())
                if ref_val.lower() in ("main", "master", "head", "develop", "dev"):
                    _add(
                        findings,
                        ignores,
                        "CI019",
                        "gitlab",
                        file_path,
                        line_no,
                        f"GitLab CI include uses mutable branch ref '{ref_val}' instead of a commit SHA or release tag.",
                        code,
                    )

        if re.match(r"^\s+paths\s*:\s*$", code):
            in_artifacts_paths = True
            artifacts_indent = ind
        elif in_artifacts_paths:
            if ind <= artifacts_indent:
                in_artifacts_paths = False
            else:
                m_p = re.match(r"^\s*-\s*(.+)$", code)
                if m_p:
                    pval = _unquote(m_p.group(1).strip())
                    if pval in (".", "*", "./", "**", ".env", ".env*"):
                        _add(
                            findings,
                            ignores,
                            "CI020",
                            "gitlab",
                            file_path,
                            line_no,
                            f"Overly broad or sensitive artifact path '{pval}' exported.",
                            code,
                        )

    _flush_job()

    for line_no, cmd in cmd_blocks:
        if cmd.lstrip().startswith("#"):
            continue
        if GITLAB_SECRET_PRINT_RE.search(cmd):
            _add(
                findings,
                ignores,
                "CI018",
                "gitlab",
                file_path,
                line_no,
                "Sensitive GitLab CI credential variable echoed in script.",
                cmd,
            )


def _audit_circleci(
    lines: Sequence[str],
    ignores: Dict[int, Set[str]],
    file_path: str,
    findings: List[Finding],
) -> None:
    cmd_blocks = _extract_command_blocks(lines, ("command",))
    _check_common(lines, ignores, "circleci", file_path, findings, cmd_blocks)

    in_orbs = False
    in_workflows = False
    n = len(lines)

    for idx, raw in enumerate(lines):
        line_no = idx + 1
        code = _strip_inline_comment(raw)
        if not code:
            continue
        ind = _indent_of(raw)

        if ind == 0 and ":" in code:
            top_key = _unquote(code.split(":", 1)[0].strip())
            in_orbs = top_key == "orbs"
            in_workflows = top_key == "workflows"
            continue

        if in_orbs and ind >= 2 and ":" in code:
            orb_val = _unquote(code.split(":", 1)[1].strip())
            if "@" in orb_val:
                _, ver = orb_val.rsplit("@", 1)
                if not re.match(r"^\d+\.\d+\.\d+$", ver):
                    _add(
                        findings,
                        ignores,
                        "CI021",
                        "circleci",
                        file_path,
                        line_no,
                        f"CircleCI orb '{orb_val}' is not pinned to an exact major.minor.patch version.",
                        code,
                    )

        m_img = re.match(r"^\s*(?:-\s+)?image\s*:\s*([^\s{#]+)\s*$", code)
        if m_img:
            img_val = _unquote(m_img.group(1))
            if _is_unpinned_image(img_val):
                _add(
                    findings,
                    ignores,
                    "CI015",
                    "circleci",
                    file_path,
                    line_no,
                    f"CircleCI Docker image '{img_val}' uses :latest or omits a pinned version tag/digest.",
                    code,
                )

        if in_workflows and re.match(r"^\s+context\s*:", code):
            ctx_indent = ind
            has_filter = False
            j = idx - 1
            while j >= 0:
                ln = lines[j]
                if not ln.strip() or ln.lstrip().startswith("#"):
                    j -= 1
                    continue
                j_ind = _indent_of(ln)
                if j_ind < ctx_indent:
                    break
                if j_ind == ctx_indent and re.match(r"^\s+filters\s*:", _strip_inline_comment(ln)):
                    has_filter = True
                    break
                j -= 1
            if not has_filter:
                j = idx + 1
                while j < n:
                    ln = lines[j]
                    if not ln.strip() or ln.lstrip().startswith("#"):
                        j += 1
                        continue
                    j_ind = _indent_of(ln)
                    if j_ind < ctx_indent:
                        break
                    if j_ind == ctx_indent and re.match(r"^\s+filters\s*:", _strip_inline_comment(ln)):
                        has_filter = True
                        break
                    j += 1
            if not has_filter:
                _add(
                    findings,
                    ignores,
                    "CI022",
                    "circleci",
                    file_path,
                    line_no,
                    "CircleCI workflow job attaches a secret context without branch/tag filters.",
                    code,
                )

        if re.match(r"^\s*-\s*add_ssh_keys\s*$", code):
            _add(
                findings,
                ignores,
                "CI023",
                "circleci",
                file_path,
                line_no,
                "CircleCI add_ssh_keys used without explicit fingerprints scoping.",
                code,
            )

    for line_no, cmd in cmd_blocks:
        if cmd.lstrip().startswith("#"):
            continue
        if CIRCLECI_UNSAFE_EVAL_RE.search(cmd):
            _add(
                findings,
                ignores,
                "CI023",
                "circleci",
                file_path,
                line_no,
                "Untrusted CircleCI variable passed to eval or subshell (-c).",
                cmd,
            )


def audit_content(
    content: str,
    file_path: str = "<stdin>",
    platform: str = "auto",
    ignore_rules: Optional[Set[str]] = None,
) -> Tuple[Optional[str], List[Finding]]:
    detected = detect_platform(file_path, content, forced=platform)
    if detected is None:
        return None, []
    lines = content.splitlines()
    ignores = _parse_inline_ignores(lines)
    findings: List[Finding] = []
    if detected == "github":
        _audit_github(lines, ignores, file_path, findings)
    elif detected == "gitlab":
        _audit_gitlab(lines, ignores, file_path, findings)
    elif detected == "circleci":
        _audit_circleci(lines, ignores, file_path, findings)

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
) -> Dict[str, Any]:
    files = discover_workflow_files(paths, platform=platform)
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
