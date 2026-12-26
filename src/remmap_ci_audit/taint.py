"""GitHub Actions ${{ }} expression parser and taint tracker.

Tracks untrusted GitHub event contexts into:
- direct ${{ ... }} interpolation in shell run: scripts
- intermediate env: variables (distinguishing safe double-quoted "$VAR" from
  unsafe unquoted/eval/subshell usage and unsafe ${{ env.VAR }} re-interpolation)
- actions/github-script with.script JavaScript interpolation
- GITHUB_ENV / GITHUB_PATH writes
- local composite action inputs when callers pass untrusted expressions
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)

UNTRUSTED_CONTEXT_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"\bgithub\.head_ref\b", re.I),
    re.compile(r"\bgithub\.event\.issue\.(?:title|body)\b", re.I),
    re.compile(
        r"\bgithub\.event\.pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch|head\.repo\.full_name)\b",
        re.I,
    ),
    re.compile(r"\bgithub\.event\.comment\.body\b", re.I),
    re.compile(r"\bgithub\.event\.review\.body\b", re.I),
    re.compile(r"\bgithub\.event\.review_comment\.body\b", re.I),
    re.compile(r"\bgithub\.event\.discussion\.(?:title|body)\b", re.I),
    re.compile(r"\bgithub\.event\.pages(?:\.[\w*]+|\[[^\]]+\])\.page_name\b", re.I),
    re.compile(r"\bgithub\.event\.commits(?:\.[\w*]+|\[[^\]]+\])\.(?:message|author\.name|author\.email)\b", re.I),
    re.compile(r"\bgithub\.event\.head_commit\.(?:message|author\.name|author\.email)\b", re.I),
    re.compile(
        r"\bgithub\.event\.workflow_run\.(?:head_branch|head_commit\.message|display_title|pull_requests(?:\.[\w*]+|\[[^\]]+\])\.head\.ref)\b",
        re.I,
    ),
    re.compile(r"\bgithub\.event\.release\.(?:body|name)\b", re.I),
)

ENV_EXPR_RE = re.compile(r"\benv\.([A-Za-z_][A-Za-z0-9_]*)\b")
INPUTS_EXPR_RE = re.compile(r"\b(?:github\.event\.)?inputs\.([A-Za-z_][A-Za-z0-9_-]*)\b")

DANGEROUS_SHELL_SINK_RE = re.compile(
    r"(?:^|[;&|]\s*|\$\()(?:eval|(?:ba|da|z|k)?sh\s+-[a-z]*c|python3?\s+-c|node\s+-e|ruby\s+-e|perl\s+-e)\b",
    re.I,
)


@dataclass(frozen=True)
class TaintHit:
    line_no: int
    source: str
    kind: str  # "direct_expr" | "env_reinterp" | "unsafe_shell_var" | "github_script" | "input_taint"
    evidence: str
    message: str


def extract_expressions(text: str) -> List[str]:
    return [m.group(1).strip() for m in EXPR_RE.finditer(text)]


def find_untrusted_context(expr: str) -> Optional[str]:
    """Return the matched untrusted context substring inside an expression, or None."""
    for pat in UNTRUSTED_CONTEXT_PATTERNS:
        m = pat.search(expr)
        if m:
            return m.group(0)
    return None


def classify_env_taint(
    env_map: Dict[str, str],
    inherited: Optional[Dict[str, str]] = None,
    tainted_inputs: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """Return mapping of env var name -> untrusted source expression for tainted env vars."""
    tainted: Dict[str, str] = dict(inherited or {})
    t_inputs = tainted_inputs or {}
    for var_name, val in env_map.items():
        src_found: Optional[str] = None
        for expr in extract_expressions(val):
            u = find_untrusted_context(expr)
            if u:
                src_found = u
                break
            for m_env in ENV_EXPR_RE.finditer(expr):
                if m_env.group(1) in tainted:
                    src_found = tainted[m_env.group(1)]
                    break
            if src_found:
                break
            for m_inp in INPUTS_EXPR_RE.finditer(expr):
                if m_inp.group(1) in t_inputs:
                    src_found = t_inputs[m_inp.group(1)]
                    break
            if src_found:
                break
        if src_found:
            tainted[var_name] = src_found
        elif var_name in tainted:
            del tainted[var_name]
    return tainted


def _var_references_in_shell(line: str, var_name: str) -> Tuple[bool, bool]:
    """Inspect shell line for $VAR / ${VAR} usage. Returns (has_any_ref, has_unquoted_ref)."""
    pat = re.compile(rf"\$(?:\{{{re.escape(var_name)}\}}|{re.escape(var_name)}(?![A-Za-z0-9_]))")
    in_single = False
    in_double = False
    has_any = False
    has_unquoted = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
                i += 1
                continue
            if ch == "$":
                m = pat.match(line, i)
                if m:
                    has_any = True
                    i = m.end()
                    continue
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "#" and (i == 0 or line[i - 1] in (" ", "\t")):
            break
        if ch == "$":
            m = pat.match(line, i)
            if m:
                has_any = True
                has_unquoted = True
                i = m.end()
                continue
        i += 1
    return has_any, has_unquoted


def analyze_run_script(
    script_lines: Sequence[Tuple[int, str]],
    tainted_env: Dict[str, str],
    tainted_inputs: Optional[Dict[str, str]] = None,
) -> List[TaintHit]:
    """Analyze shell run: lines for direct untrusted ${{ }} interpolation and unsafe tainted env usage."""
    hits: List[TaintHit] = []
    t_inputs = tainted_inputs or {}
    for line_no, raw_line in script_lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        direct_hit = False
        for expr in extract_expressions(raw_line):
            u = find_untrusted_context(expr)
            if u:
                hits.append(
                    TaintHit(
                        line_no=line_no,
                        source=u,
                        kind="direct_expr",
                        evidence=stripped,
                        message=f"Untrusted GitHub context '{u}' interpolated directly in shell run: step.",
                    )
                )
                direct_hit = True
                break
            for m_env in ENV_EXPR_RE.finditer(expr):
                vname = m_env.group(1)
                if vname in tainted_env:
                    hits.append(
                        TaintHit(
                            line_no=line_no,
                            source=tainted_env[vname],
                            kind="env_reinterp",
                            evidence=stripped,
                            message=(
                                f"Tainted env variable 'env.{vname}' (from '{tainted_env[vname]}') "
                                f"re-interpolated via ${{ env.{vname} }} in shell run: step; use quoted \"${vname}\" instead."
                            ),
                        )
                    )
                    direct_hit = True
                    break
            if direct_hit:
                break
            for m_inp in INPUTS_EXPR_RE.finditer(expr):
                iname = m_inp.group(1)
                if iname in t_inputs:
                    hits.append(
                        TaintHit(
                            line_no=line_no,
                            source=t_inputs[iname],
                            kind="input_taint",
                            evidence=stripped,
                            message=(
                                f"Tainted input 'inputs.{iname}' (from caller '{t_inputs[iname]}') "
                                f"interpolated directly in shell run: step."
                            ),
                        )
                    )
                    direct_hit = True
                    break
            if direct_hit:
                break

        if direct_hit:
            continue

        if tainted_env:
            is_dangerous_sink = bool(DANGEROUS_SHELL_SINK_RE.search(stripped))
            for vname, src in tainted_env.items():
                has_any, has_unquoted = _var_references_in_shell(stripped, vname)
                if not has_any:
                    continue
                if is_dangerous_sink:
                    hits.append(
                        TaintHit(
                            line_no=line_no,
                            source=src,
                            kind="unsafe_shell_var",
                            evidence=stripped,
                            message=(
                                f"Tainted env variable '${vname}' (from '{src}') passed to dynamic code execution "
                                f"(eval/subshell) in run: step."
                            ),
                        )
                    )
                    break
                if has_unquoted:
                    hits.append(
                        TaintHit(
                            line_no=line_no,
                            source=src,
                            kind="unsafe_shell_var",
                            evidence=stripped,
                            message=(
                                f"Tainted env variable '${vname}' (from '{src}') used unquoted in shell run: step; "
                                f"double-quote as \"${vname}\"."
                            ),
                        )
                    )
                    break

    return hits


def analyze_github_script(
    script_lines: Sequence[Tuple[int, str]],
    tainted_env: Dict[str, str],
    tainted_inputs: Optional[Dict[str, str]] = None,
) -> List[TaintHit]:
    """Analyze actions/github-script with.script lines for ${{ }} JS code injection."""
    hits: List[TaintHit] = []
    t_inputs = tainted_inputs or {}
    for line_no, raw_line in script_lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        for expr in extract_expressions(raw_line):
            u = find_untrusted_context(expr)
            if u:
                hits.append(
                    TaintHit(
                        line_no=line_no,
                        source=u,
                        kind="github_script",
                        evidence=stripped,
                        message=(
                            f"Untrusted GitHub context '{u}' interpolated directly inside actions/github-script; "
                            f"read from process.env or context.payload instead."
                        ),
                    )
                )
                break
            for m_env in ENV_EXPR_RE.finditer(expr):
                vname = m_env.group(1)
                if vname in tainted_env:
                    hits.append(
                        TaintHit(
                            line_no=line_no,
                            source=tainted_env[vname],
                            kind="github_script",
                            evidence=stripped,
                            message=(
                                f"Tainted env variable 'env.{vname}' interpolated via ${{ }} in actions/github-script; "
                                f"use process.env.{vname} instead."
                            ),
                        )
                    )
                    break
            for m_inp in INPUTS_EXPR_RE.finditer(expr):
                iname = m_inp.group(1)
                if iname in t_inputs:
                    hits.append(
                        TaintHit(
                            line_no=line_no,
                            source=t_inputs[iname],
                            kind="github_script",
                            evidence=stripped,
                            message=(
                                f"Tainted input 'inputs.{iname}' interpolated directly inside actions/github-script."
                            ),
                        )
                    )
                    break
    return hits
