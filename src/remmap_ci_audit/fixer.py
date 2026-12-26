"""Deterministic auto-fix engine (--fix / --fix-apply), SARIF fixes, and --changed-since git diff helper."""

from __future__ import annotations

import difflib
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .rules import Finding


@dataclass(frozen=True)
class FixReplacement:
    start_line: int
    start_column: int
    end_line: int
    end_column: int
    inserted_text: str


@dataclass(frozen=True)
class FixEdit:
    description: str
    file: str
    replacements: Tuple[FixReplacement, ...]

    def to_sarif(self) -> Dict[str, Any]:
        return {
            "description": {"text": self.description},
            "artifactChanges": [
                {
                    "artifactLocation": {"uri": self.file.replace("\\", "/")},
                    "replacements": [
                        {
                            "deletedRegion": {
                                "startLine": max(1, r.start_line),
                                "startColumn": max(1, r.start_column),
                                "endLine": max(1, r.end_line),
                                "endColumn": max(1, r.end_column),
                            },
                            "insertedContent": {"text": r.inserted_text},
                        }
                        for r in self.replacements
                    ],
                }
            ],
        }


def compute_fix_for_finding(finding: Finding, lines: Sequence[str]) -> Optional[FixEdit]:
    """Compute a safe, deterministic FixEdit for supported rules, or None."""
    n = len(lines)
    if n == 0 or finding.line < 1 or finding.line > n:
        return None
    idx = finding.line - 1
    raw_line = lines[idx]

    if finding.rule_id == "CI005":
        jobs_idx = None
        for i, ln in enumerate(lines):
            if re.match(r"^jobs\s*:", ln):
                jobs_idx = i
                break
        insert_line = (jobs_idx + 1) if jobs_idx is not None else 1
        return FixEdit(
            description="Add minimal top-level 'permissions: { contents: read }' block",
            file=finding.file,
            replacements=(
                FixReplacement(
                    start_line=insert_line,
                    start_column=1,
                    end_line=insert_line,
                    end_column=1,
                    inserted_text="permissions:\n  contents: read\n",
                ),
            ),
        )

    if finding.rule_id == "CI004":
        m = re.match(r'^(\s*)permissions\s*:\s*["\']?write-all["\']?\s*(?:#.*)?$', raw_line)
        if m:
            ind = m.group(1)
            return FixEdit(
                description="Replace 'permissions: write-all' with minimal 'contents: read'",
                file=finding.file,
                replacements=(
                    FixReplacement(
                        start_line=finding.line,
                        start_column=1,
                        end_line=finding.line,
                        end_column=len(raw_line) + 1,
                        inserted_text=f"{ind}permissions:\n{ind}  contents: read",
                    ),
                ),
            )

    if finding.rule_id == "CI014":
        dash_m = re.match(r"^(\s*)-\s+uses\s*:", raw_line)
        key_m = re.match(r"^(\s*)uses\s*:", raw_line)
        if dash_m:
            step_indent = len(dash_m.group(1))
            prop_indent = " " * (step_indent + 2)
        elif key_m:
            prop_indent = key_m.group(1)
            step_indent = max(0, len(prop_indent) - 2)
        else:
            return None

        with_idx: Optional[int] = None
        step_end_idx = idx
        j = idx + 1
        while j < n:
            ln = lines[j]
            if not ln.strip() or ln.lstrip().startswith("#"):
                j += 1
                continue
            j_ind = len(ln) - len(ln.lstrip(" "))
            if j_ind <= step_indent or (j_ind == step_indent and ln.lstrip().startswith("-") ):
                break
            if re.match(rf"^{re.escape(prop_indent)}with\s*:", ln):
                with_idx = j
            step_end_idx = j
            j += 1

        if with_idx is not None:
            insert_line = with_idx + 2
            return FixEdit(
                description="Set 'persist-credentials: false' under actions/checkout with: block",
                file=finding.file,
                replacements=(
                    FixReplacement(
                        start_line=insert_line,
                        start_column=1,
                        end_line=insert_line,
                        end_column=1,
                        inserted_text=f"{prop_indent}  persist-credentials: false\n",
                    ),
                ),
            )
        insert_after = step_end_idx + 1
        return FixEdit(
            description="Add 'with: { persist-credentials: false }' to actions/checkout",
            file=finding.file,
            replacements=(
                FixReplacement(
                    start_line=insert_after,
                    start_column=len(lines[step_end_idx]) + 1,
                    end_line=insert_after,
                    end_column=len(lines[step_end_idx]) + 1,
                    inserted_text=f"\n{prop_indent}with:\n{prop_indent}  persist-credentials: false",
                ),
            ),
        )

    if finding.rule_id == "CI017":
        m = re.match(r"^(\s*)allow_failure\s*:\s*true\b", raw_line, re.I)
        if m:
            ind = m.group(1)
            return FixEdit(
                description="Set 'allow_failure: false' on security/compliance job",
                file=finding.file,
                replacements=(
                    FixReplacement(
                        start_line=finding.line,
                        start_column=1,
                        end_line=finding.line,
                        end_column=len(raw_line) + 1,
                        inserted_text=f"{ind}allow_failure: false",
                    ),
                ),
            )

    if finding.rule_id == "CI024":
        lead_len = len(raw_line) - len(raw_line.lstrip(" \t"))
        lead, body = raw_line[:lead_len], raw_line[lead_len:]
        body_upd = re.sub(r"(?<=\s)(?:--insecure|-k)(?=\s|$)", "", body)
        body_upd = re.sub(r"  +", " ", body_upd).rstrip()
        updated = lead + body_upd
        if updated != raw_line and "curl" in raw_line.lower():
            return FixEdit(
                description="Remove insecure TLS bypass flag (-k/--insecure) from curl",
                file=finding.file,
                replacements=(
                    FixReplacement(
                        start_line=finding.line,
                        start_column=1,
                        end_line=finding.line,
                        end_column=len(raw_line) + 1,
                        inserted_text=updated,
                    ),
                ),
            )

    if finding.rule_id == "CI029":
        m = re.match(r"^(\s*)persistCredentials\s*:\s*true\b", raw_line, re.I)
        if m:
            ind = m.group(1)
            return FixEdit(
                description="Set 'persistCredentials: false' on Azure Pipelines checkout",
                file=finding.file,
                replacements=(
                    FixReplacement(
                        start_line=finding.line,
                        start_column=1,
                        end_line=finding.line,
                        end_column=len(raw_line) + 1,
                        inserted_text=f"{ind}persistCredentials: false",
                    ),
                ),
            )

    return None


def _line_col_to_offset(content: str, line: int, col: int) -> int:
    """Convert 1-based (line, col) to 0-based character offset in content."""
    lines = content.splitlines(keepends=True)
    if line <= 1:
        return max(0, min(col - 1, len(lines[0]) if lines else 0))
    if line > len(lines):
        return len(content)
    offset = sum(len(ln) for ln in lines[: line - 1])
    line_text = lines[line - 1]
    return offset + max(0, min(col - 1, len(line_text)))


def apply_fixes_to_content(content: str, fixes: Sequence[FixEdit]) -> str:
    """Apply non-overlapping FixEdits to content in reverse offset order."""
    spans: List[Tuple[int, int, str]] = []
    for fx in fixes:
        for r in fx.replacements:
            start = _line_col_to_offset(content, r.start_line, r.start_column)
            end = _line_col_to_offset(content, r.end_line, r.end_column)
            spans.append((start, end, r.inserted_text))

    unique_spans = sorted(set(spans), key=lambda s: (s[0], s[1]), reverse=True)
    out = content
    last_start = len(content) + 1
    for start, end, text in unique_spans:
        if end > last_start:
            continue
        out = out[:start] + text + out[end:]
        last_start = start
    return out


def generate_unified_diff(findings: Sequence[Finding], *, apply: bool = False) -> Tuple[str, int]:
    """Build a unified diff across all files with fixable findings; optionally write changes."""
    by_file: Dict[str, List[FixEdit]] = {}
    for f in findings:
        if f.fix is not None:
            by_file.setdefault(f.file, []).append(f.fix)

    diffs: List[str] = []
    files_changed = 0
    for file_path, edits in sorted(by_file.items()):
        p = Path(file_path)
        if not p.is_file():
            continue
        original = p.read_text(encoding="utf-8", errors="replace")
        updated = apply_fixes_to_content(original, edits)
        if updated == original:
            continue
        files_changed += 1
        if apply:
            p.write_text(updated, encoding="utf-8")
        diff_lines = difflib.unified_diff(
            original.splitlines(keepends=True),
            updated.splitlines(keepends=True),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
        )
        diffs.append("".join(diff_lines))

    return "".join(diffs), files_changed


def get_changed_files_since(git_ref: str, cwd: Optional[str] = None) -> Set[Path]:
    """Return resolved Paths of files added/modified since git_ref (including working tree & untracked)."""
    work_dir = cwd or "."
    top = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=work_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    if top.returncode != 0:
        raise RuntimeError(f"--changed-since requires a git repository: {top.stderr.strip()}")
    repo_root = Path(top.stdout.strip()).resolve()

    changed: Set[Path] = set()
    for cmd in (
        ["git", "diff", "--name-only", "--diff-filter=ACMR", f"{git_ref}...HEAD"],
        ["git", "diff", "--name-only", "--diff-filter=ACMR", git_ref],
        ["git", "ls-files", "--others", "--exclude-standard"],
    ):
        proc = subprocess.run(
            cmd,
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0 and cmd[1] == "diff" and "..." not in cmd[-1]:
            raise RuntimeError(f"Invalid git ref '{git_ref}': {proc.stderr.strip()}")
        if proc.returncode == 0:
            for rel in proc.stdout.splitlines():
                rel = rel.strip()
                if rel:
                    changed.add((repo_root / rel).resolve())
    return changed
