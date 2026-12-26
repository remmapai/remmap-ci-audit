"""Zero-dependency stdlib YAML 1.2 tree parser with exact source line numbers.

Supports block and flow mappings/sequences, single- and double-quoted scalars,
unquoted scalars, literal (|) and folded (>) multi-line block scalars with
chomping/indentation indicators, anchors (&name), aliases (*name), and merge
keys (<<: *name / <<: [*a, *b]). Every AST node carries 1-based source line
numbers so security findings point to the exact line in the workflow file.
"""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union


@dataclass
class YamlNode:
    line: int
    end_line: int
    anchor: Optional[str] = None

    def to_python(self) -> Any:
        raise NotImplementedError


@dataclass
class ScalarNode(YamlNode):
    value: Any = None
    raw: str = ""
    quote: Optional[str] = None
    # For multi-line block scalars, maps 0-based line index within value to 1-based file line number
    line_map: List[int] = field(default_factory=list)

    def as_str(self) -> str:
        if self.value is None:
            return ""
        if isinstance(self.value, bool):
            return "true" if self.value else "false"
        return str(self.value)

    def as_bool(self) -> Optional[bool]:
        if isinstance(self.value, bool):
            return self.value
        if isinstance(self.value, str):
            low = self.value.strip().lower()
            if low in ("true", "yes", "on"):
                return True
            if low in ("false", "no", "off"):
                return False
        return None

    def iter_lines(self) -> List[Tuple[int, str]]:
        """Return (1-based file line number, line text) for each line in this scalar."""
        text = self.as_str()
        if not text:
            return []
        split_lines = text.splitlines()
        if self.line_map and len(self.line_map) >= len(split_lines):
            return [(self.line_map[i], ln) for i, ln in enumerate(split_lines)]
        return [(self.line + i, ln) for i, ln in enumerate(split_lines)]

    def to_python(self) -> Any:
        return self.value


@dataclass
class SequenceNode(YamlNode):
    items: List[YamlNode] = field(default_factory=list)

    def to_python(self) -> List[Any]:
        return [item.to_python() for item in self.items]


@dataclass
class MappingNode(YamlNode):
    items: Dict[str, YamlNode] = field(default_factory=dict)
    key_lines: Dict[str, int] = field(default_factory=dict)
    pairs: List[Tuple[ScalarNode, YamlNode]] = field(default_factory=list)

    def get(self, key: str, default: Optional[YamlNode] = None) -> Optional[YamlNode]:
        return self.items.get(key, default)

    def key_line(self, key: str, default: Optional[int] = None) -> int:
        if key in self.key_lines:
            return self.key_lines[key]
        return default if default is not None else self.line

    def contains(self, key: str) -> bool:
        return key in self.items

    def set_pair(self, key_node: ScalarNode, val_node: YamlNode) -> None:
        k = key_node.as_str()
        self.items[k] = val_node
        self.key_lines[k] = key_node.line
        self.pairs.append((key_node, val_node))

    def to_python(self) -> Dict[str, Any]:
        return {k: v.to_python() for k, v in self.items.items()}


_ANCHOR_RE = re.compile(r"^&([A-Za-z0-9_.-]+)(?:\s+(.*))?$")
_ALIAS_RE = re.compile(r"^\*([A-Za-z0-9_.-]+)\s*$")
_TAG_RE = re.compile(r"^![A-Za-z0-9_./:-]+(?:\s+(.*))?$")
_BLOCK_SCALAR_RE = re.compile(r"^([|>])([+-]?\d*|\d*[+-]?)\s*(?:#.*)?$")
_INT_RE = re.compile(r"^[+-]?(?:0|[1-9][0-9]*)$")
_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$")


def _strip_comment(text: str) -> str:
    """Strip an unquoted YAML inline comment (# preceded by whitespace or at start)."""
    in_single = False
    in_double = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "#" and (i == 0 or text[i - 1] in (" ", "\t")):
                return text[:i].rstrip()
        i += 1
    return text.rstrip()


def _find_mapping_colon(text: str) -> int:
    """Return index of the key/value separating ':' outside quotes/flow, or -1."""
    in_single = False
    in_double = False
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch in ("[", "{"):
                depth += 1
            elif ch in ("]", "}"):
                depth = max(0, depth - 1)
            elif ch == "#" and (i == 0 or text[i - 1] in (" ", "\t")):
                return -1
            elif ch == ":" and depth == 0:
                if i + 1 == n or text[i + 1] in (" ", "\t"):
                    return i
        i += 1
    return -1


def _unescape_double_quoted(inner: str) -> str:
    out: List[str] = []
    i = 0
    n = len(inner)
    escapes = {
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "\\": "\\",
        '"': '"',
        "/": "/",
        "0": "\0",
    }
    while i < n:
        ch = inner[i]
        if ch == "\\" and i + 1 < n:
            nxt = inner[i + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
                continue
            if nxt == "u" and i + 5 < n:
                hex_part = inner[i + 2 : i + 6]
                try:
                    out.append(chr(int(hex_part, 16)))
                    i += 6
                    continue
                except ValueError:
                    pass
            out.append(nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _parse_scalar_value(raw_token: str, line: int) -> ScalarNode:
    s = raw_token.strip()
    if not s:
        return ScalarNode(value=None, raw="", line=line, end_line=line)
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        val = s[1:-1].replace("''", "'")
        return ScalarNode(value=val, raw=s, line=line, end_line=line, quote="'")
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        val = _unescape_double_quoted(s[1:-1])
        return ScalarNode(value=val, raw=s, line=line, end_line=line, quote='"')

    low = s.lower()
    if low in ("null", "~"):
        return ScalarNode(value=None, raw=s, line=line, end_line=line)
    if low == "true":
        return ScalarNode(value=True, raw=s, line=line, end_line=line)
    if low == "false":
        return ScalarNode(value=False, raw=s, line=line, end_line=line)
    if _INT_RE.match(s):
        try:
            return ScalarNode(value=int(s), raw=s, line=line, end_line=line)
        except ValueError:
            pass
    if _FLOAT_RE.match(s):
        try:
            return ScalarNode(value=float(s), raw=s, line=line, end_line=line)
        except ValueError:
            pass
    return ScalarNode(value=s, raw=s, line=line, end_line=line)


def _extract_anchor_and_tag(text: str) -> Tuple[Optional[str], str]:
    s = text.strip()
    anchor: Optional[str] = None
    while True:
        m_a = _ANCHOR_RE.match(s)
        if m_a and anchor is None:
            anchor = m_a.group(1)
            s = (m_a.group(2) or "").strip()
            continue
        m_t = _TAG_RE.match(s)
        if m_t:
            s = (m_t.group(1) or "").strip()
            continue
        break
    return anchor, s


def _clone_node(node: YamlNode, fallback_line: Optional[int] = None) -> YamlNode:
    cloned = copy.deepcopy(node)
    if fallback_line is not None and cloned.line <= 0:
        cloned.line = fallback_line
    return cloned


class _FlowParser:
    """Recursive-descent parser for YAML flow collections ({...} and [...])."""

    def __init__(self, text: str, start_line: int, anchors: Dict[str, YamlNode]):
        self.text = text
        self.n = len(text)
        self.pos = 0
        self.line = start_line
        self.anchors = anchors

    def _skip_ws(self) -> None:
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch == "\n":
                self.line += 1
                self.pos += 1
            elif ch in (" ", "\t", "\r"):
                self.pos += 1
            elif ch == "#" and (self.pos == 0 or self.text[self.pos - 1] in (" ", "\t", "\n")):
                while self.pos < self.n and self.text[self.pos] != "\n":
                    self.pos += 1
            else:
                break

    def parse_value(self, stop_chars: str = "") -> YamlNode:
        self._skip_ws()
        start_line = self.line
        if self.pos >= self.n:
            return ScalarNode(value=None, raw="", line=start_line, end_line=start_line)

        anchor: Optional[str] = None
        if self.text[self.pos] == "&":
            self.pos += 1
            a_start = self.pos
            while self.pos < self.n and self.text[self.pos] not in (" ", "\t", "\n", ",", "]", "}", ":"):
                self.pos += 1
            anchor = self.text[a_start : self.pos]
            self._skip_ws()

        if self.pos >= self.n:
            node: YamlNode = ScalarNode(value=None, raw="", line=start_line, end_line=self.line, anchor=anchor)
            if anchor:
                self.anchors[anchor] = node
            return node

        ch = self.text[self.pos]
        if ch == "{":
            node = self._parse_mapping(anchor)
        elif ch == "[":
            node = self._parse_sequence(anchor)
        elif ch == "*":
            self.pos += 1
            a_start = self.pos
            while self.pos < self.n and self.text[self.pos] not in (" ", "\t", "\n", ",", "]", "}", ":"):
                self.pos += 1
            alias_name = self.text[a_start : self.pos]
            target = self.anchors.get(alias_name)
            if target is not None:
                node = _clone_node(target, fallback_line=start_line)
            else:
                node = ScalarNode(value=f"*{alias_name}", raw=f"*{alias_name}", line=start_line, end_line=self.line)
        elif ch in ("'", '"'):
            node = self._parse_quoted(ch)
            node.anchor = anchor
        else:
            node = self._parse_plain(stop_chars)
            node.anchor = anchor

        if anchor:
            self.anchors[anchor] = node
        return node

    def _parse_quoted(self, quote: str) -> ScalarNode:
        start_line = self.line
        start_pos = self.pos
        self.pos += 1
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch == "\n":
                self.line += 1
                self.pos += 1
            elif quote == "'" and ch == "'":
                if self.pos + 1 < self.n and self.text[self.pos + 1] == "'":
                    self.pos += 2
                    continue
                self.pos += 1
                break
            elif quote == '"' and ch == "\\" and self.pos + 1 < self.n:
                if self.text[self.pos + 1] == "\n":
                    self.line += 1
                self.pos += 2
                continue
            elif quote == '"' and ch == '"':
                self.pos += 1
                break
            else:
                self.pos += 1
        raw = self.text[start_pos : self.pos]
        node = _parse_scalar_value(raw, start_line)
        node.end_line = self.line
        return node

    def _parse_plain(self, stop_chars: str) -> ScalarNode:
        start_line = self.line
        start_pos = self.pos
        while self.pos < self.n:
            ch = self.text[self.pos]
            if ch in stop_chars:
                if ch == ":":
                    # In flow context, ':' separates key/value if followed by space, comma, closing bracket, or EOF
                    nxt = self.text[self.pos + 1] if self.pos + 1 < self.n else ""
                    if nxt in ("", " ", "\t", "\n", ",", "]", "}"):
                        break
                else:
                    break
            if ch == "\n":
                self.line += 1
            self.pos += 1
        raw = _strip_comment(self.text[start_pos : self.pos]).strip()
        node = _parse_scalar_value(raw, start_line)
        node.end_line = self.line
        return node

    def _parse_sequence(self, anchor: Optional[str]) -> SequenceNode:
        start_line = self.line
        self.pos += 1  # consume '['
        seq = SequenceNode(items=[], line=start_line, end_line=start_line, anchor=anchor)
        if anchor:
            self.anchors[anchor] = seq
        while self.pos < self.n:
            self._skip_ws()
            if self.pos >= self.n:
                break
            if self.text[self.pos] == "]":
                self.pos += 1
                break
            item = self.parse_value(stop_chars=",]")
            seq.items.append(item)
            self._skip_ws()
            if self.pos < self.n and self.text[self.pos] == ",":
                self.pos += 1
        seq.end_line = self.line
        return seq

    def _parse_mapping(self, anchor: Optional[str]) -> MappingNode:
        start_line = self.line
        self.pos += 1  # consume '{'
        mp = MappingNode(line=start_line, end_line=start_line, anchor=anchor)
        if anchor:
            self.anchors[anchor] = mp
        while self.pos < self.n:
            self._skip_ws()
            if self.pos >= self.n:
                break
            if self.text[self.pos] == "}":
                self.pos += 1
                break
            key_node = self.parse_value(stop_chars=":,}")
            if not isinstance(key_node, ScalarNode):
                key_node = ScalarNode(value=str(key_node.to_python()), raw="", line=key_node.line, end_line=key_node.end_line)
            self._skip_ws()
            if self.pos < self.n and self.text[self.pos] == ":":
                self.pos += 1
                val_node = self.parse_value(stop_chars=",}")
            else:
                val_node = ScalarNode(value=None, raw="", line=key_node.line, end_line=key_node.line)
            if key_node.as_str() == "<<":
                _apply_merge(mp, val_node)
            else:
                mp.set_pair(key_node, val_node)
            self._skip_ws()
            if self.pos < self.n and self.text[self.pos] == ",":
                self.pos += 1
        mp.end_line = self.line
        return mp


def _apply_merge(target: MappingNode, merge_val: YamlNode) -> None:
    """Apply YAML merge key (<<: *anchor or <<: [*a, *b]) without overwriting explicit keys."""
    sources: List[MappingNode] = []
    if isinstance(merge_val, MappingNode):
        sources.append(merge_val)
    elif isinstance(merge_val, SequenceNode):
        for item in merge_val.items:
            if isinstance(item, MappingNode):
                sources.append(item)
    for src in sources:
        for k_node, v_node in src.pairs:
            k = k_node.as_str()
            if k not in target.items:
                target.items[k] = _clone_node(v_node)
                target.key_lines[k] = src.key_lines.get(k, k_node.line)
                target.pairs.append((copy.deepcopy(k_node), target.items[k]))


def _is_balanced_flow(text: str) -> bool:
    in_single = False
    in_double = False
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch in ("[", "{"):
                depth += 1
            elif ch in ("]", "}"):
                depth -= 1
            elif ch == "#" and (i == 0 or text[i - 1] in (" ", "\t")):
                break
        i += 1
    return depth <= 0 and not in_single and not in_double


class _YamlParser:
    def __init__(self, lines: Sequence[str]):
        self.lines = list(lines)
        self.n = len(self.lines)
        self.idx = 0
        self.anchors: Dict[str, YamlNode] = {}

    def _skip_empty_and_comments(self) -> None:
        while self.idx < self.n:
            raw = self.lines[self.idx]
            stripped = raw.strip()
            if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
                self.idx += 1
                continue
            break

    def _indent(self, idx: int) -> int:
        raw = self.lines[idx].replace("\t", "  ")
        return len(raw) - len(raw.lstrip(" "))

    def parse(self) -> YamlNode:
        self._skip_empty_and_comments()
        if self.idx >= self.n:
            return MappingNode(line=1, end_line=max(1, self.n))
        base_indent = self._indent(self.idx)
        return self._parse_block(base_indent)

    def _parse_block(self, min_indent: int) -> YamlNode:
        self._skip_empty_and_comments()
        if self.idx >= self.n:
            return ScalarNode(value=None, raw="", line=self.n, end_line=self.n)

        ind = self._indent(self.idx)
        if ind < min_indent:
            return ScalarNode(value=None, raw="", line=self.idx + 1, end_line=self.idx + 1)

        stripped = self.lines[self.idx].lstrip(" \t")
        if stripped.startswith("{") or stripped.startswith("["):
            return self._parse_flow_multiline(self.idx, stripped)
        if stripped == "-" or stripped.startswith("- "):
            return self._parse_sequence(ind)
        if _find_mapping_colon(stripped) >= 0:
            return self._parse_mapping(ind)

        # Standalone scalar
        line_no = self.idx + 1
        code = _strip_comment(stripped)
        anchor, rest = _extract_anchor_and_tag(code)
        self.idx += 1
        node = self._parse_inline_value(rest, line_no, ind, anchor=anchor)
        return node

    def _parse_flow_multiline(self, start_idx: int, first_fragment: str) -> YamlNode:
        start_line = start_idx + 1
        chunks = [first_fragment]
        self.idx = start_idx + 1
        while not _is_balanced_flow("\n".join(chunks)) and self.idx < self.n:
            chunks.append(self.lines[self.idx])
            self.idx += 1
        fp = _FlowParser("\n".join(chunks), start_line, self.anchors)
        return fp.parse_value()

    def _parse_block_scalar(self, header: str, parent_indent: int, header_line: int, anchor: Optional[str]) -> ScalarNode:
        m = _BLOCK_SCALAR_RE.match(header.strip())
        style = m.group(1) if m else "|"
        mod = m.group(2) if m else ""
        chomp = "clip"
        explicit_indent: Optional[int] = None
        for ch in mod:
            if ch == "-":
                chomp = "strip"
            elif ch == "+":
                chomp = "keep"
            elif ch.isdigit() and int(ch) > 0:
                explicit_indent = parent_indent + int(ch)

        raw_block_lines: List[Tuple[int, str]] = []
        content_indent: Optional[int] = explicit_indent

        while self.idx < self.n:
            raw = self.lines[self.idx]
            if not raw.strip():
                raw_block_lines.append((self.idx + 1, ""))
                self.idx += 1
                continue
            ind = self._indent(self.idx)
            if content_indent is None:
                if ind <= parent_indent:
                    break
                content_indent = ind
            elif ind < content_indent:
                break
            raw_block_lines.append((self.idx + 1, raw[content_indent:]))
            self.idx += 1

        # Trim trailing empty lines for clip/strip
        trailing_empties = 0
        while raw_block_lines and raw_block_lines[-1][1] == "":
            raw_block_lines.pop()
            trailing_empties += 1

        line_map = [ln_no for ln_no, _ in raw_block_lines]
        text_lines = [txt for _, txt in raw_block_lines]

        if style == ">":
            # Folded scalar: join non-empty unindented consecutive lines with space, preserve blank lines & indented lines
            folded: List[str] = []
            for i, txt in enumerate(text_lines):
                if i == 0:
                    folded.append(txt)
                elif txt == "" or text_lines[i - 1] == "" or txt.startswith(" ") or text_lines[i - 1].startswith(" "):
                    folded.append("\n" + txt)
                else:
                    folded.append(" " + txt)
            body = "".join(folded)
        else:
            body = "\n".join(text_lines)

        if chomp == "keep":
            body += "\n" * (1 + trailing_empties)
        elif chomp == "clip" and text_lines:
            body += "\n"

        end_line = line_map[-1] if line_map else header_line
        node = ScalarNode(
            value=body,
            raw=body,
            line=line_map[0] if line_map else header_line,
            end_line=end_line,
            quote=style,
            anchor=anchor,
            line_map=line_map,
        )
        if anchor:
            self.anchors[anchor] = node
        return node

    def _parse_inline_value(
        self,
        rest: str,
        line_no: int,
        parent_indent: int,
        anchor: Optional[str] = None,
    ) -> YamlNode:
        if not rest:
            # Value might be on following indented lines
            saved = self.idx
            self._skip_empty_and_comments()
            if self.idx < self.n:
                next_ind = self._indent(self.idx)
                next_stripped = self.lines[self.idx].lstrip(" \t")
                # YAML allows sequence items at the exact same indent as their mapping key
                if next_ind > parent_indent or (
                    next_ind == parent_indent and (next_stripped == "-" or next_stripped.startswith("- "))
                ):
                    node = self._parse_block(next_ind)
                    if anchor:
                        node.anchor = anchor
                        self.anchors[anchor] = node
                    return node
            self.idx = saved
            node = ScalarNode(value=None, raw="", line=line_no, end_line=line_no, anchor=anchor)
            if anchor:
                self.anchors[anchor] = node
            return node

        if _BLOCK_SCALAR_RE.match(rest):
            return self._parse_block_scalar(rest, parent_indent, line_no, anchor)

        m_alias = _ALIAS_RE.match(rest)
        if m_alias:
            alias_name = m_alias.group(1)
            target = self.anchors.get(alias_name)
            if target is not None:
                return _clone_node(target, fallback_line=line_no)
            return ScalarNode(value=f"*{alias_name}", raw=rest, line=line_no, end_line=line_no)

        if rest.startswith("{") or rest.startswith("["):
            chunks = [rest]
            while not _is_balanced_flow("\n".join(chunks)) and self.idx < self.n:
                chunks.append(self.lines[self.idx])
                self.idx += 1
            fp = _FlowParser("\n".join(chunks), line_no, self.anchors)
            node = fp.parse_value()
            if anchor:
                node.anchor = anchor
                self.anchors[anchor] = node
            return node

        # Multi-line plain or quoted scalar continuation (indented lines without ':' or '-')
        if (rest.startswith('"') and not (len(rest) >= 2 and rest.endswith('"') and not rest.endswith('\\"'))) or (
            rest.startswith("'") and not (len(rest) >= 2 and rest.endswith("'"))
        ):
            quote = rest[0]
            chunks = [rest]
            while self.idx < self.n:
                nxt = self.lines[self.idx].strip()
                chunks.append(nxt)
                self.idx += 1
                if nxt.endswith(quote):
                    break
            joined = " ".join(chunks)
            node = _parse_scalar_value(joined, line_no)
            node.end_line = self.idx
            node.anchor = anchor
            if anchor:
                self.anchors[anchor] = node
            return node

        node = _parse_scalar_value(rest, line_no)
        node.anchor = anchor
        if anchor:
            self.anchors[anchor] = node
        return node

    def _parse_mapping(self, map_indent: int, target: Optional[MappingNode] = None) -> MappingNode:
        start_line = self.idx + 1
        mp = target if target is not None else MappingNode(line=start_line, end_line=start_line)

        while self.idx < self.n:
            self._skip_empty_and_comments()
            if self.idx >= self.n:
                break
            ind = self._indent(self.idx)
            if ind < map_indent:
                break
            if ind > map_indent:
                # Unexpected extra indent; stop this mapping
                break

            raw = self.lines[self.idx]
            stripped = raw.lstrip(" \t")
            if stripped == "-" or stripped.startswith("- "):
                break
            colon = _find_mapping_colon(stripped)
            if colon < 0:
                break

            line_no = self.idx + 1
            key_raw = stripped[:colon].strip()
            val_part = stripped[colon + 1 :].strip()
            key_node = _parse_scalar_value(key_raw, line_no)
            self.idx += 1

            val_code = _strip_comment(val_part)
            anchor, rest = _extract_anchor_and_tag(val_code)
            val_node = self._parse_inline_value(rest, line_no, map_indent, anchor=anchor)

            if key_node.as_str() == "<<":
                _apply_merge(mp, val_node)
            else:
                mp.set_pair(key_node, val_node)
            mp.end_line = max(mp.end_line, val_node.end_line)

        return mp

    def _parse_sequence(self, seq_indent: int) -> SequenceNode:
        start_line = self.idx + 1
        seq = SequenceNode(items=[], line=start_line, end_line=start_line)

        while self.idx < self.n:
            self._skip_empty_and_comments()
            if self.idx >= self.n:
                break
            ind = self._indent(self.idx)
            if ind < seq_indent:
                break
            if ind > seq_indent:
                break

            raw = self.lines[self.idx]
            stripped = raw.lstrip(" \t")
            if not (stripped == "-" or stripped.startswith("- ")):
                break

            line_no = self.idx + 1
            after_dash = stripped[1:].lstrip(" \t") if len(stripped) > 1 else ""
            # Calculate virtual column of content after "- "
            dash_pos = raw.replace("\t", "  ").find("-")
            content_indent = dash_pos + 2 if after_dash else seq_indent + 2
            if after_dash:
                leading_after_dash = len(stripped[1:]) - len(after_dash)
                content_indent = dash_pos + 1 + leading_after_dash

            self.idx += 1

            if not after_dash or after_dash.startswith("#"):
                # Nested block on following lines
                self._skip_empty_and_comments()
                if self.idx < self.n and self._indent(self.idx) > seq_indent:
                    item = self._parse_block(self._indent(self.idx))
                else:
                    item = ScalarNode(value=None, raw="", line=line_no, end_line=line_no)
            else:
                item_code = _strip_comment(after_dash)
                anchor, rest = _extract_anchor_and_tag(item_code)
                if rest == "-" or rest.startswith("- "):
                    # Nested sequence on same line: "- - item"
                    # Rewind by synthesizing sub-sequence
                    nested = SequenceNode(items=[], line=line_no, end_line=line_no, anchor=anchor)
                    sub_after = rest[1:].lstrip(" \t")
                    sub_anchor, sub_rest = _extract_anchor_and_tag(sub_after)
                    nested.items.append(self._parse_inline_value(sub_rest, line_no, content_indent, anchor=sub_anchor))
                    self._skip_empty_and_comments()
                    if self.idx < self.n and self._indent(self.idx) >= content_indent:
                        more = self._parse_sequence(self._indent(self.idx))
                        nested.items.extend(more.items)
                        nested.end_line = more.end_line
                    item = nested
                elif rest and not (rest.startswith("{") or rest.startswith("[")) and _find_mapping_colon(rest) >= 0:
                    # Compact mapping starting on the same line as '-'
                    colon = _find_mapping_colon(rest)
                    k_raw = rest[:colon].strip()
                    v_part = rest[colon + 1 :].strip()
                    k_node = _parse_scalar_value(k_raw, line_no)
                    v_anchor, v_rest = _extract_anchor_and_tag(v_part)
                    v_node = self._parse_inline_value(v_rest, line_no, content_indent, anchor=v_anchor)

                    mp = MappingNode(line=line_no, end_line=v_node.end_line, anchor=anchor)
                    if anchor:
                        self.anchors[anchor] = mp
                    if k_node.as_str() == "<<":
                        _apply_merge(mp, v_node)
                    else:
                        mp.set_pair(k_node, v_node)

                    # Parse any remaining keys of this mapping at content_indent
                    self._skip_empty_and_comments()
                    if self.idx < self.n and self._indent(self.idx) == content_indent:
                        next_s = self.lines[self.idx].lstrip(" \t")
                        if not (next_s == "-" or next_s.startswith("- ")) and _find_mapping_colon(next_s) >= 0:
                            self._parse_mapping(content_indent, target=mp)
                    item = mp
                else:
                    item = self._parse_inline_value(rest, line_no, seq_indent, anchor=anchor)

            seq.items.append(item)
            seq.end_line = max(seq.end_line, item.end_line)

        return seq


def parse_yaml(content: str) -> YamlNode:
    """Parse YAML text into a line-numbered YamlNode tree (never raises on malformed YAML)."""
    lines = content.splitlines()
    try:
        return _YamlParser(lines).parse()
    except Exception:
        return MappingNode(line=1, end_line=max(1, len(lines)))
