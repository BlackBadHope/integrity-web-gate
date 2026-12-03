"""Zero-dependency safe parsers & structured extractors for Universal Swiss-Army Web Driver.

All parsers are stdlib-only, linear-time where applicable, strictly bounded against
DoS/recursion attacks, and NEVER call ``eval()``, ``exec()``, or dynamic imports.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any


class ParseLimitError(ValueError):
    """Raised when input size, nesting depth, or item count exceeds safe bounds."""


class ExtractionSchemaError(ValueError):
    """Raised when extracted data fails fail-closed schema validation."""


# ---------------------------------------------------------------------------
# Single-pass O(N) comment strippers (respecting string literals)
# ---------------------------------------------------------------------------

def strip_js_comments(js: str) -> str:
    """Strip ``//`` and ``/* ... */`` comments from JS in a single O(N) pass.

    Preserves string literals (``'...'``, ``"..."``, `` `...` ``) and backslash
    escapes, and preserves newlines so line-oriented constructs remain intact.
    """
    n = len(js)
    out: list[str] = []
    i = 0
    while i < n:
        c = js[i]
        # String literals: single, double, template
        if c in ("'", '"', "`"):
            quote = c
            out.append(c)
            i += 1
            while i < n:
                ch = js[i]
                out.append(ch)
                if ch == "\\" and i + 1 < n:
                    out.append(js[i + 1])
                    i += 2
                    continue
                i += 1
                if ch == quote:
                    break
            continue

        # Line comment //
        if c == "/" and i + 1 < n and js[i + 1] == "/":
            i += 2
            while i < n and js[i] != "\n":
                i += 1
            # Keep the newline itself if present
            continue

        # Block comment /* ... */
        if c == "/" and i + 1 < n and js[i + 1] == "*":
            i += 2
            has_nl = False
            while i < n:
                if js[i] == "*" and i + 1 < n and js[i + 1] == "/":
                    i += 2
                    break
                if js[i] == "\n":
                    has_nl = True
                i += 1
            out.append("\n" if has_nl else " ")
            continue

        out.append(c)
        i += 1
    return "".join(out)


def strip_html_comments(html: str) -> str:
    """Strip ``<!-- ... -->`` HTML comments in a single O(N) pass.

    Respects quoted attribute values inside HTML tags and string literals inside
    ``<script>`` blocks so ``<input value="<!-- keep -->">`` and
    ``var s = "<!-- keep -->";`` are never corrupted.
    """
    n = len(html)
    out: list[str] = []
    i = 0
    in_script = False

    while i < n:
        if in_script:
            # Inside <script>...</script>: preserve JS strings, look for </script>
            c = html[i]
            if c in ("'", '"', "`"):
                quote = c
                out.append(c)
                i += 1
                while i < n:
                    ch = html[i]
                    out.append(ch)
                    if ch == "\\" and i + 1 < n:
                        out.append(html[i + 1])
                        i += 2
                        continue
                    i += 1
                    if ch == quote:
                        break
                continue
            if c == "<" and html[i:i + 9].lower() == "</script>":
                in_script = False
                out.append(html[i:i + 9])
                i += 9
                continue
            out.append(c)
            i += 1
            continue

        if html.startswith("<!--", i):
            end = html.find("-->", i + 4)
            if end < 0:
                # Unclosed HTML comment: strip to EOF
                break
            i = end + 3
            continue

        c = html[i]
        if c == "<":
            # Scan tag while respecting quoted attribute values
            start = i
            out.append(c)
            i += 1
            while i < n:
                ch = html[i]
                out.append(ch)
                if ch in ("'", '"'):
                    q = ch
                    i += 1
                    while i < n:
                        qch = html[i]
                        out.append(qch)
                        i += 1
                        if qch == q:
                            break
                    continue
                i += 1
                if ch == ">":
                    break
            tag_text = html[start:i].lower()
            if tag_text.startswith("<script") and not tag_text.endswith("/>"):
                # Ensure tag name is exactly script (followed by whitespace or >)
                if len(tag_text) == 8 or tag_text[7] in " \t\r\n>":
                    in_script = True
            continue

        out.append(c)
        i += 1

    return "".join(out)


# ---------------------------------------------------------------------------
# JsLiteralParser: zero-eval bounded JS literal & assignment parser
# ---------------------------------------------------------------------------

_ASSIGN_RE = re.compile(
    r"(?:^|[;\n\r{}])\s*(?:(?:var|let|const)\s+)?([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*=\s*",
    re.MULTILINE,
)
_NUM_RE = re.compile(r"-?(?:0[xX][0-9a-fA-F]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)")
_IDENT_RE = re.compile(r"[A-Za-z_$][\w$]*")


class JsLiteralParser:
    """Zero-``eval`` bounded parser for JS literals and variable assignments.

    Supports:
    - ``var`` / ``let`` / ``const`` / bare assignments
    - Arrays ``[...]`` and ``new Array(...)``
    - Object literals ``{k: v, "a": 1, 'b': 2}``
    - ``JSON.parse('...')`` / ``JSON.parse("...")``
    - Booleans, ``null``, ``undefined``, numbers (int/hex/float/sci), strings
    - Strict bounds: ``max_depth``, ``max_items``, ``max_input_bytes``
      raising :class:`ParseLimitError` instead of ``RecursionError``.
    """

    def __init__(
        self,
        *,
        max_depth: int = 32,
        max_items: int = 20_000,
        max_input_bytes: int = 2_000_000,
    ) -> None:
        self.max_depth = max_depth
        self.max_items = max_items
        self.max_input_bytes = max_input_bytes

    def _check_input_size(self, src: str) -> None:
        if len(src.encode("utf-8", errors="ignore")) > self.max_input_bytes:
            raise ParseLimitError(
                f"JS input exceeds max_input_bytes ({self.max_input_bytes})"
            )

    def parse_value(self, src: str, start: int = 0) -> Any:
        self._check_input_size(src)
        cursor = _JsCursor(
            src,
            start,
            max_depth=self.max_depth,
            max_items=self.max_items,
        )
        return cursor.parse_value(depth=0)

    def parse_vars(self, src: str, *, include_raw: bool = True) -> dict[str, Any]:
        """Parse all ``var/let/const/bare name = <literal>`` assignments.

        ``ParseLimitError`` is never swallowed. Other non-literal expressions
        are stored as ``{"_raw": "..."}`` when ``include_raw=True``.
        """
        self._check_input_size(src)
        cleaned = strip_js_comments(src)
        out: dict[str, Any] = {}
        total_items = 0

        for m in _ASSIGN_RE.finditer(cleaned):
            name = m.group(1)
            # Avoid matching comparison operators like == or ===
            pos = m.end()
            if pos < len(cleaned) and cleaned[pos] == "=":
                continue
            cursor = _JsCursor(
                cleaned,
                pos,
                max_depth=self.max_depth,
                max_items=self.max_items - total_items,
            )
            try:
                val = cursor.parse_value(depth=0)
                total_items += cursor.items
                if total_items > self.max_items:
                    raise ParseLimitError(
                        f"JS item count exceeds max_items ({self.max_items})"
                    )
                out[name] = val
            except ParseLimitError:
                raise
            except ValueError:
                if include_raw:
                    end = cleaned.find(";", pos)
                    snippet = cleaned[pos: end if end >= 0 else pos + 200].strip()
                    out[name] = {"_raw": snippet}
        return out


class _JsCursor:
    def __init__(self, s: str, i: int, *, max_depth: int, max_items: int) -> None:
        self.s = s
        self.i = i
        self.n = len(s)
        self.max_depth = max_depth
        self.max_items = max_items
        self.items = 0

    def _bump_items(self, count: int = 1) -> None:
        self.items += count
        if self.items > self.max_items:
            raise ParseLimitError(
                f"JS literal exceeds max_items ({self.max_items})"
            )

    def _ws(self) -> None:
        s, n = self.s, self.n
        while self.i < n:
            c = s[self.i]
            if c in " \t\r\n":
                self.i += 1
            elif c == "/" and self.i + 1 < n and s[self.i + 1] == "/":
                j = s.find("\n", self.i + 2)
                self.i = n if j < 0 else j + 1
            elif c == "/" and self.i + 1 < n and s[self.i + 1] == "*":
                j = s.find("*/", self.i + 2)
                self.i = n if j < 0 else j + 2
            else:
                break

    def parse_value(self, depth: int) -> Any:
        if depth > self.max_depth:
            raise ParseLimitError(
                f"JS nesting depth exceeds max_depth ({self.max_depth})"
            )
        self._ws()
        if self.i >= self.n:
            raise ValueError("unexpected EOF in JS literal")

        s = self.s
        c = s[self.i]

        if c in ("'", '"', "`"):
            self._bump_items()
            return self._string(c)

        if c == "[":
            return self._array("[", "]", depth + 1)

        if c == "{":
            return self._object(depth + 1)

        # new Array(...)
        if s.startswith("new", self.i) and self._is_word_boundary(self.i + 3):
            saved = self.i
            self.i += 3
            self._ws()
            if s.startswith("Array", self.i) and self._is_word_boundary(self.i + 5):
                self.i += 5
                self._ws()
                if self.i < self.n and s[self.i] == "(":
                    return self._array("(", ")", depth + 1)
                self._bump_items()
                return []
            self.i = saved

        # JSON.parse('...')
        if s.startswith("JSON.parse", self.i) and self._is_word_boundary(self.i + 10):
            self.i += 10
            self._ws()
            if self.i >= self.n or s[self.i] != "(":
                raise ValueError("expected '(' after JSON.parse")
            self.i += 1
            self._ws()
            if self.i >= self.n or s[self.i] not in ("'", '"', "`"):
                raise ValueError("JSON.parse argument must be a string literal")
            raw_json = self._string(s[self.i])
            self._ws()
            if self.i >= self.n or s[self.i] != ")":
                raise ValueError("expected ')' after JSON.parse argument")
            self.i += 1
            return self._parse_bounded_json(raw_json, depth + 1)

        # Numbers
        m = _NUM_RE.match(s, self.i)
        if m:
            self.i = m.end()
            self._bump_items()
            tok = m.group(0)
            low = tok.lower()
            if low.startswith("0x") or low.startswith("-0x"):
                return int(tok, 16)
            if "." in tok or "e" in low:
                return float(tok)
            return int(tok)

        # Keywords
        for kw, val in (
            ("true", True),
            ("false", False),
            ("null", None),
            ("undefined", None),
        ):
            if s.startswith(kw, self.i) and self._is_word_boundary(self.i + len(kw)):
                self.i += len(kw)
                self._bump_items()
                return val

        raise ValueError(f"not a JS literal at offset {self.i}")

    def _is_word_boundary(self, pos: int) -> bool:
        if pos >= self.n:
            return True
        ch = self.s[pos]
        return not (ch.isalnum() or ch in ("_", "$"))

    def _string(self, quote: str) -> str:
        s, n = self.s, self.n
        self.i += 1
        out: list[str] = []
        while self.i < n:
            ch = s[self.i]
            if ch == "\\" and self.i + 1 < n:
                nxt = s[self.i + 1]
                if nxt == "x" and self.i + 3 < n:
                    hex_str = s[self.i + 2:self.i + 4]
                    try:
                        out.append(chr(int(hex_str, 16)))
                        self.i += 4
                        continue
                    except ValueError:
                        pass
                elif nxt == "u" and self.i + 5 < n:
                    hex_str = s[self.i + 2:self.i + 6]
                    try:
                        out.append(chr(int(hex_str, 16)))
                        self.i += 6
                        continue
                    except ValueError:
                        pass
                out.append(
                    {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "\\": "\\", "'": "'", '"': '"'}.get(
                        nxt, nxt
                    )
                )
                self.i += 2
                continue
            if ch == quote:
                self.i += 1
                return "".join(out)
            out.append(ch)
            self.i += 1
        raise ValueError("unterminated JS string")

    def _array(self, open_ch: str, close_ch: str, depth: int) -> list[Any]:
        if depth > self.max_depth:
            raise ParseLimitError(
                f"JS nesting depth exceeds max_depth ({self.max_depth})"
            )
        self.i += 1
        self._bump_items()
        items: list[Any] = []
        while True:
            self._ws()
            if self.i >= self.n:
                raise ValueError(f"unterminated array (expected {close_ch!r})")
            if self.s[self.i] == close_ch:
                self.i += 1
                return items
            if self.s[self.i] == ",":
                # Elided/sparse array element
                self._bump_items()
                items.append(None)
                self.i += 1
                continue
            items.append(self.parse_value(depth))
            self._ws()
            if self.i < self.n and self.s[self.i] == ",":
                self.i += 1
                continue
            if self.i < self.n and self.s[self.i] == close_ch:
                self.i += 1
                return items
            raise ValueError(f"expected ',' or {close_ch!r} in array at {self.i}")

    def _object(self, depth: int) -> dict[str, Any]:
        if depth > self.max_depth:
            raise ParseLimitError(
                f"JS nesting depth exceeds max_depth ({self.max_depth})"
            )
        self.i += 1
        self._bump_items()
        obj: dict[str, Any] = {}
        while True:
            self._ws()
            if self.i >= self.n:
                raise ValueError("unterminated JS object literal")
            if self.s[self.i] == "}":
                self.i += 1
                return obj

            # Key: string, identifier, or number
            ch = self.s[self.i]
            if ch in ("'", '"'):
                key = self._string(ch)
            else:
                m = _IDENT_RE.match(self.s, self.i)
                if m:
                    key = m.group(0)
                    self.i = m.end()
                else:
                    nm = _NUM_RE.match(self.s, self.i)
                    if nm:
                        key = nm.group(0)
                        self.i = nm.end()
                    else:
                        raise ValueError(f"invalid object key at offset {self.i}")

            self._ws()
            if self.i >= self.n or self.s[self.i] != ":":
                raise ValueError(f"expected ':' after object key {key!r} at {self.i}")
            self.i += 1
            val = self.parse_value(depth)
            obj[key] = val

            self._ws()
            if self.i < self.n and self.s[self.i] == ",":
                self.i += 1
                continue
            if self.i < self.n and self.s[self.i] == "}":
                self.i += 1
                return obj
            raise ValueError(f"expected ',' or '}}' in object at {self.i}")

    def _parse_bounded_json(self, raw_json: str, base_depth: int) -> Any:
        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON inside JSON.parse: {exc}") from exc

        # Iteratively verify depth and item count (no Python recursion)
        stack: list[tuple[Any, int]] = [(data, base_depth)]
        while stack:
            node, d = stack.pop()
            if d > self.max_depth:
                raise ParseLimitError(
                    f"JSON.parse nesting depth exceeds max_depth ({self.max_depth})"
                )
            self._bump_items()
            if isinstance(node, dict):
                for v in node.values():
                    stack.append((v, d + 1))
            elif isinstance(node, list):
                for v in node:
                    stack.append((v, d + 1))
        return data


# ---------------------------------------------------------------------------
# Lightweight DOM tree + DomExtractor (stdlib html.parser)
# ---------------------------------------------------------------------------

_VOID_TAGS = frozenset(
    {
        "area", "base", "br", "col", "embed", "hr", "img", "input",
        "link", "meta", "param", "source", "track", "wbr",
    }
)


@dataclass
class DomNode:
    tag: str
    attrs: dict[str, str] = field(default_factory=dict)
    children: list[DomNode | str] = field(default_factory=list)
    parent: DomNode | None = field(default=None, repr=False)

    @property
    def id(self) -> str:
        return self.attrs.get("id", "")

    @property
    def classes(self) -> set[str]:
        raw = self.attrs.get("class", "")
        return set(raw.split()) if raw else set()

    @property
    def text(self) -> str:
        parts: list[str] = []
        self._collect_text(parts)
        return re.sub(r"\s+", " ", "".join(parts)).strip()

    @property
    def raw_text(self) -> str:
        parts: list[str] = []
        self._collect_text(parts)
        return "".join(parts)

    def _collect_text(self, parts: list[str]) -> None:
        stack: list[DomNode | str] = list(reversed(self.children))
        while stack:
            cur = stack.pop()
            if isinstance(cur, str):
                parts.append(cur)
            elif cur.tag not in ("script", "style"):
                stack.extend(reversed(cur.children))

    def iter_elements(self) -> list[DomNode]:
        out: list[DomNode] = []
        stack: list[DomNode] = [self]
        while stack:
            cur = stack.pop()
            out.append(cur)
            for ch in reversed(cur.children):
                if isinstance(ch, DomNode):
                    stack.append(ch)
        return out


class _TreeBuilder(HTMLParser):
    def __init__(self, *, max_depth: int = 64, max_nodes: int = 50_000) -> None:
        super().__init__(convert_charrefs=True)
        self.root = DomNode(tag="document")
        self._stack: list[DomNode] = [self.root]
        self._max_depth = max_depth
        self._max_nodes = max_nodes
        self._node_count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        self._node_count += 1
        if self._node_count > self._max_nodes:
            raise ParseLimitError(f"HTML node count exceeds max_nodes ({self._max_nodes})")
        if len(self._stack) > self._max_depth:
            raise ParseLimitError(f"HTML nesting depth exceeds max_depth ({self._max_depth})")
        attr_dict = {k.lower(): ("" if v is None else v) for k, v in attrs}
        parent = self._stack[-1]
        node = DomNode(tag=t, attrs=attr_dict, parent=parent)
        parent.children.append(node)
        if t not in _VOID_TAGS:
            self._stack.append(node)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        self._node_count += 1
        if self._node_count > self._max_nodes:
            raise ParseLimitError(f"HTML node count exceeds max_nodes ({self._max_nodes})")
        attr_dict = {k.lower(): ("" if v is None else v) for k, v in attrs}
        parent = self._stack[-1]
        node = DomNode(tag=t, attrs=attr_dict, parent=parent)
        parent.children.append(node)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        for idx in range(len(self._stack) - 1, 0, -1):
            if self._stack[idx].tag == t:
                del self._stack[idx:]
                break

    def handle_data(self, data: str) -> None:
        if data:
            self._stack[-1].children.append(data)


# CSS-lite selector parser & matcher
_SIMPLE_SEL_TOKEN_RE = re.compile(
    r"""
    (?P<id>\#[A-Za-z0-9_-]+)
    | (?P<cls>\.[A-Za-z0-9_-]+)
    | (?P<attr>\[\s*(?P<aname>[A-Za-z0-9_:-]+)\s*(?:(?P<aop>\*=|\^=|\$=|=)\s*(?:"(?P<adq>[^"]*)"|'(?P<asq>[^']*)'|(?P<abare>[^\s\]]+)))?\s*\])
    | (?P<tag>[A-Za-z*][A-Za-z0-9_-]*)
    """,
    re.VERBOSE,
)


@dataclass(frozen=True)
class _SimpleSelector:
    tag: str | None = None
    id_val: str | None = None
    classes: tuple[str, ...] = ()
    attrs: tuple[tuple[str, str | None, str | None], ...] = ()

    def matches(self, node: DomNode) -> bool:
        if node.tag == "document":
            return False
        if self.tag and self.tag != "*" and node.tag != self.tag:
            return False
        if self.id_val is not None and node.id != self.id_val:
            return False
        if self.classes:
            node_classes = node.classes
            for cls in self.classes:
                if cls not in node_classes:
                    return False
        for aname, aop, aval in self.attrs:
            if aname not in node.attrs:
                return False
            actual = node.attrs[aname]
            if aop == "=" and actual != aval:
                return False
            if aop == "*=" and (aval or "") not in actual:
                return False
            if aop == "^=" and not actual.startswith(aval or ""):
                return False
            if aop == "$=" and not actual.endswith(aval or ""):
                return False
        return True


def _parse_simple_selector(part: str) -> _SimpleSelector:
    tag: str | None = None
    id_val: str | None = None
    classes: list[str] = []
    attrs: list[tuple[str, str | None, str | None]] = []
    pos = 0
    n = len(part)
    while pos < n:
        m = _SIMPLE_SEL_TOKEN_RE.match(part, pos)
        if not m:
            raise ValueError(f"Unsupported CSS selector fragment: {part[pos:]!r}")
        if m.group("tag"):
            tag = m.group("tag").lower()
        elif m.group("id"):
            id_val = m.group("id")[1:]
        elif m.group("cls"):
            classes.append(m.group("cls")[1:])
        elif m.group("attr"):
            aname = m.group("aname").lower()
            aop = m.group("aop")
            aval = m.group("adq")
            if aval is None:
                aval = m.group("asq")
            if aval is None:
                aval = m.group("abare")
            attrs.append((aname, aop, aval))
        pos = m.end()
    return _SimpleSelector(tag=tag, id_val=id_val, classes=tuple(classes), attrs=tuple(attrs))


def _tokenize_selector_chain(selector: str) -> list[tuple[str, _SimpleSelector]]:
    """Parse ``a b > c`` into ``[('', a), (' ', b), ('>', c)]``."""
    tokens: list[str] = []
    buf: list[str] = []
    in_bracket = 0
    in_quote: str | None = None
    for ch in selector.strip():
        if in_quote:
            buf.append(ch)
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ("'", '"'):
            in_quote = ch
            buf.append(ch)
            continue
        if ch == "[":
            in_bracket += 1
            buf.append(ch)
            continue
        if ch == "]":
            in_bracket = max(0, in_bracket - 1)
            buf.append(ch)
            continue
        if in_bracket == 0 and ch in (" ", "\t", ">"):
            if buf:
                tokens.append("".join(buf))
                buf = []
            if ch == ">":
                tokens.append(">")
            continue
        buf.append(ch)
    if buf:
        tokens.append("".join(buf))

    chain: list[tuple[str, _SimpleSelector]] = []
    combinator = ""
    for tok in tokens:
        if tok == ">":
            combinator = ">"
            continue
        if not chain:
            chain.append(("", _parse_simple_selector(tok)))
        else:
            chain.append((combinator or " ", _parse_simple_selector(tok)))
        combinator = ""
    return chain


def _matches_chain(
    node: DomNode,
    chain: list[tuple[str, _SimpleSelector]],
    *,
    _memo: dict[tuple[int, int], bool] | None = None,
    _idx: int | None = None,
) -> bool:
    if not chain:
        return False
    if _memo is None:
        _memo = {}
    idx = len(chain) - 1 if _idx is None else _idx
    if idx < 0:
        return False
    key = (id(node), idx)
    if key in _memo:
        return _memo[key]
    if not chain[idx][1].matches(node):
        _memo[key] = False
        return False
    if idx == 0:
        _memo[key] = True
        return True
    comb = chain[idx][0]
    if comb == ">":
        parent = node.parent
        res = parent is not None and _matches_chain(parent, chain, _memo=_memo, _idx=idx - 1)
        _memo[key] = res
        return res
    # Descendant combinator: walk ancestors with memoization
    anc = node.parent
    res = False
    while anc is not None and anc.tag != "document":
        if _matches_chain(anc, chain, _memo=_memo, _idx=idx - 1):
            res = True
            break
        anc = anc.parent
    _memo[key] = res
    return res


def _extract_document_write_html(js_text: str) -> str:
    """Extract concatenated string literals from ``document.write(...)`` in O(N)."""
    cleaned = strip_js_comments(js_text)
    out: list[str] = []
    needle = "document.write"
    n = len(cleaned)
    pos = 0
    while pos < n:
        idx = cleaned.find(needle, pos)
        if idx < 0:
            break
        i = idx + len(needle)
        # Support document.writeln as well
        if cleaned.startswith("ln", i):
            i += 2
        while i < n and cleaned[i] in " \t\r\n":
            i += 1
        if i >= n or cleaned[i] != "(":
            pos = idx + len(needle)
            continue
        i += 1
        depth = 1
        while i < n and depth > 0:
            ch = cleaned[i]
            if ch in ("'", '"', "`"):
                q = ch
                i += 1
                buf: list[str] = []
                while i < n:
                    c2 = cleaned[i]
                    if c2 == "\\" and i + 1 < n:
                        nxt = cleaned[i + 1]
                        buf.append({"n": "\n", "r": "\r", "t": "\t"}.get(nxt, nxt))
                        i += 2
                        continue
                    if c2 == q:
                        i += 1
                        break
                    buf.append(c2)
                    i += 1
                out.append("".join(buf))
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            i += 1
        pos = i
    return "\n".join(out)


class DomExtractor:
    """Stdlib HTML DOM extractor: CSS-lite select, tables, forms, links, meta, GFM markdown."""

    @staticmethod
    def parse(html: str) -> DomNode:
        cleaned = strip_html_comments(html)
        builder = _TreeBuilder()
        builder.feed(cleaned)
        builder.close()
        return builder.root

    @classmethod
    def select(cls, html: str | DomNode, selector: str) -> list[DomNode]:
        root = html if isinstance(html, DomNode) else cls.parse(html)
        chains = [
            _tokenize_selector_chain(s)
            for s in selector.split(",")
            if s.strip()
        ]
        if not chains:
            return []
        matched: list[DomNode] = []
        seen: set[int] = set()
        memos: list[dict[tuple[int, int], bool]] = [{} for _ in chains]
        for el in root.iter_elements():
            if el.tag == "document":
                continue
            if any(_matches_chain(el, ch, _memo=memo) for ch, memo in zip(chains, memos, strict=True)):
                eid = id(el)
                if eid not in seen:
                    seen.add(eid)
                    matched.append(el)
        return matched

    @classmethod
    def extract_tables(
        cls,
        html: str | DomNode,
        selector: str | None = None,
    ) -> list[dict[str, Any]]:
        """Extract HTML tables normalizing ``<thead>``/``<tbody>``, ``colspan``, and ``rowspan``."""
        root = html if isinstance(html, DomNode) else cls.parse(html)
        if selector:
            candidates = cls.select(root, selector)
            tables = [n for n in candidates if n.tag == "table"]
            if not tables:
                for c in candidates:
                    tables.extend(n for n in c.iter_elements() if n.tag == "table")
        else:
            tables = [n for n in root.iter_elements() if n.tag == "table"]

        results: list[dict[str, Any]] = []
        for tbl in tables:
            results.append(cls._parse_single_table(tbl))
        return results

    @staticmethod
    def _direct_table_rows(table: DomNode) -> tuple[list[DomNode], list[DomNode]]:
        head_rows: list[DomNode] = []
        body_rows: list[DomNode] = []
        for ch in table.children:
            if not isinstance(ch, DomNode):
                continue
            if ch.tag == "thead":
                for r in ch.children:
                    if isinstance(r, DomNode) and r.tag == "tr":
                        head_rows.append(r)
            elif ch.tag in ("tbody", "tfoot"):
                for r in ch.children:
                    if isinstance(r, DomNode) and r.tag == "tr":
                        body_rows.append(r)
            elif ch.tag == "tr":
                body_rows.append(ch)
        return head_rows, body_rows

    @classmethod
    def _parse_single_table(cls, table: DomNode) -> dict[str, Any]:
        head_rows, body_rows = cls._direct_table_rows(table)
        all_tr = head_rows + body_rows
        if not all_tr:
            return {"headers": [], "rows": [], "records": []}

        # Expand colspan/rowspan into a 2D grid
        grid: list[list[str]] = []
        occupied: dict[tuple[int, int], str] = {}
        is_header_row: list[bool] = []
        head_count = len(head_rows)

        total_cells = 0
        max_grid_cells = 50_000
        for r_idx, tr in enumerate(all_tr):
            cells = [
                c for c in tr.children
                if isinstance(c, DomNode) and c.tag in ("td", "th")
            ]
            row_vals: list[str] = []
            c_idx = 0

            def _fill_occupied(_r_idx: int = r_idx, _row_vals: list[str] = row_vals) -> None:
                nonlocal c_idx
                while (_r_idx, c_idx) in occupied:
                    _row_vals.append(occupied.pop((_r_idx, c_idx)))
                    c_idx += 1

            for cell in cells:
                _fill_occupied()
                text = cell.text
                try:
                    colspan = max(1, min(64, int(cell.attrs.get("colspan", "1"))))
                except ValueError:
                    colspan = 1
                try:
                    rowspan = max(1, min(64, int(cell.attrs.get("rowspan", "1"))))
                except ValueError:
                    rowspan = 1

                total_cells += colspan * rowspan
                if total_cells > max_grid_cells or len(occupied) > max_grid_cells:
                    raise ParseLimitError(f"Table grid exceeds max_grid_cells ({max_grid_cells})")

                for dc in range(colspan):
                    row_vals.append(text)
                    for dr in range(1, rowspan):
                        occupied[(r_idx + dr, c_idx + dc)] = text
                c_idx += colspan

            _fill_occupied()
            grid.append(row_vals)
            all_th = bool(cells) and all(c.tag == "th" for c in cells)
            is_header_row.append(r_idx < head_count or (r_idx == 0 and all_th))

        max_cols = max((len(r) for r in grid), default=0)
        for r in grid:
            if len(r) < max_cols:
                r.extend([""] * (max_cols - len(r)))

        headers: list[str] = []
        data_rows: list[list[str]] = []
        header_grid = [r for r, is_h in zip(grid, is_header_row, strict=True) if is_h]
        data_rows = [r for r, is_h in zip(grid, is_header_row, strict=True) if not is_h]

        if header_grid:
            # Combine multi-row headers if present, deduplicating identical spanned labels
            for col in range(max_cols):
                parts: list[str] = []
                for hr in header_grid:
                    val = hr[col].strip()
                    if val and (not parts or parts[-1] != val):
                        parts.append(val)
                headers.append(" / ".join(parts) if parts else f"col_{col}")

        records: list[dict[str, str]] = []
        col_names = headers if headers else [f"col_{i}" for i in range(max_cols)]
        for row in data_rows:
            rec: dict[str, str] = {}
            for i, val in enumerate(row):
                key = col_names[i] if i < len(col_names) else f"col_{i}"
                rec[key] = val
            records.append(rec)

        return {"headers": headers, "rows": data_rows, "records": records}

    @classmethod
    def extract_forms(
        cls,
        html: str,
        *,
        include_js_write: bool = True,
    ) -> list[dict[str, Any]]:
        """Extract forms (static HTML + optional ``document.write`` fields), stripping comments first."""
        root = cls.parse(html)
        forms_out: list[dict[str, Any]] = []
        form_nodes = [n for n in root.iter_elements() if n.tag == "form"]

        for idx, form in enumerate(form_nodes):
            name = form.attrs.get("name") or form.attrs.get("id") or f"form{idx}"
            method = form.attrs.get("method", "GET").upper()
            action = form.attrs.get("action", "")
            fields: list[str] = []
            hidden: dict[str, str] = {}
            inputs: list[dict[str, str]] = []

            def _add_control(
                node: DomNode,
                source: str,
                _fields: list[str] = fields,
                _hidden: dict[str, str] = hidden,
                _inputs: list[dict[str, str]] = inputs,
            ) -> None:
                fname = node.attrs.get("name", "")
                if not fname:
                    return
                ftype = node.attrs.get("type", node.tag).lower()
                fval = node.attrs.get("value", "")
                if node.tag == "textarea" and not fval:
                    fval = node.text
                if fname not in _fields:
                    _fields.append(fname)
                if ftype == "hidden" and "value" in node.attrs:
                    _hidden[fname] = fval
                _inputs.append(
                    {"name": fname, "type": ftype, "value": fval, "source": source}
                )

            for el in form.iter_elements():
                if el.tag in ("input", "select", "textarea", "button"):
                    _add_control(el, "static")

            if include_js_write:
                script_chunks: list[str] = []
                for el in form.iter_elements():
                    if el.tag == "script":
                        script_chunks.append(el.raw_text)
                if script_chunks:
                    written_html = _extract_document_write_html("\n".join(script_chunks))
                    if written_html.strip():
                        frag = cls.parse(written_html)
                        for el in frag.iter_elements():
                            if el.tag in ("input", "select", "textarea", "button"):
                                _add_control(el, "js_write")

            forms_out.append(
                {
                    "name": name,
                    "id": form.attrs.get("id", ""),
                    "method": method,
                    "action": action,
                    "fields": fields,
                    "hidden": hidden,
                    "inputs": inputs,
                }
            )
        return forms_out

    @classmethod
    def extract_links(cls, html: str | DomNode) -> list[dict[str, str]]:
        root = html if isinstance(html, DomNode) else cls.parse(html)
        links: list[dict[str, str]] = []
        for el in root.iter_elements():
            if el.tag == "a" and "href" in el.attrs:
                links.append(
                    {
                        "href": el.attrs.get("href", ""),
                        "text": el.text,
                        "rel": el.attrs.get("rel", ""),
                        "title": el.attrs.get("title", ""),
                    }
                )
        return links

    @classmethod
    def extract_meta(cls, html: str | DomNode) -> dict[str, Any]:
        root = html if isinstance(html, DomNode) else cls.parse(html)
        title = ""
        charset = ""
        meta: dict[str, str] = {}
        for el in root.iter_elements():
            if el.tag == "title" and not title:
                title = el.text
            elif el.tag == "meta":
                if "charset" in el.attrs and not charset:
                    charset = el.attrs["charset"]
                key = (
                    el.attrs.get("name")
                    or el.attrs.get("property")
                    or el.attrs.get("http-equiv")
                )
                if key and "content" in el.attrs:
                    meta[key.lower()] = el.attrs["content"]
        return {"title": title, "charset": charset, "meta": meta}

    @classmethod
    def html_to_markdown(cls, html: str | DomNode) -> str:
        """Convert HTML to clean GFM Markdown (headings, lists, code blocks, links, tables)."""
        root = html if isinstance(html, DomNode) else cls.parse(html)
        body = None
        for el in root.iter_elements():
            if el.tag == "body":
                body = el
                break
        target = body or root
        lines: list[str] = []
        cls._render_md_node(target, lines, list_depth=0)
        text = "\n".join(lines)
        # Collapse 3+ consecutive newlines to 2
        text = re.sub(r"\n{3,}", "\n\n", text)
        return text.strip()

    @classmethod
    def _render_md_inline(cls, node: DomNode | str) -> str:
        if isinstance(node, str):
            return re.sub(r"\s+", " ", node)
        tag = node.tag
        if tag in ("script", "style", "noscript"):
            return ""
        if tag == "br":
            return "\n"
        if tag == "code":
            inner = node.raw_text.strip()
            return f"`{inner}`"
        if tag in ("strong", "b"):
            inner = "".join(cls._render_md_inline(c) for c in node.children).strip()
            return f"**{inner}**" if inner else ""
        if tag in ("em", "i"):
            inner = "".join(cls._render_md_inline(c) for c in node.children).strip()
            return f"*{inner}*" if inner else ""
        if tag == "a":
            href = node.attrs.get("href", "").strip()
            label = "".join(cls._render_md_inline(c) for c in node.children).strip() or href
            return f"[{label}]({href})" if href else label
        return "".join(cls._render_md_inline(c) for c in node.children)

    @classmethod
    def _render_md_node(cls, node: DomNode, lines: list[str], *, list_depth: int) -> None:
        tag = node.tag
        if tag in ("script", "style", "head", "noscript"):
            return

        if tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
            level = int(tag[1])
            text = "".join(cls._render_md_inline(c) for c in node.children).strip()
            if text:
                lines.append("")
                lines.append(f"{'#' * level} {text}")
                lines.append("")
            return

        if tag == "pre":
            code_node = next(
                (c for c in node.children if isinstance(c, DomNode) and c.tag == "code"),
                None,
            )
            lang = ""
            if code_node is not None:
                for cls_name in code_node.classes:
                    if cls_name.startswith("language-"):
                        lang = cls_name[len("language-"):]
                        break
                code_text = code_node.raw_text.strip("\n")
            else:
                code_text = node.raw_text.strip("\n")
            lines.append("")
            lines.append(f"```{lang}")
            lines.append(code_text)
            lines.append("```")
            lines.append("")
            return

        if tag == "table":
            tbl = cls._parse_single_table(node)
            headers = tbl["headers"]
            rows = tbl["rows"]
            if not headers and rows:
                headers = rows[0]
                rows = rows[1:]
            if headers:
                def _esc(s: str) -> str:
                    return s.replace("|", "\\|").replace("\n", " ").strip()

                lines.append("")
                lines.append("| " + " | ".join(_esc(h) for h in headers) + " |")
                lines.append("| " + " | ".join("---" for _ in headers) + " |")
                for row in rows:
                    padded = row + [""] * max(0, len(headers) - len(row))
                    lines.append("| " + " | ".join(_esc(v) for v in padded[: len(headers)]) + " |")
                lines.append("")
            return

        if tag in ("ul", "ol"):
            lines.append("")
            idx = 1
            for ch in node.children:
                if isinstance(ch, DomNode) and ch.tag == "li":
                    indent = "  " * list_depth
                    prefix = f"{idx}. " if tag == "ol" else "- "
                    idx += 1
                    inline_parts: list[str] = []
                    nested_lists: list[DomNode] = []
                    for sub in ch.children:
                        if isinstance(sub, DomNode) and sub.tag in ("ul", "ol"):
                            nested_lists.append(sub)
                        else:
                            inline_parts.append(cls._render_md_inline(sub))
                    item_text = "".join(inline_parts).strip()
                    lines.append(f"{indent}{prefix}{item_text}")
                    for nl in nested_lists:
                        cls._render_md_node(nl, lines, list_depth=list_depth + 1)
            lines.append("")
            return

        if tag == "blockquote":
            inner_lines: list[str] = []
            for ch in node.children:
                if isinstance(ch, DomNode):
                    cls._render_md_node(ch, inner_lines, list_depth=list_depth)
                else:
                    t = ch.strip()
                    if t:
                        inner_lines.append(t)
            lines.append("")
            for il in inner_lines:
                if il.strip():
                    lines.append(f"> {il.strip()}")
            lines.append("")
            return

        if tag == "p":
            text = "".join(cls._render_md_inline(c) for c in node.children).strip()
            if text:
                lines.append("")
                lines.append(text)
                lines.append("")
            return

        if tag == "hr":
            lines.append("")
            lines.append("---")
            lines.append("")
            return

        # Container tags (div, body, section, main, article, document, etc.)
        inline_buf: list[str] = []

        def _flush_inline() -> None:
            if inline_buf:
                txt = "".join(inline_buf).strip()
                if txt:
                    lines.append(txt)
                inline_buf.clear()

        block_tags = {
            "h1", "h2", "h3", "h4", "h5", "h6", "p", "div", "section",
            "article", "main", "header", "footer", "nav", "ul", "ol",
            "pre", "table", "blockquote", "hr", "form",
        }
        for ch in node.children:
            if isinstance(ch, str):
                if ch.strip():
                    inline_buf.append(cls._render_md_inline(ch))
            elif ch.tag in block_tags:
                _flush_inline()
                cls._render_md_node(ch, lines, list_depth=list_depth)
            else:
                inline_buf.append(cls._render_md_inline(ch))
        _flush_inline()


# ---------------------------------------------------------------------------
# JsonPathExtractor: safe dot/bracket/wildcard extractor (zero eval)
# ---------------------------------------------------------------------------

_JP_TOKEN_RE = re.compile(
    r"""
    \.(?P<dot>[A-Za-z0-9_$-]+|\*)
    | \[\s*(?:
        (?P<star>\*)
        | (?P<index>-?\d+)
        | '(?P<sq>[^']*)'
        | "(?P<dq>[^"]*)"
      )\s*\]
    """,
    re.VERBOSE,
)


class JsonPathExtractor:
    """Safe, zero-``eval`` JSONPath-lite extractor (``$.a.b[0].c``, ``$.items[*].id``)."""

    @staticmethod
    def compile(path: str) -> list[tuple[str, Any]]:
        if not isinstance(path, str) or not path.startswith("$"):
            raise ValueError(f"JSONPath must start with '$': {path!r}")
        pos = 1
        n = len(path)
        steps: list[tuple[str, Any]] = []
        while pos < n:
            m = _JP_TOKEN_RE.match(path, pos)
            if not m:
                raise ValueError(f"Invalid JSONPath syntax at offset {pos}: {path!r}")
            if m.group("dot") is not None:
                tok = m.group("dot")
                steps.append(("wildcard", None) if tok == "*" else ("key", tok))
            elif m.group("star") is not None:
                steps.append(("wildcard", None))
            elif m.group("index") is not None:
                steps.append(("index", int(m.group("index"))))
            elif m.group("sq") is not None:
                steps.append(("key", m.group("sq")))
            elif m.group("dq") is not None:
                steps.append(("key", m.group("dq")))
            pos = m.end()
        return steps

    @classmethod
    def extract(cls, data: Any, path: str) -> list[Any]:
        steps = cls.compile(path)
        current: list[Any] = [data]
        for op, arg in steps:
            nxt: list[Any] = []
            for item in current:
                if op == "key":
                    if isinstance(item, dict) and arg in item:
                        nxt.append(item[arg])
                elif op == "index":
                    if isinstance(item, list):
                        if -len(item) <= arg < len(item):
                            nxt.append(item[arg])
                elif op == "wildcard":
                    if isinstance(item, list):
                        nxt.extend(item)
                    elif isinstance(item, dict):
                        nxt.extend(item.values())
            current = nxt
            if not current:
                break
        return current

    @classmethod
    def extract_one(cls, data: Any, path: str, default: Any = None) -> Any:
        matches = cls.extract(data, path)
        return matches[0] if matches else default


# ---------------------------------------------------------------------------
# SchemaValidator: fail-closed validator
# ---------------------------------------------------------------------------

_TYPE_CHECKERS = {
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "null": lambda v: v is None,
}


_NESTED_QUANTIFIER_RE = re.compile(r"\((?:[^()\\]|\\.)*[*+?][^()]*\)[*+?{]")


def _compile_safe_schema_regex(pattern: str, path: str) -> re.Pattern[str]:
    if not isinstance(pattern, str):
        raise ExtractionSchemaError(f"{path}: schema pattern must be a string")
    if _NESTED_QUANTIFIER_RE.search(pattern):
        raise ExtractionSchemaError(
            f"{path}: unsafe nested quantifier regex pattern rejected (ReDoS protection): {pattern!r}"
        )
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ExtractionSchemaError(f"{path}: invalid regex pattern {pattern!r}: {exc}") from exc


class SchemaValidator:
    """Fail-closed JSON-schema-lite validator raising :class:`ExtractionSchemaError`."""

    def __init__(self, *, max_pattern_input_len: int = 4096, max_depth: int = 64) -> None:
        self.max_pattern_input_len = max_pattern_input_len
        self.max_depth = max_depth

    def validate(self, data: Any, schema: dict[str, Any], *, path: str = "$", _depth: int = 0) -> Any:
        if _depth > self.max_depth:
            raise ParseLimitError(f"{path}: schema validation depth exceeds max_depth ({self.max_depth})")
        if not isinstance(schema, dict):
            raise ExtractionSchemaError(f"{path}: schema must be a dict")

        expected_type = schema.get("type")
        if expected_type is not None:
            types = [expected_type] if isinstance(expected_type, str) else list(expected_type)
            matched = False
            for t in types:
                checker = _TYPE_CHECKERS.get(t)
                if checker is None:
                    raise ExtractionSchemaError(f"{path}: unknown schema type {t!r}")
                if checker(data):
                    matched = True
                    break
            if not matched:
                raise ExtractionSchemaError(
                    f"{path}: expected type {expected_type!r}, got {type(data).__name__}"
                )

        if "enum" in schema:
            allowed = schema["enum"]
            if data not in allowed:
                raise ExtractionSchemaError(
                    f"{path}: value {data!r} not in enum {allowed!r}"
                )

        if isinstance(data, (int, float)) and not isinstance(data, bool):
            if "min" in schema and data < schema["min"]:
                raise ExtractionSchemaError(
                    f"{path}: value {data} < min {schema['min']}"
                )
            if "max" in schema and data > schema["max"]:
                raise ExtractionSchemaError(
                    f"{path}: value {data} > max {schema['max']}"
                )

        if isinstance(data, str):
            if "min_length" in schema and len(data) < schema["min_length"]:
                raise ExtractionSchemaError(
                    f"{path}: string length {len(data)} < min_length {schema['min_length']}"
                )
            if "max_length" in schema and len(data) > schema["max_length"]:
                raise ExtractionSchemaError(
                    f"{path}: string length {len(data)} > max_length {schema['max_length']}"
                )
            if "pattern" in schema:
                if len(data) > self.max_pattern_input_len:
                    raise ExtractionSchemaError(
                        f"{path}: string exceeds max_pattern_input_len ({self.max_pattern_input_len})"
                    )
                compiled = _compile_safe_schema_regex(schema["pattern"], path)
                if compiled.search(data) is None:
                    raise ExtractionSchemaError(
                        f"{path}: string {data!r} does not match pattern {schema['pattern']!r}"
                    )

        if isinstance(data, dict):
            req = schema.get("required", [])
            for key in req:
                if key not in data:
                    raise ExtractionSchemaError(f"{path}: missing required key {key!r}")
            props = schema.get("properties", {})
            if schema.get("additional_properties") is False:
                extra = set(data.keys()) - set(props.keys())
                if extra:
                    raise ExtractionSchemaError(
                        f"{path}: unexpected properties {sorted(extra)!r}"
                    )
            for key, sub_schema in props.items():
                if key in data:
                    self.validate(data[key], sub_schema, path=f"{path}.{key}", _depth=_depth + 1)

        if isinstance(data, list):
            if "min_items" in schema and len(data) < schema["min_items"]:
                raise ExtractionSchemaError(
                    f"{path}: array length {len(data)} < min_items {schema['min_items']}"
                )
            if "max_items" in schema and len(data) > schema["max_items"]:
                raise ExtractionSchemaError(
                    f"{path}: array length {len(data)} > max_items {schema['max_items']}"
                )
            item_schema = schema.get("items")
            if item_schema is not None:
                for idx, item in enumerate(data):
                    self.validate(item, item_schema, path=f"{path}[{idx}]", _depth=_depth + 1)

        return data
