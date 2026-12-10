# SPDX-License-Identifier: MIT
"""Rust source views for rust_health: comments, strings, #[cfg(test)] and attributes.

Views keep the source's length and newlines, so offsets and line numbers from
one view hold in every other. This is a lexer, not a parser: it knows comments,
string and char literals, bracket nesting, attributes (including cfg_attr
unwrapping) and module declarations.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import os
from pathlib import Path
import re

# Each alternative starts with a fixed character set, so long data arrays are
# skipped quickly. Prefixed strings need no word-boundary test: an identifier
# directly followed by a quote is not valid Rust.
_SPECIAL = re.compile(r'''/[/*]|[bc]r?\#*"|r\#*"|"|'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}|.)|[^\\'\n])\'''')
_STRING_TAIL = re.compile(r'(?:[^"\\]|\\.)*"', re.S)
_BLOCK = re.compile(r'/\*|\*/')
_DELIMS = re.compile(r'[()\[\]{};,]')
_STRING_LITERAL = re.compile(r'r(#*)"(.*?)"\1|"((?:[^"\\]|\\.)*)"', re.S)

_VIS_QUALIFIERS = r'\s*(?:pub\s*(?:\([^)]*\))?\s+)?(?:(?:unsafe|async|const|extern)\s+)*'
_CFG = re.compile(r'#\s*\[\s*cfg\s*\(')
_ATTRIBUTE = re.compile(r'\s*#\s*!?\s*\[')
_ATTR_OPEN = re.compile(r'#\s*(!)?\s*\[')
_ATTR_NAME = re.compile(r'\s*(?:(?:::)?\w+\s*::\s*)*(\w+)')
_ITEM = re.compile(
    _VIS_QUALIFIERS
    + r'(?:mod|fn|impl|struct|enum|union|use|const|static|trait|type|extern|macro_rules)\b'
)
_FN_DECL = re.compile(_VIS_QUALIFIERS + r'fn\s+(\w+)\b')


@dataclass(frozen=True)
class Lexed:
    text: str
    code: str
    comments: str
    spans: list[tuple[int, int]]


@dataclass(frozen=True)
class Attribute:
    name: str
    inner: bool
    conditional: bool
    depth: int  # enclosing `{}` brace depth at `start`
    start: int  # offset of the enclosing `#`
    attr_end: int  # offset of the enclosing `]`
    body_start: int  # start of argument/value slice after `name`
    body_end: int  # end of argument/value slice


def blank(text: str) -> str:
    return '\n'.join(' ' * len(line) for line in text.split('\n'))


def _block_end(text: str, start: int) -> int:
    depth = 0
    for match in _BLOCK.finditer(text, start):
        depth += 1 if match.group() == '/*' else -1
        if depth == 0:
            return match.end()
    return len(text)


def lex(text: str) -> tuple[str, str]:
    """Split source into a code view and a comment view; string literals are blank in both."""
    code: list[str] = []
    comments: list[str] = []
    position = 0
    while match := _SPECIAL.search(text, position):
        start, token = match.start(), match.group()
        is_comment = token in ('//', '/*')
        if token == '//':
            end = text.find('\n', start)
            end = len(text) if end < 0 else end
        elif token == '/*':
            end = _block_end(text, start)
        elif token.startswith("'"):
            end = match.end()
        elif 'r' in token:
            close = text.find('"' + '#' * token.count('#'), match.end())
            end = len(text) if close < 0 else close + 1 + token.count('#')
        else:
            tail = _STRING_TAIL.match(text, match.end())
            end = tail.end() if tail else len(text)
        between, span = text[position:start], text[start:end]
        code += [between, blank(span)]
        comments += [blank(between), span if is_comment else blank(span)]
        position = end
    code.append(text[position:])
    comments.append(blank(text[position:]))
    return ''.join(code), ''.join(comments)


def matching(code: str, opening: int) -> int:
    depth = 0
    for match in _DELIMS.finditer(code, opening):
        if match.group() in '([{':
            depth += 1
        elif match.group() in ')]}':
            depth -= 1
            if depth == 0:
                return match.start()
    return len(code) - 1


def _test_only(predicate: str) -> bool:
    predicate = re.sub(r'\s+', '', predicate)
    if predicate == 'test':
        return True
    # all(.., test, ..) is test-only; split on commas outside nested predicates.
    return (
        predicate.startswith('all(')
        and predicate.endswith(')')
        and 'test' in re.split(r',(?![^()]*\))', predicate[4:-1])
    )


def _item_end(code: str, start: int) -> int:
    """End of the item, field, arm or statement an attribute applies to."""
    while attribute := _ATTRIBUTE.match(code, start):
        start = matching(code, attribute.end() - 1) + 1
    # Items ignore commas (generics, where clauses); fields and arms end at one.
    item = _ITEM.match(code, start) is not None
    depth = 0
    for match in _DELIMS.finditer(code, start):
        character = match.group()
        if character in '([{':
            depth += 1
        elif character in ')]}':
            depth -= 1
            if depth < 0:
                return match.start()
            if depth == 0 and character == '}':
                return match.end()
        elif depth == 0 and (character == ';' or (character == ',' and not item)):
            return match.end()
    return len(code)


def test_spans(code: str) -> list[tuple[int, int]]:
    spans = []
    for match in _CFG.finditer(code):
        close = matching(code, match.end() - 1)
        if _test_only(code[match.end():close]):
            spans.append((match.start(), _item_end(code, code.index(']', close) + 1)))
    return spans


def without(code: str, spans: list[tuple[int, int]]) -> str:
    parts, position = [], 0
    for start, end in sorted(spans):
        if end > position:
            start = max(start, position)
            parts += [code[position:start], blank(code[start:end])]
            position = end
    return ''.join([*parts, code[position:]])


def lex_file(text: str) -> Lexed:
    code, comments = lex(text)
    return Lexed(text, code, comments, test_spans(code))


# Unified attribute stream (recursively unwraps cfg_attr)

def split_top_level(code: str, start: int, end: int) -> list[tuple[int, int]]:
    """Split code[start:end] on commas at delimiter depth 0."""
    parts: list[tuple[int, int]] = []
    depth = 0
    item_start = start
    for match in _DELIMS.finditer(code, start, end):
        character = match.group()
        if character in '([{':
            depth += 1
        elif character in ')]}':
            depth -= 1
        elif character == ',' and depth == 0:
            parts.append((item_start, match.start()))
            item_start = match.end()
    if item_start < end:
        parts.append((item_start, end))
    return parts


def _unpack_attr(
    code: str,
    start: int,
    end: int,
    *,
    inner: bool,
    conditional: bool,
    depth: int,
    attr_start: int,
    attr_end: int,
) -> Iterable[Attribute]:
    match = _ATTR_NAME.match(code, start, end)
    if not match:
        return
    name = match.group(1)
    body_start = match.end()
    if name == 'cfg_attr':
        rest = code[body_start:end].lstrip()
        if rest.startswith('('):
            open_paren = code.index('(', body_start, end)
            close_paren = matching(code, open_paren)
            if close_paren < end:
                # Argument 0 is the cfg predicate; remaining arguments are attributes.
                for item_start, item_end in split_top_level(code, open_paren + 1, close_paren)[1:]:
                    yield from _unpack_attr(
                        code,
                        item_start,
                        item_end,
                        inner=inner,
                        conditional=True,
                        depth=depth,
                        attr_start=attr_start,
                        attr_end=attr_end,
                    )
                return
    yield Attribute(name, inner, conditional, depth, attr_start, attr_end, body_start, end)


_ATTR_OR_BRACE = re.compile(r'#\s*(!)?\s*\[|[{}]')


def attributes(code: str) -> Iterable[Attribute]:
    """Yield every attribute in `code` with brace depth, unpacking `cfg_attr(pred, ...)`."""
    depth = 0
    pos = 0
    while match := _ATTR_OR_BRACE.search(code, pos):
        token = match.group()
        if token == '{':
            depth += 1
            pos = match.end()
        elif token == '}':
            depth = max(0, depth - 1)
            pos = match.end()
        else:
            open_bracket = match.end() - 1
            close_bracket = matching(code, open_bracket)
            yield from _unpack_attr(
                code,
                open_bracket + 1,
                close_bracket,
                inner=match.group(1) is not None,
                conditional=False,
                depth=depth,
                attr_start=match.start(),
                attr_end=close_bracket,
            )
            pos = close_bracket + 1


def _extract_string_literal(text: str, comments: str, start: int, end: int) -> str | None:
    """Extract a single Rust string literal in text[start:end], skipping comments."""
    pos = start
    while pos < end and (text[pos].isspace() or comments[pos] != ' '):
        pos += 1
    if pos >= end:
        return None
    match = _STRING_LITERAL.match(text, pos, end)
    if not match:
        return None
    tail = match.end()
    while tail < end and (text[tail].isspace() or comments[tail] != ' '):
        tail += 1
    if tail != end:
        return None
    return match.group(2) if match.group(2) is not None else match.group(3)


# Module declarations, so files declared only by #[cfg(test)] code can be skipped

_MOD_OR_BRACE = re.compile(r'\bmod\s+(\w+)\s*([;{])|[{}]')
_PATH_ATTRIBUTE = re.compile(r'#\s*\[\s*path\s*=')


def _module_file(
    declaring: Path,
    name: str,
    explicit: str | None,
    inline_mods: list[str],
) -> Path | None:
    if explicit is not None:
        return Path(os.path.normpath(declaring.parent / explicit))
    # Try both module layouts: a #[path]-loaded file owns its directory like mod.rs.
    owner = declaring.parent / declaring.stem
    bases = [declaring.parent, owner] if declaring.name in ('lib.rs', 'main.rs', 'mod.rs') else [owner, declaring.parent]
    for base in bases:
        resolved_base = base.joinpath(*inline_mods) if inline_mods else base
        for candidate in (resolved_base / f'{name}.rs', resolved_base / name / 'mod.rs'):
            if candidate.is_file():
                return candidate
    return None


def module_declarations(path: Path, lexed: Lexed) -> Iterable[tuple[Path, bool]]:
    code = lexed.code
    brace_stack: list[str | None] = []
    for match in _MOD_OR_BRACE.finditer(code):
        token = match.group()
        if token == '{':
            brace_stack.append(None)
            continue
        if token == '}':
            if brace_stack:
                brace_stack.pop()
            continue
        name, delim = match.group(1), match.group(2)
        if delim == '{':
            brace_stack.append(name)
            continue
        # Attributes and visibility sit between the previous item's end and `mod`.
        prefix = max(code.rfind(end, 0, match.start()) for end in ';{}') + 1
        explicit = None
        if attribute := _PATH_ATTRIBUTE.search(code, prefix, match.start()):
            close_bracket = matching(code, code.index('[', attribute.start()))
            explicit = _extract_string_literal(lexed.text, lexed.comments, attribute.end(), close_bracket)
        inline_mods = [mod for mod in brace_stack if mod is not None]
        if target := _module_file(path, name, explicit, inline_mods):
            yield target, any(start <= match.start() < end for start, end in lexed.spans)


# #[ignore] and alloc scanning helpers

_EXTERN_ALLOC = re.compile(r'\bextern\s+crate\s+alloc\b|\buse\s+(?:::\s*)?alloc\s*(?:;|as\b)')
_ALLOC_PATH = re.compile(r'\balloc\s*::')


def ignored_tests(lexed: Lexed) -> list[tuple[int, str | None, str | None]]:
    """Return (line, fn_name, reason) for every #[ignore...] (including cfg_attr) in the file."""
    found: list[tuple[int, str | None, str | None]] = []
    code = lexed.code
    for attr in attributes(code):
        if attr.name != 'ignore':
            continue
        line = code.count('\n', 0, attr.start) + 1
        body_code = code[attr.body_start:attr.body_end]
        reason: str | None = None
        if re.fullmatch(r'\s*=\s*', body_code):
            eq_offset = attr.body_start + body_code.index('=') + 1
            value = _extract_string_literal(lexed.text, lexed.comments, eq_offset, attr.body_end)
            if value is not None and value.strip():
                reason = value
        pos = attr.attr_end + 1
        while next_attr := _ATTRIBUTE.match(code, pos):
            pos = matching(code, next_attr.end() - 1) + 1
        fn_match = _FN_DECL.match(code, pos)
        found.append((line, fn_match.group(1) if fn_match else None, reason))
    return found


_PATH_START_KEYWORDS = frozenset({
    'as', 'async', 'break', 'const', 'dyn', 'else', 'for', 'if', 'impl', 'in',
    'let', 'loop', 'match', 'move', 'mut', 'pub', 'ref', 'return', 'static',
    'type', 'unsafe', 'use', 'where', 'while',
})


def _is_prefixed_path(code: str, start: int) -> bool:
    """True when `start` follows `<path>::` directly or inside a `<path>::{...}` use group."""
    index = start - 1
    while index >= 0 and code[index].isspace():
        index -= 1
    if index >= 0 and code[index] in '{,':
        # Walk back to the enclosing `{` of a `use` tree group.
        depth = 0
        while index >= 0:
            ch = code[index]
            if ch == '}':
                depth += 1
            elif ch == '{':
                if depth == 0:
                    index -= 1
                    while index >= 0 and code[index].isspace():
                        index -= 1
                    break
                depth -= 1
            elif ch == ';' and depth == 0:
                return False
            index -= 1
    if index < 1 or code[index - 1:index + 1] != '::':
        return False
    index -= 2
    while index >= 0 and code[index].isspace():
        index -= 1
    if index < 0:
        return False
    if code[index] == '>':
        return not (index >= 1 and code[index - 1] in '-=')
    if code[index] == ')':
        return True
    if code[index].isalnum() or code[index] == '_':
        word_start = index
        while word_start > 0 and (code[word_start - 1].isalnum() or code[word_start - 1] == '_'):
            word_start -= 1
        return code[word_start:index + 1] not in _PATH_START_KEYWORDS
    return False


def alloc_offsets(production: str) -> list[int]:
    """Return byte offsets of `extern crate alloc`, `use alloc`, and root `alloc::` paths."""
    offsets = [match.start() for match in _EXTERN_ALLOC.finditer(production)]
    for match in _ALLOC_PATH.finditer(production):
        if not _is_prefixed_path(production, match.start()):
            offsets.append(match.start())
    return sorted(offsets)
