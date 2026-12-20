"""Utilitários de texto compartilhados (sem dependências)."""
from __future__ import annotations

import re

IDENT = re.compile(r"[A-Za-z_]\w*")
_STR = re.compile(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`[^`]*`')
_PY_FSTR = re.compile(r"""\b[fF][rR]?(["'])((?:\\.|(?!\1).)*)\1""")
_BRACE = re.compile(r"\{([^{}]+)\}")
_JS_TPL = re.compile(r"`([^`]*)`")
_JS_INTERP = re.compile(r"\$\{([^}]*)\}")

STOP = frozenset(
    """nil true false None True False ctx err self cls string int int64 bool byte len cap make
    new append range func return if else for in not and or is lambda var const let def class
    import from as with try except finally while pass del global nonlocal yield await async""".split()
)


def strip_strings(s: str) -> str:
    return _STR.sub('""', s)


def is_comment(line: str, lang: str) -> bool:
    t = line.lstrip()
    if lang == "py":
        return t.startswith("#")
    return t.startswith(("//", "/*", "*"))


def _plain_idents(s: str) -> list[str]:
    s = strip_strings(s)
    out = []
    for m in IDENT.finditer(s):
        name = m.group(0)
        if m.start() > 0 and s[m.start() - 1] == ".":
            continue  # atributo (x.attr): só a base conta
        rest = s[m.end():].lstrip()
        if rest.startswith("("):
            continue  # nome de função
        if rest.startswith("=") and not rest.startswith("=="):
            continue  # keyword argument (shell=True)
        if name in STOP:
            continue
        out.append(name)
    return out


def idents(s: str) -> list[str]:
    """Identificadores que carregam dado: ignora strings, atributos e nomes de função,
    mas enxerga interpolações (f-string Python, template literal JS)."""
    out = _plain_idents(s)
    for m in _PY_FSTR.finditer(s):
        for e in _BRACE.findall(m.group(2)):
            out += _plain_idents(e)
    for m in _JS_TPL.finditer(s):
        for e in _JS_INTERP.findall(m.group(1)):
            out += _plain_idents(e)
    seen, uniq = set(), []
    for n in out:
        if n not in seen:
            seen.add(n)
            uniq.append(n)
    return uniq


def call_args(lines: list[str], idx: int, col: int) -> str:
    """Texto entre os parênteses da chamada que abre em lines[idx][col-1]."""
    chunk = "\n".join(lines[idx : idx + 8])
    depth, i, quote = 1, col, None
    while i < len(chunk):
        c = chunk[i]
        if quote:
            if c == "\\" and quote != "`":
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "\"'`":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return chunk[col:i]
        i += 1
    return chunk[col:]
