"""Rastreio Sink → Source por regex, DENTRO de uma função.

Honestidade do método:
- `confirmado` = existe uma cadeia sintática de atribuições da fonte até o argumento do sink,
  na mesma função. NÃO analisa sanitização, tipos nem fluxo entre funções.
- `inconclusivo` = não foi possível provar origem (parâmetro, profundidade, sem atribuição).
- `recusado` = argumento constante, ou âncora que não bate com o arquivo real.
"""
from __future__ import annotations

import ast
import hashlib
import re
from pathlib import Path
from typing import Optional

from ._text import call_args, idents, is_comment, strip_strings
from .models import Flow, SinkCandidate

SOURCES = {
    "go": re.compile(
        r"os\.Args|os\.Getenv\(|os\.LookupEnv\(|\.URL\.Query\(\)|\.URL\.Path|\.FormValue\(|"
        r"\.PostFormValue\(|\.Header\.Get\(|\bflag\.(?:String|Arg|Args)\b|\.Body\b"
    ),
    "py": re.compile(
        r"sys\.argv|os\.environ|os\.getenv\(|(?<![\w.])input\(|"
        r"request\.(?:args|form|json|data|values|headers|GET|POST|get_json)|\.parse_args\("
    ),
    "js": re.compile(r"process\.argv|process\.env|req\.(?:body|query|params|headers)"),
}
ASSIGN = re.compile(
    r"^\s*(?:var\s+|const\s+|let\s+)?([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*(?::=|=(?!=))\s*(.+?)\s*;?\s*$"
)
_GO_FUNC = re.compile(r"^func\s*(?:\([^)]*\)\s*)?(\w+)\s*(?:\[[^\]]*\])?\s*\(([^)]*)")
_PY_DEF = re.compile(r"^\s*(?:async\s+)?def\s+(\w+)\s*\(([^)]*)")
_GO_PKG = re.compile(r"^package\s+(\w+)")
_SPANS: dict = {}


def _params(s: str) -> set[str]:
    out = set()
    for part in s.split(","):
        m = re.match(r"\s*\*{0,2}([A-Za-z_]\w*)", part)
        if m:
            out.add(m.group(1))
    return out


def _spans(lang: str, file_sha: str, lines: list[str]) -> list:
    key = (lang, file_sha)
    if key in _SPANS:
        return _SPANS[key]
    spans: list = []
    if lang == "py":
        try:
            tree = ast.parse("\n".join(lines))
            for n in ast.walk(tree):
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    a = n.args
                    ps = {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs}
                    for extra in (a.vararg, a.kwarg):
                        if extra:
                            ps.add(extra.arg)
                    spans.append((n.name, n.lineno, n.end_lineno or n.lineno, ps))
        except (SyntaxError, ValueError):
            for i, l in enumerate(lines):
                m = _PY_DEF.match(l)
                if m:
                    spans.append((m.group(1), i + 1, len(lines), _params(m.group(2))))
    elif lang == "go":
        for i, l in enumerate(lines):
            m = _GO_FUNC.match(l)
            if not m:
                continue
            end = i + 1 if l.rstrip().endswith("}") else len(lines)
            if end != i + 1:
                for j in range(i + 1, len(lines)):
                    if lines[j].startswith("}"):
                        end = j + 1
                        break
            spans.append((m.group(1), i + 1, end, _params(m.group(2))))
    _SPANS[key] = spans
    return spans


def _enclosing(spans: list, line: int):
    best = None
    for s in spans:
        if s[1] <= line <= s[2] and (best is None or s[1] > best[1]):
            best = s
    return best or (None, max(1, line - 60), line, set())


def package_of(lang: str, lines: list[str]) -> Optional[str]:
    if lang != "go":
        return None
    for l in lines[:50]:
        m = _GO_PKG.match(l)
        if m:
            return m.group(1)
    return None


def attach(flow: Flow, cand: SinkCandidate) -> Flow:
    flow._lines = cand.lines
    flow._pkg = package_of(cand.lang, cand.lines)
    return flow


def trace(cand: SinkCandidate, depth: int = 5) -> Flow:
    lines, lang = cand.lines, cand.lang
    fname, start, end, params = _enclosing(_spans(lang, cand.file_sha, lines), cand.line)
    evid = "sha256:" + hashlib.sha256(f"{cand.file}:{cand.line}:{start}-{end}".encode()).hexdigest()
    sink = {"file": cand.file, "line": cand.line, "symbol": cand.symbol, "function": fname}
    src_re = SOURCES[lang]
    args = call_args(lines, cand.line - 1, cand.col)

    def done(status, reason, source=None, path=None, gaps=None) -> Flow:
        return attach(
            Flow(evidence_id=evid, source=source, path=path or [], sink=sink,
                 status=status, reason=reason, gaps=gaps or []),
            cand,
        )

    m = src_re.search(strip_strings(args))
    if m:
        source = {"file": cand.file, "line": cand.line, "symbol": m.group(0).rstrip("("), "function": fname}
        return done("confirmado", "fonte_direta_no_argumento", source, [], ["sanitizacao_nao_analisada"])

    tainted = set(idents(args))
    if not tainted:
        return done("recusado", "argumento_constante_sem_fluxo")

    path: list = []
    steps, source, gaps = 0, None, []
    for ln in range(cand.line - 1, start - 1, -1):
        text = lines[ln - 1]
        if is_comment(text, lang):
            continue
        am = ASSIGN.match(text)
        if not am:
            continue
        lhs = [v.strip() for v in am.group(1).split(",")]
        hit = [v for v in lhs if v in tainted]
        if not hit:
            continue
        steps += 1
        if steps > depth:
            gaps.append("depth_limit_reached")
            break
        rhs = am.group(2)
        tainted -= set(hit)
        sm = src_re.search(strip_strings(rhs))
        if sm:
            source = {"file": cand.file, "line": ln, "symbol": sm.group(0).rstrip("("), "function": fname}
            break
        tainted |= set(idents(rhs))
        path.append({"file": cand.file, "line": ln, "symbol": hit[0]})

    if source:
        path.reverse()
        return done("confirmado", "cadeia_sintatica_intra_funcao", source, path, ["sanitizacao_nao_analisada"])
    if tainted & params:
        gaps.append("origem_fora_do_recorte")
        return done("inconclusivo", "origem_em_parametro_fora_do_recorte", None, list(reversed(path)), gaps)
    gaps.append("sem_origem_rastreada")
    return done("inconclusivo", "sem_origem_rastreada", None, list(reversed(path)), gaps)


def verify_anchors(flow: Flow, root: Path) -> Optional[str]:
    """Reabre os arquivos do disco e confere linha + símbolo de cada âncora. None = ok."""
    refs = [flow.sink] + list(flow.path) + ([flow.source] if flow.source else [])
    cache: dict = {}
    for r in refs:
        f = r["file"]
        if f not in cache:
            try:
                cache[f] = (Path(root) / f).read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                return f"arquivo ilegível: {f}"
        lines = cache[f]
        if not 1 <= r["line"] <= len(lines):
            return f"linha fora do arquivo: {f}:{r['line']}"
        if r["symbol"] not in lines[r["line"] - 1]:
            return f"símbolo '{r['symbol']}' ausente em {f}:{r['line']}"
    return None
