"""Busca de sinks por padrão. Heurística sintática: candidato ≠ vulnerabilidade."""
from __future__ import annotations

import re
from pathlib import Path

from ._text import call_args, is_comment
from .models import FileRef, SinkCandidate

LANG = {".go": "go", ".py": "py", ".js": "js", ".ts": "js"}

# (linguagens, nome, regex que termina em "(", regex exigida nos argumentos | None)
_SINKS = [
    ({"go"}, "exec", r"\bexec\.Command(?:Context)?\(", None),
    ({"go"}, "syscall.Exec", r"\bsyscall\.(?:Exec|ForkExec)\(", None),
    ({"go"}, "template.HTML", r"\btemplate\.(?:HTML|JS|URL)\(", None),
    ({"go"}, "sql", r"\.(?:Exec|Query|QueryRow)(?:Context)?\(", r"Sprintf|\+|\bfmt\."),
    ({"go"}, "http", r"\bhttp\.(?:Get|Post|NewRequest(?:WithContext)?)\(", None),
    ({"go"}, "os.file", r"\bos\.(?:Open|OpenFile|ReadFile|WriteFile|Create|RemoveAll|Remove|MkdirAll)\(", None),
    ({"py"}, "eval", r"(?<![\w.])eval\(", None),
    ({"py"}, "exec", r"(?<![\w.])exec\(", None),
    ({"py"}, "os.system", r"\bos\.(?:system|popen)\(", None),
    ({"py"}, "subprocess", r"\bsubprocess\.(?:run|Popen|call|check_output|check_call)\(", None),
    ({"py"}, "pickle", r"\bpickle\.loads?\(", None),
    ({"py"}, "yaml.load", r"\byaml\.load\(", None),
    ({"py"}, "sql", r"\.execute\(", r"%|\+|\.format\(|\bf[\"']"),
    ({"js"}, "eval", r"(?<![\w.])eval\(", None),
    ({"js"}, "child_process", r"\bchild_process\.(?:exec|execSync|spawn|spawnSync)\(|(?<![\w.])execSync\(", None),
]
SINKS = [(l, n, re.compile(rx), re.compile(req) if req else None) for l, n, rx, req in _SINKS]


def find(files: list[FileRef]) -> list[SinkCandidate]:
    out: list[SinkCandidate] = []
    for f in files:
        lang = LANG.get(Path(f.rel).suffix.lower())
        if not lang:
            continue
        try:
            lines = f.abs.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for i, line in enumerate(lines):
            if is_comment(line, lang):
                continue
            for langs, name, rx, req in SINKS:
                if lang not in langs:
                    continue
                for m in rx.finditer(line):
                    if req and not req.search(call_args(lines, i, m.end())):
                        continue
                    out.append(
                        SinkCandidate(
                            file=f.rel, line=i + 1, symbol=m.group(0).rstrip("("),
                            pattern=name, lang=lang, file_sha=f.sha256, col=m.end(), lines=lines,
                        )
                    )
    return out
