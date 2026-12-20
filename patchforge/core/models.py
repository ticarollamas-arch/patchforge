from __future__ import annotations

import copy
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Optional


class RefusalError(Exception):
    """Recusa auditável (falha fechada). Vira `refusal` no relatório e exit code 1."""

    def __init__(self, reason: str, rule: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}")
        self.reason, self.rule, self.detail = reason, rule, detail

    def to_dict(self) -> dict:
        return {"reason": self.reason, "rule": self.rule, "detail": self.detail}


@dataclass
class Limits:
    max_files: int
    max_bytes: int
    timeout: Optional[float]


@dataclass
class FileRef:
    rel: str  # relativo à raiz informada (pasta ou zip extraído)
    abs: Path
    size: int
    sha256: str


@dataclass
class BlockedRef:
    rel: str
    reason: str


@dataclass
class Coverage:
    lidos: int = 0
    ignorados_ruido: int = 0
    bloqueados_segredo: int = 0
    truncados_teto: int = 0

    def total(self) -> int:
        return self.lidos + self.ignorados_ruido + self.bloqueados_segredo + self.truncados_teto

    def to_dict(self) -> dict:
        return {
            "lidos": self.lidos,
            "ignorados_ruido": self.ignorados_ruido,
            "bloqueados_segredo": self.bloqueados_segredo,
            "truncados_teto": self.truncados_teto,
            "total": self.total(),
        }


@dataclass
class ScopeResult:
    files: list
    coverage: Coverage
    blocked: list
    truncated: list
    content_hash: str
    root: Path
    base: Path


@dataclass
class SinkCandidate:
    file: str
    line: int
    symbol: str
    pattern: str
    lang: str
    file_sha: str
    col: int
    lines: list = field(default_factory=list, repr=False)


@dataclass
class Flow:
    evidence_id: str
    source: Optional[dict]
    path: list
    sink: dict
    status: str  # confirmado | inconclusivo | recusado
    reason: Optional[str]
    gaps: list = field(default_factory=list)
    method: str = "regex_intra_funcional"
    _lines: list = field(default_factory=list, repr=False)
    _pkg: Optional[str] = field(default=None, repr=False)

    def to_dict(self) -> dict:
        return {
            f.name: copy.deepcopy(getattr(self, f.name))
            for f in fields(self)
            if not f.name.startswith("_")
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Flow":
        names = {f.name for f in fields(cls) if not f.name.startswith("_")}
        return cls(**{k: copy.deepcopy(v) for k, v in d.items() if k in names})


@dataclass
class Scaffold:
    test_code: str
    diff: str
    executed: bool = False
