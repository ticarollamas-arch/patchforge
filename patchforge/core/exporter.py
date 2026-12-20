"""Consolida o relatório (JSON validado contra o schema + Markdown) e redige segredos."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Optional

from .. import SCHEMA_VERSION, __version__
from . import test_scaffold
from .models import Coverage, Flow
from .schema_check import validate

_SCHEMA_PATH = Path(__file__).resolve().parents[1] / "schemas" / "report.schema.json"

_SECRET_RES = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "<REDACTED>"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<REDACTED>"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "<REDACTED>"),
    (
        re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\b(\s*[:=]\s*)([\"'])[^\"']{6,}\3"),
        lambda m: f"{m.group(1)}{m.group(2)}<REDACTED>",
    ),
]
_LEAK_CHECK = re.compile(r"BEGIN .* PRIVATE KEY|AKIA[0-9A-Z]{16}")


def redact(s: str) -> str:
    for rx, rep in _SECRET_RES:
        s = rx.sub(rep, s)
    return s


def _flow_dict(f: Flow) -> dict:
    d = f.to_dict()
    refs = ([d["source"]] if d["source"] else []) + d["path"] + [d["sink"]]
    for r in refs:
        if f._lines and 1 <= r["line"] <= len(f._lines):
            r["snippet"] = redact(f._lines[r["line"] - 1].strip())[:200]
    return d


def _md(rep: dict) -> str:
    c = rep["coverage"]
    out = [
        "# PatchForge — relatório (RASCUNHO PARA REVISÃO HUMANA)",
        "",
        f"- input_hash: `{rep['input_hash']}`",
        f"- runtime: `{rep['runtime']}` · fixture: `{str(rep['fixture']).lower()}` · tool: `{rep['tool_version']}`",
        "",
        "## Cobertura",
        "",
        "| lidos | ignorados_ruido | bloqueados_segredo | truncados_teto | total |",
        "|---|---|---|---|---|",
        f"| {c['lidos']} | {c['ignorados_ruido']} | {c['bloqueados_segredo']} | {c['truncados_teto']} | {c['total']} |",
        "",
        "## Fluxos",
    ]
    for status in ("confirmado", "inconclusivo", "recusado"):
        group = [f for f in rep["flows"] if f["status"] == status]
        out += ["", f"### {status} ({len(group)})", ""]
        for f in group:
            s = f["source"]
            src = f"`{s['symbol']}` {s['file']}:{s['line']}" if s else "[origem não provada]"
            path = "".join(f" → `{p['symbol']}` :{p['line']}" for p in f["path"])
            k = f["sink"]
            out.append(f"- {src}{path} → **`{k['symbol']}`** {k['file']}:{k['line']} — {f['reason']}")
    out += ["", "## Lacunas (o que NÃO foi provado)", ""]
    out += [f"- {g}" for g in rep["gaps"]] or ["- (nenhuma registrada)"]
    out += [
        "", "## Rascunho de teste (executed=false — NÃO EXECUTADO)", "",
        "```", rep["test_scaffold"]["code"] or "(nenhum fluxo confirmado)", "```",
        "", "## Patch draft (authority=human_review_required)", "",
        "```diff", rep["patch_draft"]["diff"] or "(nenhum)", "```", "", "## Recusa", "",
    ]
    r = rep["refusal"]
    out.append(f"`{r['reason']}` — regra `{r['rule']}` — {r['detail']}" if r else "Nenhuma.")
    return "\n".join(out) + "\n"


def emit(
    flows: list[Flow],
    cov: Coverage,
    refusal: Optional[dict] = None,
    *,
    input_hash: str,
    runtime: str = "local",
    fixture: bool = False,
    extra_gaps: Optional[list] = None,
    extra: Optional[dict] = None,
) -> tuple[str, str]:
    codes, diffs = [], []
    for f in flows:
        if f.status == "confirmado":
            sc = test_scaffold.build(f)
            codes.append(sc.test_code)
            if sc.diff:
                diffs.append(sc.diff)
    gaps = {g for f in flows for g in f.gaps} | {"analise_regex_sem_semantica"} | set(extra_gaps or [])
    if diffs:
        gaps.add("patch_draft_apenas_marcador_de_revisao")
    rep = {
        "schema_version": SCHEMA_VERSION,
        "tool_version": __version__,
        "input_hash": input_hash,
        "runtime": runtime,
        "fixture": fixture,
        "coverage": cov.to_dict(),
        "flows": [_flow_dict(f) for f in flows],
        "gaps": sorted(gaps),
        "test_scaffold": {"executed": False, "runtime": "local_only", "code": redact("\n".join(codes))},
        "patch_draft": {"authority": "human_review_required", "diff": redact("\n\n".join(diffs))},
        "refusal": refusal,
    }
    rep.update(extra or {})
    errs = validate(rep, json.loads(_SCHEMA_PATH.read_text(encoding="utf-8")))
    if errs:
        raise ValueError("relatório viola o schema: " + "; ".join(errs[:5]))
    js = json.dumps(rep, ensure_ascii=False, indent=2)
    md = _md(rep)
    if _LEAK_CHECK.search(js) or _LEAK_CHECK.search(md):
        raise ValueError("vazamento de segredo detectado na saída; relatório abortado")
    return js + "\n", md
