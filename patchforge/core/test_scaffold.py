"""Rascunho de teste negativo + diff mínimo. NUNCA executado. Sem correção inventada:
o diff é só um marcador de revisão no ponto do sink (o humano decide o conserto)."""
from __future__ import annotations

import difflib
import re
from pathlib import Path

from .models import Flow, Scaffold


def _ref(r) -> str:
    return f"{r['symbol']} @ {r['file']}:{r['line']}" if r else "[FALTANDO]"


def _marker_diff(flow: Flow) -> str:
    lines = flow._lines
    sink = flow.sink
    ln = sink["line"]
    if not lines or not 1 <= ln <= len(lines):
        return ""
    ext = Path(sink["file"]).suffix.lower()
    cm = "#" if ext == ".py" else "//"
    indent = re.match(r"\s*", lines[ln - 1]).group(0)
    note = (
        f"{indent}{cm} PATCHFORGE-REVIEW {flow.evidence_id[:19]}: revisar fluxo "
        f"{_ref(flow.source)} -> {_ref(sink)} (rascunho; sem correção; revisão humana)"
    )
    new = lines[: ln - 1] + [note] + lines[ln - 1 :]
    return "\n".join(
        difflib.unified_diff(lines, new, fromfile=f"a/{sink['file']}", tofile=f"b/{sink['file']}", lineterm="", n=2)
    )


def build(flow: Flow) -> Scaffold:
    short = flow.evidence_id.split(":")[-1][:8]
    ext = Path(flow.sink["file"]).suffix.lower()
    func = flow.sink.get("function") or "[FALTANDO]"
    head = (
        "PATCHFORGE — RASCUNHO NÃO EXECUTADO (executed=false). Revisão humana obrigatória.\n"
        f"evidence_id: {flow.evidence_id}\n"
        f"Fluxo (sintático, intra-função): {_ref(flow.source)} -> {_ref(flow.sink)}"
    )
    todo = f"chamar {func}() com entrada hostil e afirmar que o efeito do sink NÃO ocorre"
    if ext == ".go":
        h = "\n".join("// " + x for x in head.splitlines())
        code = (
            f"{h}\npackage {flow._pkg or '[FALTANDO]'}\n\nimport \"testing\"\n\n"
            f"func TestPatchforge_{short}_RejeitaEntradaHostil(t *testing.T) {{\n"
            f"\tt.Skip(\"RASCUNHO NÃO EXECUTADO: {todo}\")\n"
            "\t// TODO(humano): definir entrada hostil, ponto de injeção e asserção negativa reais.\n}\n"
        )
    elif ext == ".py":
        h = "\n".join("# " + x for x in head.splitlines())
        code = (
            f"{h}\nimport pytest\n\n\n"
            f"@pytest.mark.skip(reason=\"RASCUNHO NÃO EXECUTADO: {todo}\")\n"
            f"def test_patchforge_{short}_rejeita_entrada_hostil():\n"
            "    # TODO(humano): definir entrada hostil, ponto de injeção e asserção negativa reais.\n"
            "    raise NotImplementedError\n"
        )
    else:
        h = "\n".join("// " + x for x in head.splitlines())
        code = (
            f"{h}\ntest.skip(\"RASCUNHO NÃO EXECUTADO: {todo}\", () => {{\n"
            "  // TODO(humano): entrada hostil + asserção negativa reais.\n});\n"
        )
    return Scaffold(test_code=code, diff=_marker_diff(flow), executed=False)
