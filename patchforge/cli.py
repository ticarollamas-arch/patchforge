"""patchforge scan — orquestra scope_filter → sink_finder → flow_tracer → exporter.

Exit codes: 0 ok · 1 recusa auditável (relatório ainda é escrito) · 2 uso inválido.
"""
from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Optional

from .core import exporter, flow_tracer, scope_filter, sink_finder
from .core.models import Coverage, Flow, RefusalError
from .core.zip_safe import safe_extract
from .runtime import get_runtime

BATCH = 50


def _err(msg: str) -> None:
    print(f"patchforge: {msg}", file=sys.stderr)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="patchforge", description="Triagem local Source→Caminho→Sink (rascunho para revisão humana).")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="audita um recorte (pasta ou .zip)")
    s.add_argument("path", help="pasta local ou arquivo .zip (nunca repo inteiro sem --scope)")
    s.add_argument("--scope", default="", help="subpasta dentro de <path>")
    s.add_argument("--max-files", type=int, default=50)
    s.add_argument("--max-bytes", type=int, default=10 * 1024 * 1024)
    s.add_argument("--runtime", choices=["local", "vercel"], default="local")
    s.add_argument("--cache", choices=["on", "off"], default="on")
    s.add_argument("--ai-send", choices=["on", "off"], default="off")
    s.add_argument("--depth", type=int, default=5)
    s.add_argument("--timeout", type=float, default=300.0, help="segundos (0 = sem limite; vercel força ≤ 8)")
    s.add_argument("--fixture", action="store_true", help="rotula o relatório como fixture (≠ achado)")
    s.add_argument("--out", default="report.json")
    s.add_argument("--out-md", default="report.md")
    return p


def _check(deadline: Optional[float]) -> None:
    if deadline is not None and time.monotonic() > deadline:
        raise TimeoutError


def _analyze(res, rt, lim, args, deadline):
    cache = rt.make_cache(args.cache == "on")
    flows: list[Flow] = []
    hits = misses = 0
    refusal = None
    try:
        for i in range(0, len(res.files), BATCH):  # lotes de 50, checando o teto de tempo
            _check(deadline)
            for cand in sink_finder.find(res.files[i : i + BATCH]):
                _check(deadline)
                key = hashlib.sha256(f"{cand.file_sha}:{cand.line}:{args.depth}:v1".encode()).hexdigest()
                flow = cache.get(key)
                if flow is not None:
                    flow_tracer.attach(flow, cand)
                    hits += 1
                else:
                    flow = flow_tracer.trace(cand, args.depth)
                    cache.put(key, flow)
                    misses += 1
                bad = flow_tracer.verify_anchors(flow, res.root)
                if bad:
                    flow.status, flow.reason = "recusado", f"ancora_invalida: {bad}"
                flows.append(flow)
    except TimeoutError:
        refusal = {"reason": "timeout", "rule": "falha_fechada", "detail": f"teto de {lim.timeout}s excedido; resultado parcial"}
    finally:
        cache.close()
    return flows, hits, misses, refusal


def _scan(args) -> int:
    if args.ai_send == "on":
        _err("--ai-send on não existe no MVP (sem APIs de terceiros); use off")
        return 2
    if min(args.max_files, args.max_bytes, args.depth) < 1:
        _err("--max-files, --max-bytes e --depth devem ser >= 1")
        return 2
    rt = get_runtime(args.runtime)
    lim = rt.limits(args.max_files, args.max_bytes, args.timeout)
    src = Path(args.path)
    if not src.exists():
        _err(f"caminho não existe: {src}")
        return 2
    deadline = time.monotonic() + lim.timeout if lim.timeout else None

    tmp = None
    root: Optional[Path] = None
    refusal: Optional[dict] = None
    input_hash = ""
    flows: list[Flow] = []
    cov = Coverage()
    hits = misses = 0
    extra_gaps: list[str] = []
    try:
        if src.is_file():
            if src.suffix.lower() != ".zip":
                _err("arquivo de entrada deve ser .zip")
                return 2
            input_hash = "sha256:" + scope_filter.sha256_file(src)
            try:
                if rt.name == "vercel" and src.stat().st_size > rt.payload_limit:
                    raise RefusalError("payload_excedido", "vercel_payload", f"{src.stat().st_size} bytes")
                tmp = tempfile.mkdtemp(prefix="patchforge-")
                safe_extract(src, Path(tmp))
                root = Path(tmp)
            except RefusalError as e:
                refusal = e.to_dict()
        elif src.is_dir():
            root = src
        else:
            _err("entrada inválida")
            return 2

        if root is not None:
            if (root / ".git").exists() and not args.scope:
                _err("raiz de repositório inteiro sem --scope: informe um recorte (ex.: --scope pkg/kubelet)")
                return 2
            try:
                res = scope_filter.filter_files(root, args.scope, lim.max_files, lim.max_bytes)
            except ValueError as e:
                _err(str(e))
                return 2
            cov = res.coverage
            input_hash = input_hash or "sha256:" + res.content_hash
            flows, hits, misses, refusal = _analyze(res, rt, lim, args, deadline)
            if cov.truncados_teto:
                extra_gaps.append("arquivos_truncados_pelo_teto")
            if cov.bloqueados_segredo:
                extra_gaps.append("segredos_bloqueados_nao_lidos")
            if refusal is None and (cov.truncados_teto > 0 or cov.bloqueados_segredo > 0):
                refusal = {
                    "reason": "cobertura_incompleta",
                    "rule": "criterio_aceite_7",
                    "detail": f"truncados_teto={cov.truncados_teto} bloqueados_segredo={cov.bloqueados_segredo}",
                }
        fixture = args.fixture or "fixtures" in src.resolve().parts
        js, md = exporter.emit(
            flows, cov, refusal, input_hash=input_hash, runtime=rt.name, fixture=fixture,
            extra_gaps=extra_gaps, extra={"cache_stats": {"hits": hits, "misses": misses}},
        )
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)

    Path(args.out).write_text(js, encoding="utf-8")
    Path(args.out_md).write_text(md, encoding="utf-8")
    by = {s: sum(1 for f in flows if f.status == s) for s in ("confirmado", "inconclusivo", "recusado")}
    print(f"patchforge: {args.out} + {args.out_md} | cobertura={cov.to_dict()} | fluxos={by}")
    if refusal:
        print(f"patchforge: RECUSA {refusal['reason']} ({refusal['rule']}): {refusal['detail']}")
    return 1 if refusal else 0


def main(argv=None) -> int:
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as e:
        return int(e.code or 0)
    try:
        return _scan(args)
    except (ValueError, OSError) as e:
        _err(f"erro interno: {e}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
