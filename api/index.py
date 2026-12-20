"""Entrada web (Vercel) do PatchForge — wrapper fino sobre a mesma CLI/core.

GET  /            -> página simples com formulário de upload de .zip
POST /  (corpo = bytes do .zip, ou multipart com campo "file")
                  -> JSON {"report": {...}, "markdown": "...", "exit_code": 0|1}

Só stdlib, sem rede, sem APIs de terceiros. Runtime "vercel" (tetos duros do MVP).
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from patchforge.cli import main as cli_main  # noqa: E402
from patchforge.runtime.vercel import PAYLOAD_LIMIT  # noqa: E402

PAGE = """<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PatchForge</title>
<style>
 body{font-family:system-ui,sans-serif;max-width:720px;margin:3rem auto;padding:0 1rem;line-height:1.5}
 pre{background:#111;color:#eee;padding:1rem;overflow:auto;border-radius:8px;white-space:pre-wrap}
 button{padding:.6rem 1.2rem;font-size:1rem}
</style></head><body>
<h1>PatchForge (MVP)</h1>
<p>Envie um recorte de repo open-source em <b>.zip</b> (até 4,5 MB, 50 arquivos).
O resultado é um <b>rascunho para revisão humana</b>, não um veredito.</p>
<form id="f"><input type="file" id="z" accept=".zip" required> <button>Analisar</button></form>
<pre id="out">Aguardando arquivo…</pre>
<script>
document.getElementById('f').addEventListener('submit', async (e) => {
  e.preventDefault();
  const out = document.getElementById('out');
  const file = document.getElementById('z').files[0];
  out.textContent = 'Analisando…';
  try {
    const r = await fetch('/', {method: 'POST', body: file});
    const j = await r.json();
    out.textContent = j.markdown || JSON.stringify(j, null, 2);
  } catch (err) { out.textContent = 'Erro: ' + err; }
});
</script></body></html>
"""


def _extract_zip_bytes(headers, body: bytes) -> bytes:
    ctype = headers.get("Content-Type", "")
    if ctype.startswith("multipart/form-data"):
        msg = BytesParser(policy=HTTP).parsebytes(
            b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + body
        )
        for part in msg.iter_parts():
            payload = part.get_payload(decode=True)
            if payload:
                return payload
        return b""
    return body


def run_scan(zip_bytes: bytes) -> tuple[int, dict]:
    tmp = tempfile.mkdtemp(prefix="pf-web-")
    try:
        zp = Path(tmp) / "input.zip"
        zp.write_bytes(zip_bytes)
        out_json = Path(tmp) / "report.json"
        out_md = Path(tmp) / "report.md"
        code = cli_main([
            "scan", str(zp), "--runtime", "vercel", "--cache", "off",
            "--out", str(out_json), "--out-md", str(out_md),
        ])
        if code == 2 or not out_json.exists():
            return 400, {"error": "entrada inválida (envie um .zip com um recorte, não o repo inteiro)", "exit_code": code}
        return 200, {
            "exit_code": code,
            "report": json.loads(out_json.read_text(encoding="utf-8")),
            "markdown": out_md.read_text(encoding="utf-8"),
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


class handler(BaseHTTPRequestHandler):  # nome exigido pela Vercel
    def _send(self, status: int, body: bytes, ctype: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, obj: dict) -> None:
        self._send(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def do_GET(self):  # noqa: N802
        self._send(200, PAGE.encode("utf-8"), "text/html; charset=utf-8")

    def do_POST(self):  # noqa: N802
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return self._json(400, {"error": "corpo vazio: envie um .zip"})
        if length > PAYLOAD_LIMIT:
            return self._json(413, {"error": "payload_excedido", "limite_bytes": PAYLOAD_LIMIT})
        data = _extract_zip_bytes(self.headers, self.rfile.read(length))
        if not data:
            return self._json(400, {"error": "nenhum arquivo recebido"})
        try:
            status, obj = run_scan(data)
        except Exception as e:  # falha fechada: nunca devolve resultado parcial como se fosse bom
            return self._json(500, {"error": f"erro interno: {type(e).__name__}"})
        self._json(status, obj)
