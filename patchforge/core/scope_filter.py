"""Inventário do recorte: classifica TODO arquivo em lidos / ruído / segredo / truncado.

Invariante (critério de aceite 3): lidos + ignorados_ruido + bloqueados_segredo + truncados_teto
== número de entradas não-diretório do escopo (`find <escopo> -not -type d | wc -l`).
Arquivos de segredo NUNCA são abertos (nem para hash): só nome e tamanho.
"""
from __future__ import annotations

import fnmatch
import hashlib
import os
from pathlib import Path

from .models import BlockedRef, Coverage, FileRef, ScopeResult

SECRET_GLOBS = [
    ".env", ".env.*", "*.env", "*.pem", "*.key", "id_rsa*", "id_ed25519*", "id_ecdsa*",
    "credentials*", "*.token", "secrets.*", "*.p12", "*.pfx", "*.jks", "*.keystore",
    "*.kdbx", ".netrc", ".npmrc", ".pypirc", "*.ppk",
]
NOISE_DIRS = {
    "vendor", "node_modules", ".git", "docs", "testdata", "third_party", "_output",
    "dist", "build", "__pycache__", ".venv", "venv",
}
SRC_EXT = {".go", ".py", ".js", ".ts"}
NOISE_SUFFIXES = (
    "_test.go", ".pb.go", ".min.js", ".d.ts", ".test.js", ".test.ts", ".spec.js", ".spec.ts",
    "_test.py",
)
MAX_FILE_BYTES = 1024 * 1024
DEFAULT_MAX_BYTES = 10 * 1024 * 1024


def is_secret_name(name: str) -> bool:
    low = name.lower()
    return any(fnmatch.fnmatch(low, g) for g in SECRET_GLOBS)


def _is_noise(rel_scope: str) -> bool:
    parts = rel_scope.split("/")
    name = parts[-1]
    if any(p in NOISE_DIRS for p in parts[:-1]):
        return True
    low = name.lower()
    if low.endswith(NOISE_SUFFIXES) or low.startswith("test_") or low in ("conftest.py",):
        return True
    if low.startswith("zz_generated"):
        return True
    return Path(low).suffix not in SRC_EXT


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def filter_files(
    root: Path,
    scope: str = "",
    max_files: int = 50,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> ScopeResult:
    root_res = Path(root).resolve()
    base = (root_res / scope).resolve() if scope else root_res
    if base != root_res and root_res not in base.parents:
        raise ValueError(f"--scope fora da raiz: {scope}")
    if not base.is_dir():
        raise ValueError(f"--scope não é pasta: {scope}")

    cov = Coverage()
    blocked: list[BlockedRef] = []
    eligible: list[tuple[str, Path, int]] = []
    hash_lines: list[str] = []

    for dp, dn, fn in os.walk(base, followlinks=False):
        dn.sort()
        for d in list(dn):
            if os.path.islink(os.path.join(dp, d)):  # symlink p/ pasta: entrada não-diretório
                cov.ignorados_ruido += 1
                dn.remove(d)
        for f in sorted(fn):
            p = Path(dp) / f
            rel_root = p.relative_to(root_res).as_posix()
            rel_scope = p.relative_to(base).as_posix()
            if p.is_symlink() or not p.is_file():
                cov.ignorados_ruido += 1
                continue
            if is_secret_name(f):
                cov.bloqueados_segredo += 1
                blocked.append(BlockedRef(rel_root, "nome_de_segredo"))
                hash_lines.append(f"{rel_root}\0blocked:{p.stat().st_size}")
                continue
            if _is_noise(rel_scope):
                cov.ignorados_ruido += 1
                continue
            eligible.append((rel_root, p, p.stat().st_size))

    eligible.sort(key=lambda t: t[0])
    files: list[FileRef] = []
    truncated: list[str] = []
    used = 0
    for rel, p, size in eligible:
        if len(files) >= max_files or size > MAX_FILE_BYTES or used + size > max_bytes:
            cov.truncados_teto += 1
            truncated.append(rel)
            hash_lines.append(f"{rel}\0size:{size}")
            continue
        sha = sha256_file(p)
        used += size
        cov.lidos += 1
        files.append(FileRef(rel=rel, abs=p, size=size, sha256=sha))
        hash_lines.append(f"{rel}\0{sha}")

    content_hash = hashlib.sha256("\n".join(sorted(hash_lines)).encode()).hexdigest()
    return ScopeResult(files, cov, blocked, truncated, content_hash, root_res, base)
