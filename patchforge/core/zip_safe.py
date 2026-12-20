"""Extração segura de .zip: zip bomb, zip-slip e symlink viram recusa auditável."""
from __future__ import annotations

import stat
import zipfile
from pathlib import Path

from .models import RefusalError

MAX_FILES = 10_000
MAX_UNCOMPRESSED = 50 * 1024 * 1024
MAX_RATIO = 100
_RATIO_MIN_BYTES = 1024 * 1024  # abaixo disso a razão não é sinal confiável


def _bad_name(name: str) -> bool:
    n = name.replace("\\", "/")
    if n.startswith("/") or (len(n) > 1 and n[1] == ":"):
        return True
    return ".." in Path(n).parts


def safe_extract(zip_path: Path, dest: Path) -> None:
    try:
        zf = zipfile.ZipFile(zip_path)
    except (zipfile.BadZipFile, OSError) as e:
        raise RefusalError("zip_invalido", "zip_ilegivel", str(e))
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_FILES:
            raise RefusalError("zipbomb", "zip_limite_arquivos", f"{len(infos)} > {MAX_FILES}")
        total = sum(i.file_size for i in infos)
        if total > MAX_UNCOMPRESSED:
            raise RefusalError("zipbomb", "zip_limite_bytes", f"{total} > {MAX_UNCOMPRESSED}")
        comp = max(Path(zip_path).stat().st_size, 1)
        if total > _RATIO_MIN_BYTES and total / comp > MAX_RATIO:
            raise RefusalError("zipbomb", "zip_razao_compressao", f"{total / comp:.0f}:1 > {MAX_RATIO}:1")

        dest_res = dest.resolve()
        for i in infos:
            if _bad_name(i.filename):
                raise RefusalError("zip_slip", "zip_caminho_perigoso", i.filename)
            if stat.S_ISLNK(i.external_attr >> 16):
                raise RefusalError("symlink", "zip_symlink", i.filename)
            target = (dest_res / i.filename).resolve()
            if target != dest_res and dest_res not in target.parents:
                raise RefusalError("zip_slip", "zip_fora_do_destino", i.filename)

        written = 0  # cabeçalhos podem mentir: conta bytes reais
        for i in infos:
            target = dest_res / i.filename
            if i.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(i) as src, open(target, "wb") as out:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > MAX_UNCOMPRESSED:
                        raise RefusalError("zipbomb", "zip_limite_bytes_reais", f"> {MAX_UNCOMPRESSED}")
                    out.write(chunk)
