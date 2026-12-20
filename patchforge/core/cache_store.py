"""Cache de Flow por chave sha256(arquivo+linha+profundidade). TTL de 7 dias."""
from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Optional

from .models import Flow

TTL_SECONDS = 7 * 24 * 3600


class NullCache:
    def get(self, key: str) -> Optional[Flow]:
        return None

    def put(self, key: str, flow: Flow) -> None:
        pass

    def close(self) -> None:
        pass


class MemoryCache(NullCache):
    def __init__(self) -> None:
        self._d: dict = {}

    def get(self, key: str) -> Optional[Flow]:
        v = self._d.get(key)
        if v is None or time.time() - v[0] > TTL_SECONDS:
            return None
        return Flow.from_dict(v[1])

    def put(self, key: str, flow: Flow) -> None:
        self._d[key] = (time.time(), flow.to_dict())


class SQLiteCache(NullCache):
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path))
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS flows (key TEXT PRIMARY KEY, value TEXT NOT NULL, ts REAL NOT NULL)"
        )
        self._db.commit()

    def get(self, key: str) -> Optional[Flow]:
        row = self._db.execute("SELECT value, ts FROM flows WHERE key=?", (key,)).fetchone()
        if not row or time.time() - row[1] > TTL_SECONDS:
            return None
        try:
            return Flow.from_dict(json.loads(row[0]))
        except (ValueError, TypeError):
            return None

    def put(self, key: str, flow: Flow) -> None:
        self._db.execute(
            "INSERT OR REPLACE INTO flows (key, value, ts) VALUES (?, ?, ?)",
            (key, json.dumps(flow.to_dict(), ensure_ascii=False), time.time()),
        )
        self._db.commit()

    def close(self) -> None:
        self._db.close()


def default_db_path() -> Path:
    return Path(os.environ.get("PATCHFORGE_HOME", "~/.patchforge")).expanduser() / "cache.db"


# API de módulo (assinatura do prompt): get(key) / put(key, flow) sobre o backend configurado.
_backend: NullCache = NullCache()


def configure(backend: NullCache) -> None:
    global _backend
    _backend = backend


def get(key: str) -> Optional[Flow]:
    return _backend.get(key)


def put(key: str, flow: Flow) -> None:
    _backend.put(key, flow)
