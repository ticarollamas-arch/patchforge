from __future__ import annotations

from ..core.cache_store import NullCache, SQLiteCache, default_db_path
from ..core.models import Limits


class LocalRuntime:
    """Produto principal: offline, filesystem livre, cache em ~/.patchforge/cache.db."""

    name = "local"

    def limits(self, max_files: int, max_bytes: int, timeout: float) -> Limits:
        return Limits(max_files, max_bytes, timeout or None)

    def make_cache(self, enabled: bool):
        return SQLiteCache(default_db_path()) if enabled else NullCache()
