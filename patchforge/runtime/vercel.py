from __future__ import annotations

from ..core.cache_store import MemoryCache, NullCache
from ..core.models import Limits

# Tetos NÃO CONFIRMADOS contra a documentação atual da Vercel — conferir antes de publicar.
HARD_MAX_FILES = 50
HARD_MAX_BYTES = 10 * 1024 * 1024
HARD_TIMEOUT = 8.0
PAYLOAD_LIMIT = int(4.5 * 1024 * 1024)


class VercelRuntime:
    """Wrapper fino: mesmo core, cache só em memória, tetos duros (sem disco persistente)."""

    name = "vercel"
    payload_limit = PAYLOAD_LIMIT

    def limits(self, max_files: int, max_bytes: int, timeout: float) -> Limits:
        t = min(timeout, HARD_TIMEOUT) if timeout else HARD_TIMEOUT
        return Limits(min(max_files, HARD_MAX_FILES), min(max_bytes, HARD_MAX_BYTES), t)

    def make_cache(self, enabled: bool):
        return MemoryCache() if enabled else NullCache()
