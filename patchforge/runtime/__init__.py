from .local import LocalRuntime
from .vercel import VercelRuntime


def get_runtime(name: str):
    return {"local": LocalRuntime, "vercel": VercelRuntime}[name]()
