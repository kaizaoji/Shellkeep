"""账号后端自动探测与选择。"""

from __future__ import annotations

import os

from .base import AccountProvider
from .magpie import MagpieProvider
from .native import NativeProvider


def get_provider(preferred: str | None = None) -> AccountProvider:
    mode = (preferred or os.environ.get("AGY_KEEP_PROVIDER") or "auto").strip().lower()
    magpie = MagpieProvider()
    native = NativeProvider()

    if mode == "magpie":
        return magpie
    if mode == "native":
        return native
    return magpie if magpie.is_available() else native
