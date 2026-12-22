"""Sceglie il backend LLM dal nome. Se qualcosa va storto, ripiega su 'none':
il tool deve funzionare comunque (regola R2).
"""

from __future__ import annotations

import sys
from typing import Any

from .api import ApiBackend
from .base import LLMBackend
from .null import NullBackend
from .ollama import OllamaBackend

_BACKENDS = {
    "none": NullBackend,
    "ollama": OllamaBackend,
    "api": ApiBackend,
}


def make_backend(name: str = "none", **cfg: Any) -> LLMBackend:
    name = (name or "none").lower()
    cls = _BACKENDS.get(name)
    if cls is None:
        print(f"lanterna: unknown LLM backend '{name}', using 'none'", file=sys.stderr)
        return NullBackend()
    backend = cls(**cfg)
    if not backend.implemented:
        print(f"lanterna: the '{name}' backend is a stub in this version; no AI notes.",
              file=sys.stderr)
    return backend
