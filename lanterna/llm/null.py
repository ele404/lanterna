"""Backend di default: non fa nulla. E' cio' che rende il tool identico con o
senza LLM (regola R2). E' anche l'unico backend attivo nell'MVP.
"""

from __future__ import annotations

from typing import Any, List, Mapping

from .base import AiNote, LLMBackend


class NullBackend(LLMBackend):
    name = "none"
    implemented = True

    def __init__(self, **_):
        # tollera config extra (model/endpoint) cosi' la factory puo' passarla sempre
        pass

    def enrich(self, context: Mapping[str, Any]) -> List[AiNote]:
        return []
