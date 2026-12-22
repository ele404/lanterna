"""Backend LLM via API esterna. STUB nell'MVP.

ATTENZIONE: una API esterna manda il contesto fuori dalla macchina. I piani
gratuiti spesso usano i tuoi input per addestrare. Da usare SOLO con dati
sintetici o non sensibili, mai su un ingaggio reale (regola R3). Per i dati veri
usa il backend locale 'ollama'. Per ora e' uno stub: restituisce una lista vuota.
"""

from __future__ import annotations

from typing import Any, List, Mapping

from .base import AiNote, LLMBackend


class ApiBackend(LLMBackend):
    name = "api"
    implemented = False

    def __init__(self, model: str = "", endpoint: str = "", api_key_env: str = "", **_):
        self.model = model
        self.endpoint = endpoint
        self.api_key_env = api_key_env

    def enrich(self, context: Mapping[str, Any]) -> List[AiNote]:
        return []
