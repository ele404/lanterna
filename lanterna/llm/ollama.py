"""Backend LLM locale via Ollama (http://localhost:11434). STUB nell'MVP.

E' la via consigliata quando il backend LLM verra' implementato: il modello gira
sulla tua macchina, i dati dell'ingaggio non escono (regola R3). Per ora il seam
esiste ma non produce note: restituisce una lista vuota, cosi' selezionarlo non
rompe nulla.

Quando lo implementerai: interroga l'endpoint locale di Ollama passando un
riassunto dello stato e chiedendo prossimi passi, poi mappa la risposta in AiNote.
Non inviare mai lo stato a un servizio non locale da questo backend.
"""

from __future__ import annotations

from typing import Any, List, Mapping

from .base import AiNote, LLMBackend


class OllamaBackend(LLMBackend):
    name = "ollama"
    implemented = False

    def __init__(self, model: str = "llama3.1", endpoint: str = "http://localhost:11434", **_):
        self.model = model
        self.endpoint = endpoint

    def enrich(self, context: Mapping[str, Any]) -> List[AiNote]:
        # Non implementato nell'MVP (vedi docstring). Degrada a vuoto.
        return []
