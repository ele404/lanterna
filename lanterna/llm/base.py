"""Interfaccia del backend LLM. Un backend AGGIUNGE note sopra l'output delle
regole; non sostituisce ne' modifica i suggerimenti delle regole (regola R6).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, List, Mapping


@dataclass
class AiNote:
    text: str
    why: str = ""


class LLMBackend:
    name = "base"
    implemented = False

    def enrich(self, context: Mapping[str, Any]) -> List[AiNote]:
        """Dato un riassunto dello stato, restituisce note aggiuntive, chiaramente
        etichettate come 'AI (verify)' a valle. Non deve mai sollevare: in caso di
        problemi restituisce una lista vuota, cosi' il tool continua (regola R2)."""
        raise NotImplementedError
