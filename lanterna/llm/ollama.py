"""Backend LLM locale via Ollama (http://localhost:11434).

Il modello gira sulla macchina dell'operatore: i dati dell'ingaggio non escono
(R3). Questo backend AGGIUNGE note sopra l'output delle regole, mai le sostituisce
(R6), ed e' opzionale: se Ollama non c'e', non risponde o da' errore, enrich torna
una lista vuota e il tool si comporta come senza LLM (R2).

Air-gapped per contratto: l'endpoint deve essere locale. Un endpoint non locale
viene ignorato (enrich torna vuoto), cosi' lo stato non puo' uscire da qui.

Dipende solo dalla stdlib (urllib): nessuna dipendenza nuova.
"""

from __future__ import annotations

import json
import urllib.request
from typing import Any, List, Mapping
from urllib.parse import urlparse

from .base import AiNote, LLMBackend

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}
_MAX_NOTES = 6


def _is_local(endpoint: str) -> bool:
    try:
        host = urlparse(endpoint).hostname
    except ValueError:
        return False
    return host in _LOCAL_HOSTS


def _summarize(context: Mapping[str, Any]) -> str:
    lines = []
    for h in context.get("hosts", []):
        svcs = ", ".join(
            f"{s.get('port')}/{s.get('name') or '?'} {s.get('version') or ''}".strip()
            for s in h.get("services", [])
        )
        os_ = f" [{h.get('os')}]" if h.get("os") else ""
        lines.append(f"- host {h.get('ip')}{os_}: {svcs or 'no open services recorded'}")
    for f in context.get("findings", []):
        lines.append(f"- finding [{f.get('severity')}] {f.get('title')}")
    return "\n".join(lines) or "(empty engagement state)"


def _parse(text: str) -> List[AiNote]:
    notes = []
    for raw in (text or "").splitlines():
        line = raw.strip().lstrip("-*0123456789.) ").strip()
        if line:
            notes.append(AiNote(text=line, why="local-model suggestion; verify before acting"))
        if len(notes) >= _MAX_NOTES:
            break
    return notes


class OllamaBackend(LLMBackend):
    name = "ollama"
    implemented = True

    def __init__(self, model: str = "llama3.1", endpoint: str = "http://localhost:11434",
                 timeout: int = 30, **_):
        self.model = model
        self.endpoint = endpoint.rstrip("/")
        self.timeout = timeout

    def _generate(self, prompt: str) -> str:
        """Chiama l'endpoint locale di Ollama. Torna il testo, o "" in caso di
        qualunque problema (non solleva mai)."""
        payload = json.dumps({"model": self.model, "prompt": prompt, "stream": False})
        req = urllib.request.Request(
            self.endpoint + "/api/generate",
            data=payload.encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 (solo locale)
                data = json.loads(resp.read().decode("utf-8", "replace"))
            return str(data.get("response", ""))
        except Exception:
            return ""

    def enrich(self, context: Mapping[str, Any]) -> List[AiNote]:
        # air-gapped: solo endpoint locali; altrimenti non mando nulla
        if not _is_local(self.endpoint):
            return []
        prompt = (
            "You assist an operator on an AUTHORIZED penetration test. Given the "
            "engagement state below, list up to 5 concrete next steps the operator "
            "may have missed. One per line, no preamble, no numbering. Do not invent "
            "hosts or services that are not listed. Suggest only; never claim to act.\n\n"
            "Engagement state:\n" + _summarize(context)
        )
        return _parse(self._generate(prompt))
