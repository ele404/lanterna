"""Watch mode (P7): sorveglia una cartella e nota i file nuovi o cambiati.

E' il primo passo verso il copilot event-driven: event-driven, non a ogni tasto.
Qui stanno solo le parti pure e testabili (rilevamento del tool dal file,
scansione della cartella). L'orchestrazione (parse -> stato -> suggerimenti) sta
in ``cli.py``. R1/R4/R5: legge file e scrive stato, non tocca mai un bersaglio.
"""

from __future__ import annotations

import os
from typing import Dict, List, Optional, Tuple


def detect_tool(filename: str, content: str) -> Optional[str]:
    """Indovina il parser dall'estensione e, in subordine, dal contenuto. None se
    non riconosciuto: il watch ignora cio' che non sa leggere, non tira a indovinare."""
    low = filename.lower()
    head = content.lstrip()[:200]
    if low.endswith(".xml") or head.startswith("<?xml") or "<nmaprun" in head:
        return "nmap"
    if head.startswith("{") or low.endswith((".json", ".jsonl")):
        # tutti e tre sono JSON: distinguo dal contenuto (best-effort; --tool e' certo)
        sample = content[:2000]
        if "template-id" in sample or "template_id" in sample or (
                '"severity"' in sample and '"info"' in sample):
            return "nuclei"
        if '"results"' in head:                       # ffuf: {"results": [...]}
            return "ffuf"
        if '"type"' in sample and '"response"' in sample:
            return "feroxbuster"
        return "ffuf"
    if low.endswith((".gnmap", ".nmap", ".txt")) or "Nmap scan report" in content[:500]:
        return "paste"
    return None


def scan_new(dirpath: str, seen: Dict[str, tuple]) -> List[Tuple[str, str]]:
    """File di primo livello nuovi o cambiati dall'ultimo giro. Confronta per
    (dimensione, mtime); aggiorna ``seen`` sul posto. Non ricorsivo e volutamente
    semplice: l'operatore lascia cadere gli output nella cartella sorvegliata."""
    out: List[Tuple[str, str]] = []
    try:
        entries = sorted(os.listdir(dirpath))
    except OSError:
        return out
    for name in entries:
        if name.startswith("."):
            continue
        p = os.path.join(dirpath, name)
        if not os.path.isfile(p):
            continue
        try:
            st = os.stat(p)
        except OSError:
            continue
        key = (st.st_size, int(st.st_mtime))
        if seen.get(p) == key:
            continue
        seen[p] = key
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        except OSError:
            continue
        out.append((p, content))
    return out
