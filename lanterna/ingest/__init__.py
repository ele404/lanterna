"""Parser di ingresso: trasformano l'output di uno strumento negli oggetti di
``models.py``. Ogni parser espone ``parse(raw) -> ParseResult``, non tocca il
database e non solleva eccezioni su input sporco: salta cio' che non capisce e
lo registra tra gli avvisi.
"""

from __future__ import annotations

from typing import Callable, Dict

from ..models import ParseResult
from . import enum4linux, feroxbuster, ffuf, generic, nmap, nuclei

# nome dello strumento -> funzione di parsing
PARSERS: Dict[str, Callable[[str], ParseResult]] = {
    "nmap": nmap.parse,
    "ffuf": ffuf.parse,
    "feroxbuster": feroxbuster.parse,
    "nuclei": nuclei.parse,
    "enum4linux": enum4linux.parse,
    "paste": generic.parse,
}


def get_parser(tool: str) -> Callable[[str], ParseResult]:
    try:
        return PARSERS[tool]
    except KeyError:
        raise ValueError(
            f"unknown tool '{tool}'. Known: {', '.join(sorted(PARSERS))}"
        ) from None
