"""KB CVE/riferimenti: uno store LOCALE e curato a mano che associa un
prodotto+versione a uno o piu' CVE noti, con il link alla fonte ufficiale.

Principi (vincoli del progetto):
- R3 offline: nessuna chiamata di rete, nessun feed NVD online. Sono dati statici.
- R9 "il KB conosce solo cio' che e' stato scritto": nessun exploit, nessun payload,
  nessun modulo. Ogni voce dice SOLO *quale* CVE e *dove* leggere, mai *come* sfruttare.
  Lo schema VIETA esplicitamente campi operativi, cosi' la regola e' strutturale e non
  dipende dalla buona volonta' di chi scrive i dati.

Ogni voce produce un SUGGERIMENTO deterministico (origin='rule') che punta alla fonte
e invita a verificare: il match versione->CVE e' indicativo, non una conferma.
"""

from __future__ import annotations

import pathlib
import re
from dataclasses import dataclass
from typing import Any, List, Optional

import yaml

from ..models import Suggestion

# campi che, se presenti in una voce, indicano contenuto operativo: vietati per R9
_FORBIDDEN_KEYS = {"command", "cmd", "exploit", "payload", "module", "msf", "shell", "steps"}
_REQUIRED_KEYS = ("cve", "product", "version_contains", "summary", "reference")


class CveError(ValueError):
    """Una voce del KB malformata o che contiene campo operativo: si fallisce forte."""


@dataclass
class CveRef:
    cve: str
    product: str
    version_contains: List[str]
    summary: str
    reference: str


def _validate(raw: Any, source: str) -> CveRef:
    if not isinstance(raw, dict):
        raise CveError(f"{source}: an entry must be a mapping, found {type(raw).__name__}")
    bad = _FORBIDDEN_KEYS & {str(k).lower() for k in raw}
    if bad:
        raise CveError(
            f"{source}: entry '{raw.get('cve', '?')}' contains forbidden operational "
            f"field(s) {sorted(bad)}; the CVE KB stores references only, never how to exploit."
        )
    for key in _REQUIRED_KEYS:
        if not raw.get(key):
            raise CveError(f"{source}: entry '{raw.get('cve', '?')}' is missing '{key}'")
    versions = raw["version_contains"]
    if not isinstance(versions, list):
        versions = [versions]
    return CveRef(
        cve=str(raw["cve"]).strip(),
        product=str(raw["product"]).strip(),
        version_contains=[str(v).strip() for v in versions],
        summary=str(raw["summary"]).strip(),
        reference=str(raw["reference"]).strip(),
    )


def load(kb_dir: Optional[str] = None) -> List[CveRef]:
    base = pathlib.Path(kb_dir) if kb_dir else pathlib.Path(__file__).parent / "cve"
    refs: List[CveRef] = []
    if not base.is_dir():
        return refs
    for path in sorted(base.glob("*.yaml")):
        docs = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        if not isinstance(docs, list):
            raise CveError(f"{path.name}: the file must contain a list of CVE entries")
        for raw in docs:
            refs.append(_validate(raw, path.name))
    return refs


def _matches(ref: CveRef, product: Optional[str], version: Optional[str]) -> bool:
    if not product or not version:
        return False  # serve sia il prodotto sia la versione: niente match product-only (rumoroso)
    if ref.product.lower() not in product.lower():
        return False
    # versione intera, non un pezzo: '4.87' non e' '14.87' ne' '4.870'. Una lettera finale
    # e' una patch (ProFTPD 1.3.5a corregge il CVE di 1.3.5), 'p1' invece resta la stessa.
    return any(re.search(r"(?<![\d.])" + re.escape(v) + r"(?!\d|[a-z](?:\s|$))", version, re.I)
               for v in ref.version_contains)


def match(hosts: List[tuple], refs: Optional[List[CveRef]] = None) -> List[Suggestion]:
    """hosts: lista di (host_dict, [service_dict]). Restituisce suggerimenti-riferimento,
    uno per (servizio, CVE) che combacia. Deterministico e ordinato."""
    refs = load() if refs is None else refs
    out: List[Suggestion] = []
    for host, services in hosts:
        for svc in services:
            product = svc.get("product")
            version = svc.get("version")
            for ref in refs:
                if _matches(ref, product, version):
                    out.append(Suggestion(
                        rule_id=ref.cve,
                        text=f"{host['ip']} runs {product} {version}, which matches "
                             f"{ref.cve} ({ref.summary}). Read {ref.reference} and verify "
                             f"whether this host is actually affected. Authorized targets only.",
                        why="A version string matched a known CVE in the local reference "
                            "store. This is a pointer to public information to verify, not a "
                            "confirmed vulnerability and not a way to exploit it.",
                        origin="rule",
                        host_id=host.get("id"),
                        service_id=svc.get("id"),
                    ))
    return out
