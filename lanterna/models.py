"""Oggetti normalizzati che viaggiano tra parser, stato, regole e report.

I parser restituiscono questi oggetti; solo ``state.py`` sa di SQL. Tenerli
semplici (dataclass senza logica) rende i parser banali da testare.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Tuple


@dataclass
class Host:
    ip: str
    hostname: Optional[str] = None
    os: Optional[str] = None
    notes: Optional[str] = None


@dataclass
class Service:
    port: int
    proto: str = "tcp"
    name: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    state: str = "open"
    banner: Optional[str] = None


@dataclass
class Finding:
    severity: str  # info | low | medium | high | critical
    title: str
    description: Optional[str] = None
    evidence: Optional[str] = None
    source: Optional[str] = None
    status: str = "open"
    # quanto e' confermato: unknown | possible | verified | not_affected
    confidence: str = "unknown"
    # host a cui si riferisce, per IP: il parser non conosce gli id del DB
    host_ip: Optional[str] = None


CONFIDENCE = ("unknown", "possible", "verified", "not_affected")


@dataclass
class Credential:
    username: Optional[str] = None
    secret: Optional[str] = None
    kind: Optional[str] = None  # password | hash | key | token
    source: Optional[str] = None
    note: Optional[str] = None
    host_ip: Optional[str] = None


@dataclass
class Suggestion:
    rule_id: str
    text: str
    why: str
    origin: str = "rule"  # rule | ai
    host_id: Optional[int] = None
    service_id: Optional[int] = None
    status: str = "new"


SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass
class ParseResult:
    """Ciò che un parser restituisce: host con i loro servizi, piu' eventuali
    finding e credenziali sciolti, piu' gli avvisi su cio' che non ha capito."""

    hosts: List[Tuple[Host, List[Service]]] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    credentials: List[Credential] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
