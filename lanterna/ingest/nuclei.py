"""Parser dell'output JSON-lines di nuclei (``nuclei -jsonl -o out.jsonl``).

Ogni riga e' un match: diventa un finding con la severita' che nuclei stesso
assegna (info|low|medium|high|critical), legato all'host colpito. E' aggregazione
dell'output di uno scanner, non una scansione: il tool non lancia nuclei.
"""

from __future__ import annotations

import ipaddress
import json
from urllib.parse import urlparse

from ..models import Finding, Host, ParseResult

_SEV = {"info", "low", "medium", "high", "critical"}


def _looks_like_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _host_of(value) -> str:
    """Estrae l'host da 'http://10.0.0.1:8080/x', '10.0.0.1:445' o '10.0.0.1'."""
    if not value:
        return ""
    value = str(value)
    if "://" in value:
        try:
            return urlparse(value).hostname or ""
        except ValueError:
            return ""
    return value.split("/")[0].split(":")[0]


def parse(raw: str) -> ParseResult:
    result = ParseResult()
    by_host = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except (json.JSONDecodeError, TypeError):
            continue
        if not isinstance(item, dict):
            continue
        info = item.get("info") if isinstance(item.get("info"), dict) else {}
        tid = (item.get("template-id") or item.get("template_id")
               or item.get("templateID") or "?")
        name = info.get("name") or tid
        sev = str(info.get("severity") or "info").lower()
        if sev not in _SEV:
            sev = "info"
        matched = item.get("matched-at") or item.get("matched_at") or item.get("host")
        host = _host_of(item.get("host") or matched)
        if not host:
            continue
        by_host.setdefault(host, []).append(
            Finding(
                severity=sev,
                title=f"{name} [{tid}]",
                description=f"nuclei matched {matched}",
                evidence=str(matched) if matched else None,
                source="nuclei",
                confidence="possible",   # un match dello scanner: da verificare
                host_ip=host,
            )
        )

    for host, finds in by_host.items():
        result.hosts.append((Host(ip=host, hostname=None if _looks_like_ip(host) else host), []))
        result.findings.extend(finds)

    if not result.findings:
        result.warnings.append("nuclei: no findings parsed")
    return result
