"""Parser dell'output JSON-lines di feroxbuster (``feroxbuster --json -o out.json``).

Ogni riga e' un oggetto JSON; teniamo le risposte con stato interessante e le
trasformiamo in finding 'percorso web trovato', come il parser ffuf. Le righe di
statistiche finali e quelle non-risposta vengono ignorate. Non solleva su input
sporco: salta la riga e, se serve, annota un avviso.
"""

from __future__ import annotations

import ipaddress
import json
from urllib.parse import urlparse

from ..models import Finding, Host, ParseResult, Service

_INTERESTING = {200, 204, 301, 302, 307, 308, 401, 403, 405}


def _looks_like_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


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
        # feroxbuster marca le risposte con type=response; il resto (statistics) si salta
        if item.get("type") not in (None, "response"):
            continue
        try:
            status = int(item.get("status"))
        except (TypeError, ValueError):
            continue
        if status not in _INTERESTING:
            continue
        url = item.get("url", "")
        try:
            parsed = urlparse(url)
            host = parsed.hostname
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            result.warnings.append(f"feroxbuster: invalid URL, skipped ({url})")
            continue
        if not host:
            continue
        path = parsed.path or "/"
        length = item.get("content_length")
        entry = by_host.setdefault(host, {"port": port, "scheme": parsed.scheme, "findings": []})
        entry["findings"].append(
            Finding(
                severity="info",
                title=f"Web path {path} ({status}) on {host}:{entry['port']}",
                description=f"feroxbuster found {url} -> HTTP {status}"
                + (f", length {length}" if length is not None else ""),
                evidence=url,
                source="feroxbuster",
                confidence="verified",   # il percorso ha risposto: fatto osservato
                host_ip=host,
            )
        )

    for host, entry in by_host.items():
        h = Host(ip=host, hostname=None if _looks_like_ip(host) else host)
        svc = Service(
            port=entry["port"],
            proto="tcp",
            name="https" if entry["scheme"] == "https" else "http",
        )
        result.hosts.append((h, [svc]))
        result.findings.extend(entry["findings"])

    if not result.findings:
        result.warnings.append("feroxbuster: no result with an interesting status")
    return result
