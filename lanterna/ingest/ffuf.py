"""Parser dell'output JSON di ffuf (``ffuf -of json -o out.json``).

ffuf ha un JSON pulito e stabile; gobuster no, quindi in questo MVP il parser
web e' ffuf. Ogni risultato interessante diventa un finding informativo "percorso
web trovato", legato all'host dell'URL.
"""

from __future__ import annotations

import ipaddress
import json
from urllib.parse import urlparse

from ..models import Finding, Host, ParseResult, Service

# stati che vale la pena annotare (gli altri sono rumore)
_INTERESTING = {200, 204, 301, 302, 307, 308, 401, 403, 405}


def _looks_like_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def parse(raw: str) -> ParseResult:
    result = ParseResult()
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError) as exc:
        result.warnings.append(f"ffuf: invalid JSON ({exc})")
        return result

    results = data.get("results") if isinstance(data, dict) else None
    if not results:
        result.warnings.append("ffuf: no results in the JSON")
        return result

    # raggruppo per host: un host, un servizio http, tanti finding
    by_host = {}
    for item in results:
        try:
            status = int(item.get("status"))
        except (TypeError, ValueError):
            continue
        if status not in _INTERESTING:
            continue
        url = item.get("url", "")
        # urlparse().port solleva ValueError su una porta fuori range: non deve
        # far saltare l'intero import, salto solo questo risultato
        try:
            parsed = urlparse(url)
            host = parsed.hostname
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            result.warnings.append(f"ffuf: invalid URL, skipped ({url})")
            continue
        if not host:
            continue
        path = parsed.path or "/"
        entry = by_host.setdefault(host, {"port": port, "scheme": parsed.scheme, "findings": []})
        length = item.get("length")
        entry["findings"].append(
            Finding(
                severity="info",
                title=f"Web path {path} ({status}) on {host}:{entry['port']}",
                description=f"ffuf found {url} -> HTTP {status}"
                + (f", length {length}" if length is not None else ""),
                evidence=url,
                source="ffuf",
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
        result.warnings.append("ffuf: no result with an interesting status")
    return result
