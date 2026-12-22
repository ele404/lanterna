"""Parser 'best-effort' per testo incollato: l'output normale di nmap.

Non e' strutturato, quindi e' volutamente modesto: riconosce le intestazioni
host e le righe di porta dell'output testuale di nmap, e ignora il resto. Quando
puoi, usa l'XML (parser 'nmap'); questo serve per un incolla veloce.
"""

from __future__ import annotations

import re

from ..models import Host, ParseResult, Service

# "Nmap scan report for 10.10.10.5" oppure "... for dc01 (10.10.10.5)"
_HOST_RE = re.compile(
    r"Nmap scan report for (?:(?P<name>[^\s()]+) \((?P<ip1>[0-9.]+)\)|(?P<ip2>[0-9.]+|[^\s()]+))"
)
# "22/tcp   open   ssh     OpenSSH 8.2p1"
_PORT_RE = re.compile(
    r"^(?P<port>\d+)/(?P<proto>tcp|udp)\s+(?P<state>open|open\|filtered)\s+"
    r"(?P<name>\S+)?\s*(?P<rest>.*)$"
)


def parse(raw: str) -> ParseResult:
    result = ParseResult()
    current = None  # (Host, [Service])

    for line in raw.splitlines():
        hm = _HOST_RE.search(line)
        if hm:
            if current:
                result.hosts.append(current)
            ip = hm.group("ip1") or hm.group("ip2")
            name = hm.group("name")
            current = (Host(ip=ip, hostname=name), [])
            continue
        pm = _PORT_RE.match(line.strip())
        if pm and current:
            rest = pm.group("rest").strip() or None
            current[1].append(
                Service(
                    port=int(pm.group("port")),
                    proto=pm.group("proto"),
                    name=pm.group("name"),
                    state=pm.group("state"),
                    banner=rest,
                    version=rest,
                )
            )

    if current:
        result.hosts.append(current)
    if not result.hosts:
        result.warnings.append(
            "paste: no host/port recognized (expected nmap text output)"
        )
    return result
