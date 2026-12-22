"""Parser dell'output XML di nmap (``nmap -oX file.xml``).

Si preferisce l'XML all'output testuale perche' e' strutturato e stabile.
L'XML arriva dall'operatore (il suo stesso scan), ma lo trattiamo con prudenza:
ElementTree non risolve entita' esterne, e qualunque errore di parsing diventa
un avviso, non un crash.
"""

from __future__ import annotations

from typing import List, Optional
from xml.etree import ElementTree as ET

from ..models import Host, ParseResult, Service

# stati di porta che teniamo: una porta "aperta" o "aperta|filtrata" e' un lead
_KEEP_STATES = {"open", "open|filtered"}


def _os_guess(host_el: ET.Element) -> str:
    best_name = None
    best_acc = -1
    for match in host_el.findall("./os/osmatch"):
        try:
            acc = int(match.get("accuracy", "0"))
        except ValueError:
            acc = 0
        if acc > best_acc:
            best_acc, best_name = acc, match.get("name")
    return best_name or ""


def _service_of(port_el: ET.Element) -> Optional[Service]:
    # portid mancante o non numerico: salto solo questa porta, non l'intero scan
    try:
        port = int(port_el.get("portid", ""))
    except (TypeError, ValueError):
        return None
    svc = port_el.find("service")
    name = product = version = banner = None
    if svc is not None:
        name = svc.get("name")
        product = svc.get("product")
        version = svc.get("version")
        # banner leggibile: prodotto + versione + extrainfo, se ci sono
        bits = [svc.get("product"), svc.get("version"), svc.get("extrainfo")]
        banner = " ".join(b for b in bits if b) or None
    state_el = port_el.find("state")
    state = state_el.get("state") if state_el is not None else "unknown"
    return Service(
        port=port,
        proto=port_el.get("protocol", "tcp"),
        name=name,
        product=product,
        version=version,
        state=state,
        banner=banner,
    )


def parse(raw: str) -> ParseResult:
    result = ParseResult()
    # Difesa contro entity-expansion (billion laughs): ElementTree espande le
    # entita' interne. L'output di nmap non definisce mai <!ENTITY> (il suo
    # <!DOCTYPE nmaprun> e' senza subset), quindi un file che le contiene non
    # viene da nmap: lo rifiuto invece di espanderlo.
    if "<!ENTITY" in raw:
        result.warnings.append(
            "nmap: XML with entity definitions (<!ENTITY>) refused for safety; "
            "nmap output never contains them"
        )
        return result
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        result.warnings.append(f"nmap: invalid XML ({exc})")
        return result

    for host_el in root.findall("host"):
        # solo host rilevati su
        status = host_el.find("status")
        if status is not None and status.get("state") not in (None, "up"):
            continue
        # indirizzo IPv4 (in mancanza, IPv6)
        ip = None
        for addr in host_el.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr")
                break
            if addr.get("addrtype") == "ipv6" and ip is None:
                ip = addr.get("addr")
        if not ip:
            result.warnings.append("nmap: host with no address, skipped")
            continue

        hostname_el = host_el.find("./hostnames/hostname")
        hostname = hostname_el.get("name") if hostname_el is not None else None
        host = Host(ip=ip, hostname=hostname, os=_os_guess(host_el) or None)

        services: List[Service] = []
        for port_el in host_el.findall("./ports/port"):
            svc = _service_of(port_el)
            if svc is None:
                result.warnings.append(
                    f"nmap: port skipped on {ip} (invalid portid: "
                    f"{port_el.get('portid')!r})"
                )
                continue
            if svc.state in _KEEP_STATES:
                services.append(svc)

        result.hosts.append((host, services))

    if not result.hosts:
        result.warnings.append("nmap: no live host found")
    return result
