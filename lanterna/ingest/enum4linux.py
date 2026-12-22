"""Parser dell'output TESTUALE di enum4linux (SMB/AD enumeration).

enum4linux non ha un formato strutturato stabile, quindi ci si ancora solo ai
token affidabili e si SALTA tutto il resto (nessuna eccezione su input sporco):
- il target (IP),
- dominio/workgroup,
- sessione nulla/anonima consentita,
- stringa OS,
- utenti enumerati (user:[nome] rid:[...]),
- share visibili (//host/share Mapping: ...).

E' aggregazione dell'output di uno strumento che l'operatore ha gia' lanciato in
modo autorizzato: il tool non esegue enum4linux ne' alcuna enumerazione.
"""

from __future__ import annotations

import re

from ..models import Finding, Host, ParseResult, Service

_IPV4 = r"\d{1,3}(?:\.\d{1,3}){3}"
_RE_TARGET = re.compile(r"^Target\s*\.*\s*(" + _IPV4 + r")\b", re.M)
_RE_ENUM_ON = re.compile(r"Enumerating [^\n]* on (" + _IPV4 + r")\b", re.I)
_RE_ANY_IP = re.compile(r"\b(" + _IPV4 + r")\b")
_RE_DOMAIN = re.compile(r"Got domain/workgroup name:\s*(\S+)", re.I)
_RE_NULL = re.compile(r"allows sessions using username\s*''", re.I)
_RE_OS = re.compile(r"OS=\[([^\]]+)\]")
_RE_USER = re.compile(r"user:\[([^\]]+)\]\s*rid:\[", re.I)
_RE_SHARE = re.compile(r"^//" + _IPV4 + r"/(\S+)\s+Mapping:\s*OK", re.M | re.I)

_MAX_LISTED = 25  # non riversare liste enormi nel report


def _target_ip(raw: str) -> str:
    for rx in (_RE_TARGET, _RE_ENUM_ON):
        m = rx.search(raw)
        if m:
            return m.group(1)
    # ultima risorsa: il primo IPv4 che compare nell'output
    m = _RE_ANY_IP.search(raw)
    return m.group(1) if m else ""


def parse(raw: str) -> ParseResult:
    result = ParseResult()
    if not raw or not raw.strip():
        result.warnings.append("enum4linux: empty input")
        return result

    ip = _target_ip(raw)
    if not ip:
        result.warnings.append("enum4linux: no target IP found; nothing imported")
        return result

    os_str = None
    m = _RE_OS.search(raw)
    if m:
        os_str = m.group(1).strip() or None

    # ---- raccolta dei fatti stabili ----
    domain = None
    m = _RE_DOMAIN.search(raw)
    if m and m.group(1) not in ("", "''"):
        domain = m.group(1)

    null_session = bool(_RE_NULL.search(raw))

    # utenti e share: deduplicati, ordine stabile, nessun duplicato
    users = sorted({u for u in _RE_USER.findall(raw) if u})
    shares = sorted({s for s in _RE_SHARE.findall(raw) if s})

    findings = []
    if null_session:
        findings.append(Finding(
            severity="medium",
            title="SMB null/anonymous session allowed",
            description="enum4linux established a session with empty username and "
                        "password; anonymous SMB access is enabled.",
            source="enum4linux", confidence="possible", host_ip=ip,
        ))
    if domain:
        findings.append(Finding(
            severity="info",
            title=f"SMB domain/workgroup: {domain}",
            description=f"NetBIOS domain/workgroup reported as {domain}.",
            source="enum4linux", confidence="possible", host_ip=ip,
        ))
    if users:
        shown = ", ".join(users[:_MAX_LISTED])
        more = "" if len(users) <= _MAX_LISTED else f" (+{len(users) - _MAX_LISTED} more)"
        findings.append(Finding(
            severity="low",
            title=f"SMB user enumeration: {len(users)} account(s)",
            description=f"Accounts visible via SMB: {shown}{more}.",
            source="enum4linux", confidence="possible", host_ip=ip,
        ))
    if shares:
        shown = ", ".join(shares[:_MAX_LISTED])
        more = "" if len(shares) <= _MAX_LISTED else f" (+{len(shares) - _MAX_LISTED} more)"
        findings.append(Finding(
            severity="info",
            title=f"SMB shares visible: {len(shares)}",
            description=f"Accessible shares: {shown}{more}.",
            source="enum4linux", confidence="possible", host_ip=ip,
        ))

    if not (os_str or findings):
        result.warnings.append("enum4linux: nothing recognized in output (no OS, "
                                "domain, users, shares or null session)")
        return result

    # SMB implicito: enum4linux parla SMB, quindi registra il servizio su 445
    services = [Service(port=445, proto="tcp", name="smb")]
    result.hosts.append((Host(ip=ip, os=os_str), services))
    result.findings.extend(findings)
    return result
