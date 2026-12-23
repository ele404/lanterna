"""Regole di CORRELAZIONE: ragionano sull'intero stato, non su un singolo
servizio. Sono la parte che suggerisce le azioni "non ovvie" che sfuggono:
riuso di credenziali tra host, pass-the-hash, pivoting verso una rete interna, account
enumerati su un host da provare sugli accessi degli altri, nomi che si ripetono tra host.

A differenza delle regole per-servizio (dati YAML), queste sono codice Python:
le loro condizioni sono interrogazioni esistenziali sullo stato aggregato, che
un semplice confronto YAML non esprime. Restano deterministiche e spiegabili:
ogni funzione ha un id stabile e un 'why'.
"""

from __future__ import annotations

import re
from typing import Dict, List, Mapping, Optional, Tuple

from ..models import Suggestion

# porte che autenticano: dove ha senso riprovare credenziali trovate altrove
LOGIN_PORTS: Dict[int, str] = {
    21: "FTP", 22: "SSH", 445: "SMB", 3389: "RDP",
    5985: "WinRM", 5986: "WinRM", 3306: "MySQL", 1433: "MSSQL", 5432: "Postgres",
}
_PTH_PORTS = {445, 5985, 5986}

# account predefiniti: validi come nomi, ma non sono IL filo da seguire (stessa lista di sanitize)
_GENERIC_USERS = {"admin", "administrator", "root", "guest", "anonymous", "krbtgt", "user",
                  "nobody", "www-data", "postgres", "mysql", "ftp", "test"}
# percorsi web che sanno di login: una pagina dove riprovare gli account trovati altrove
_WEB_LOGIN = {"admin", "administrator", "login", "signin", "sign-in", "auth", "portal",
              "wp-login", "wp-admin", "user", "users", "manager", "console", "dashboard"}
# Formato STABILE emesso dai nostri parser (ingest/enum4linux.py, ffuf.py, feroxbuster.py).
# Lo rileggo qui per correlare su fatti strutturati senza dipendere dallo strato report.
_USERS_FINDING = re.compile(r"Accounts visible via SMB: (.+?)(?: \(\+\d+ more\))?\.$")
_SHARES_FINDING = re.compile(r"Accessible shares: (.+?)(?: \(\+\d+ more\))?\.$")
_WEB_PATH = re.compile(r"^Web path (\S+) ")


def _login_services(svcs: List[Mapping]) -> List[str]:
    return sorted({LOGIN_PORTS[s["port"]] for s in svcs if s["port"] in LOGIN_PORTS})


def _norm(name: str) -> str:
    return name.strip().strip("/").lower()


def _echo(a: str, b: str) -> bool:
    """Due nomi 'si fanno eco' se, normalizzati, uno e' prefisso dell'altro (min 4 caratteri):
    cosi' la share 'backups' e il percorso '/backup' si riconoscono, senza matchare 'a'/'ab'."""
    a, b = _norm(a), _norm(b)
    short, long = sorted((a, b), key=len)
    return len(short) >= 4 and long.startswith(short)


def _accounts_by_host(findings: List[Mapping]) -> Dict[int, set]:
    out: Dict[int, set] = {}
    for f in findings:
        if (f.get("source") or "") != "enum4linux" or f.get("host_id") is None:
            continue
        m = _USERS_FINDING.search(f.get("description") or "")
        if not m:
            continue
        users = {u.strip() for u in m.group(1).split(",")}
        users = {u for u in users if u and u.lower() not in _GENERIC_USERS}
        if users:
            out.setdefault(f["host_id"], set()).update(users)
    return out


def _named_artifacts(findings: List[Mapping]) -> List[Tuple[int, str, str]]:
    """(host_id, tipo, nome) per share e percorsi web: la materia di CORR-NAME-001."""
    out: List[Tuple[int, str, str]] = []
    for f in findings:
        hid = f.get("host_id")
        if hid is None:
            continue
        src = f.get("source") or ""
        if src == "enum4linux":
            m = _SHARES_FINDING.search(f.get("description") or "")
            if m:
                out += [(hid, "share", s.strip()) for s in m.group(1).split(",") if s.strip()]
        elif src in ("ffuf", "feroxbuster"):
            m = _WEB_PATH.match(f.get("title") or "")
            if m:
                out.append((hid, "path", m.group(1)))
    return out


def run(hosts: List[Mapping], services_by_host: Dict[int, List[Mapping]],
        credentials: List[Mapping], networks: List[Mapping],
        findings: Optional[List[Mapping]] = None) -> List[Suggestion]:
    out: List[Suggestion] = []
    findings = list(findings or [])
    ip_by_id = {h["id"]: h["ip"] for h in hosts}

    creds_users = [c for c in credentials if c.get("username")]
    hashes = [c for c in credentials if c.get("kind") == "hash"]

    # 1. Riuso di credenziali: hai delle credenziali e c'e' un altro host che autentica
    if creds_users:
        users = sorted({c["username"] for c in creds_users})
        origin_ids = {c["host_id"] for c in creds_users if c.get("host_id")}
        for h in hosts:
            logins = _login_services(services_by_host.get(h["id"], []))
            if not logins or h["id"] in origin_ids:
                continue
            out.append(Suggestion(
                rule_id="CORR-REUSE-001",
                text=f"Try the collected credentials ({', '.join(users)}) on {h['ip']} "
                     f"({', '.join(logins)}).",
                why="Credentials get reused across hosts: try them anywhere a service "
                    "authenticates, not only where you found them.",
                host_id=h["id"],
            ))

    # 2. Pass-the-Hash: hai un hash e c'e' un host con SMB/WinRM
    if hashes:
        for h in hosts:
            ports = {s["port"] for s in services_by_host.get(h["id"], [])}
            if ports & _PTH_PORTS:
                out.append(Suggestion(
                    rule_id="CORR-PTH-001",
                    text=f"Hash available: try pass-the-hash on {h['ip']} "
                         f"(crackmapexec smb {h['ip']} -u USER -H HASH, or "
                         f"evil-winrm -i {h['ip']} -u USER -H HASH).",
                    why="With an NTLM hash there is no need to crack it: you authenticate "
                        "directly wherever the host shares those credentials.",
                    host_id=h["id"],
                ))

    # 3. Pivoting su una sottorete interna registrata
    nets_by_host = set()
    for n in networks:
        nets_by_host.add(n["host_id"])
        out.append(Suggestion(
            rule_id="CORR-PIVOT-001",
            text=f"Pivot into the {n['cidr']} subnet through {n['host_ip']} (a host you "
                 f"control), then repeat scanning and enumeration there.",
            why="A second network reachable only through a host you control is where "
                "internal hosts usually hide.",
            host_id=n["host_id"],
        ))

    # 4. Promemoria pivot: sei su un host ma non hai ancora guardato le sue interfacce
    for h in hosts:
        if h.get("access") in ("foothold", "root") and h["id"] not in nets_by_host:
            out.append(Suggestion(
                rule_id="CORR-PIVOT-002",
                text=f"You are on {h['ip']}: check 'ip a' / 'ip route' for a second "
                     f"interface or internal subnet, then: lanterna net {h['ip']} CIDR",
                why="A second interface on a host you control is the easiest signal to "
                    "forget: there is often another network behind it.",
                host_id=h["id"],
            ))

    # 5. Stesso build su piu' host: il filo conduttore tra macchine che sembrano slegate.
    #    E' la parte "sovra-umana": il tool non dimentica un dettaglio tra decine di host.
    builds: Dict[tuple, set] = {}
    for h in hosts:
        for s in services_by_host.get(h["id"], []):
            prod, ver = s.get("product"), s.get("version")
            if prod and ver:
                builds.setdefault((prod, ver), set()).add(h["ip"])
    for (prod, ver), ips in sorted(builds.items()):
        if len(ips) >= 2:
            out.append(Suggestion(
                rule_id="CORR-SAMEBUILD-001",
                text=f"Same service and version on several hosts ({prod} {ver}): "
                     f"{', '.join(sorted(ips))}. Treat them as a group: whatever opens one "
                     f"(a vulnerability, a credential) probably works on all of them.",
                why="Hosts with the exact same build are often clones of one image: a single "
                    "exploit or credential covers them, even when they look far apart and "
                    "unrelated on the network.",
                host_id=None,
            ))

    # 6. Stesso dominio: host con hostname che condividono un suffisso = stesso ambiente AD
    domains: Dict[str, set] = {}
    for h in hosts:
        hn = (h.get("hostname") or "").strip().lower()
        if "." in hn:
            suffix = hn.split(".", 1)[1]
            if "." in suffix:  # "acme.com" ed "example.com" hanno in comune solo ".com"
                domains.setdefault(suffix, set()).add(h["ip"])
    for suffix, ips in sorted(domains.items()):
        if len(ips) >= 2:
            out.append(Suggestion(
                rule_id="CORR-SHAREDNAME-001",
                text=f"Hosts share the domain '{suffix}': {', '.join(sorted(ips))}. Treat "
                     f"them as one AD environment: enumerate the domain and map trusts and "
                     f"privilege paths across all of them, not host by host.",
                why="Hostnames under the same domain usually mean one Active Directory: the "
                    "way in is often a relationship between hosts, not a single box.",
                host_id=None,
            ))

    # 7. Stesso account su piu' host: probabile account condiviso/di dominio, da prioritizzare
    users_hosts: Dict[str, set] = {}
    for c in creds_users:
        if c.get("host_id"):
            users_hosts.setdefault(c["username"], set()).add(c["host_id"])
    for user, hids in sorted(users_hosts.items()):
        if len(hids) >= 2:
            out.append(Suggestion(
                rule_id="CORR-CREDUSER-001",
                text=f"The account '{user}' shows up on {len(hids)} hosts. If it is a domain "
                     f"account its reach is probably wider: check where else it authenticates "
                     f"and whether it is privileged (local admin / Domain Admin).",
                why="An account seen on several hosts is often shared or a domain account, and "
                    "one such account is frequently the shortest path to wider access.",
                host_id=None,
            ))

    # 8. Account enumerati su un host, da provare sulle superfici di login degli ALTRI.
    #    Un nome utente enumerato spesso vale in tutto l'ambiente, anche senza la password.
    accounts = _accounts_by_host(findings)
    if accounts:
        web_login: Dict[int, set] = {}
        for hid, kind, raw in _named_artifacts(findings):
            if kind == "path" and _norm(raw) in _WEB_LOGIN:
                web_login.setdefault(hid, set()).add(raw)
        for h in hosts:
            logins = _login_services(services_by_host.get(h["id"], []))
            pages = sorted(web_login.get(h["id"], set()))
            if not logins and not pages:
                continue
            others = sorted({u for hid, us in accounts.items() if hid != h["id"] for u in us},
                            key=str.lower)
            if not others:
                continue
            surface = ", ".join(logins + [f"web {p}" for p in pages])
            out.append(Suggestion(
                rule_id="CORR-ACCT-001",
                text=f"Usernames enumerated on other hosts ({', '.join(others)}) are worth "
                     f"trying on {h['ip']} ({surface}).",
                why="A username enumerated on one host is often valid across the environment; "
                    "these are the auth surfaces to try it on, even before you have a password.",
                host_id=h["id"],
            ))

    # 9. Un nome che si ripete tra host diversi: una share e un percorso web omonimi.
    #    E' il filo che un umano salta scorrendo un host alla volta. Serve almeno una share
    #    (un deposito di file), cosi' due '/admin' su web diversi non fanno rumore.
    arts = _named_artifacts(findings)
    seen_pairs = set()
    for i, (hid_a, kind_a, raw_a) in enumerate(arts):
        for hid_b, kind_b, raw_b in arts[i + 1:]:
            if hid_a == hid_b or (kind_a != "share" and kind_b != "share"):
                continue
            if not _echo(raw_a, raw_b):
                continue
            key = (tuple(sorted((_norm(raw_a), _norm(raw_b)))), tuple(sorted((hid_a, hid_b))))
            if key in seen_pairs:
                continue
            seen_pairs.add(key)
            out.append(Suggestion(
                rule_id="CORR-NAME-001",
                text=f"A name echoes across hosts: {kind_a} '{raw_a}' on "
                     f"{ip_by_id.get(hid_a, '?')} and {kind_b} '{raw_b}' on "
                     f"{ip_by_id.get(hid_b, '?')}. Check whether one holds files or clues for "
                     f"the other.",
                why="A store of files on one host with the same name as a path or share on "
                    "another is often the same data from two sides: a backup feeding a web app, "
                    "for instance.",
                host_id=None,
            ))

    return out
