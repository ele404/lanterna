"""Anonimizza il testo del report per l'export condivisibile.

Prima versione (0.13): sostituiva solo IP e hostname noti, scritti identici. Lasciava
passare password salvate, utenti, dominio, hostname con maiuscole diverse e IP non
importati come host. Qui si parte da tutto cio' che lo stato conosce, in un passaggio
solo, cosi' una sostituzione non ne rompe un'altra (10.0.0.5 dentro 10.0.0.50).

Nel dubbio maschera: una parola in meno si rilegge, un dato uscito non torna indietro.
Resta un aiuto: nomi di persone o aziende scritti a mano in un finding non li riconosce.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Dict, List

from ..journal import redact_secrets

_MIN = 3  # sotto i tre caratteri una parola e' troppo comune per cercarla nel testo
# account predefiniti: non identificano nessuno e servono a capire il finding
_GENERIC_USERS = {"admin", "administrator", "root", "guest", "anonymous", "krbtgt", "user",
                  "nobody", "www-data", "postgres", "mysql", "ftp", "test"}

_EMAIL = r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"
_IPV4 = r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?(?![\d]|\.\d)"
_IPV6 = r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:/\d{1,3})?(?![\w:])"
_MAC = r"(?<![\w:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![\w:-])"

_DOMAIN_FINDING = re.compile(r"^SMB domain/workgroup: (\S+)$")
_USERS_FINDING = re.compile(r"(Accounts visible via SMB: )(.+?)( \(\+\d+ more\))?\.$")
_SHARES_FINDING = re.compile(r"(Accessible shares: )(.+?)( \(\+\d+ more\))?\.$")


def _word(key: str) -> str:
    return r"(?<![\w-])" + re.escape(key) + r"(?![\w-])"


class Sanitizer:
    def __init__(self, state):
        self.hosts: Dict[str, str] = {}      # ip -> host-N
        self.names: Dict[str, str] = {}      # nome minuscolo -> etichetta
        self.domains: Dict[str, str] = {}    # dominio DNS minuscolo -> domain-N
        hosts = sorted(state.hosts(), key=lambda h: ip_key(h["ip"]))
        findings = state.findings()
        creds = state.credentials()

        for i, h in enumerate(hosts, start=1):
            self.hosts[h["ip"]] = f"host-{i}"

        suffixes: List[str] = []
        for h in hosts:
            name = (h["hostname"] or "").strip().rstrip(".").lower()
            if not name:
                continue
            self.names[name] = self.hosts[h["ip"]]
            short, _, suffix = name.partition(".")
            if len(short) >= _MIN:
                self.names.setdefault(short, self.hosts[h["ip"]])
            if "." in suffix and suffix not in suffixes:   # 'acme.it' -> 'it' non e' un dominio
                suffixes.append(suffix)
        for i, suffix in enumerate(sorted(suffixes), start=1):
            self.domains[suffix] = f"domain-{i}"
            netbios = suffix.split(".")[0]
            if len(netbios) >= _MIN:
                self.names.setdefault(netbios, f"domain-{i}")
        for f in findings:
            m = _DOMAIN_FINDING.match(f["title"] or "")
            if m and m.group(1).lower() not in self.names and m.group(1).upper() != "WORKGROUP":
                n = len(set(self.domains.values())) + 1
                self.names[m.group(1).lower()] = f"domain-{n}"
                self.domains.setdefault(m.group(1).lower(), f"domain-{n}")

        users = {c["username"] for c in creds if c["username"]}
        for f in findings:
            m = _USERS_FINDING.search(f["description"] or "")
            if m:
                users.update(u.strip() for u in m.group(2).split(","))
        n = 0
        for u in sorted(users, key=str.lower):
            if len(u) >= _MIN and u.lower() not in _GENERIC_USERS and u.lower() not in self.names:
                n += 1
                self.names[u.lower()] = f"user-{n}"

        secrets = sorted({c["secret"] for c in creds if c["secret"] and len(c["secret"]) >= _MIN},
                         key=len, reverse=True)
        self._secrets = re.compile("|".join(
            r"(?<!\w)" + re.escape(s) + r"(?!\w)" for s in secrets)) if secrets else None

        parts = []
        if self.domains:
            alt = "|".join(re.escape(d) for d in sorted(self.domains, key=len, reverse=True))
            parts.append(rf"(?P<fqdn>(?<![\w-])(?:[\w-]+\.)*(?:{alt})(?![\w-]))")
        if self.names:
            alt = "|".join(_word(k) for k in sorted(self.names, key=len, reverse=True))
            parts.append(f"(?P<name>{alt})")
        self._head = f"(?P<email>{_EMAIL})|(?P<mac>{_MAC})"
        self._tail = parts
        self._full = re.compile("|".join([self._head, f"(?P<ip>{_IPV4}|{_IPV6})"] + parts), re.I)
        # nella colonna versione '10.0.14393.0' e '2.3.3.4' sono versioni, non indirizzi
        self._no_ip = re.compile("|".join([self._head, r"(?P<ip>(?!))"] + parts), re.I)

    def _replace(self, m) -> str:
        kind, text = m.lastgroup, m.group(0)
        if kind == "email":
            return "[email]"
        if kind == "mac":
            return "[mac]"
        if kind == "ip":
            try:
                ipaddress.ip_interface(text)
            except ValueError:
                return text
            if "/" in text:
                return "[subnet]"
            return self.hosts.get(text, "[ip]")
        low = text.lower()
        if low in self.names:
            return self.names[low]
        if low in self.domains:
            return self.domains[low]
        for d in sorted(self.domains, key=len, reverse=True):
            if low.endswith("." + d):
                return "[host]." + self.domains[d]
        return text

    def text(self, value, versions: bool = False) -> str:
        s = str(value if value is not None else "").replace("\n", " ").strip()
        s = _USERS_FINDING.sub(r"\1(names removed).", s)
        s = _SHARES_FINDING.sub(r"\1(names removed).", s)
        if self._secrets:
            s = self._secrets.sub("***", s)
        s = (self._no_ip if versions else self._full).sub(self._replace, s)
        return redact_secrets(s)


def ip_key(ip: str):
    try:
        a = ipaddress.ip_address(ip)
        return (0, a.version, int(a), "")
    except ValueError:
        return (1, 0, 0, ip)
