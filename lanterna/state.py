"""Lo stato dell'ingaggio: un database SQLite locale.

E' l'unica fonte di verita'. I parser scrivono qui, il motore a regole e il
report leggono da qui. E' anche l'unico modulo che conosce SQL: tutto il resto
lavora con gli oggetti di ``models.py``.
"""

from __future__ import annotations

import os
import sqlite3
import stat
from datetime import datetime, timezone
from typing import List, Optional

from .models import Credential, Finding, Host, Service, Suggestion

SCHEMA = """
CREATE TABLE IF NOT EXISTS imports (
  id          INTEGER PRIMARY KEY,
  tool        TEXT NOT NULL,
  source      TEXT,
  sha256      TEXT,          -- hash del file grezzo, per l'audit trail
  raw_path    TEXT,          -- copia immutabile del grezzo (raw/<sha>.<ext>)
  imported_at TEXT NOT NULL
);
-- perimetro autorizzato: reti consentite o escluse. Se vuoto, nessun controllo.
CREATE TABLE IF NOT EXISTS scope (
  id   INTEGER PRIMARY KEY,
  kind TEXT NOT NULL DEFAULT 'allow',   -- allow | deny
  cidr TEXT NOT NULL,
  note TEXT,
  UNIQUE(kind, cidr)
);
-- journal: cosa ha lanciato l'operatore, con hash e ora (traccia verificabile).
CREATE TABLE IF NOT EXISTS journal (
  id          INTEGER PRIMARY KEY,
  command     TEXT NOT NULL,
  host_ip     TEXT,
  purpose     TEXT,
  tool        TEXT,
  exit_code   INTEGER,
  stdout_path TEXT,
  stderr_path TEXT,
  sha256      TEXT,
  ran_at      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hosts (
  id       INTEGER PRIMARY KEY,
  ip       TEXT NOT NULL UNIQUE,
  hostname TEXT,
  os       TEXT,
  notes    TEXT,
  access   TEXT DEFAULT 'none'   -- none | foothold | root  (quanto "in mano" e' l'host)
);
-- sottoreti interne viste da un host che controlli: il segnale per il pivoting
CREATE TABLE IF NOT EXISTS host_networks (
  id      INTEGER PRIMARY KEY,
  host_id INTEGER NOT NULL REFERENCES hosts(id),
  cidr    TEXT NOT NULL,
  note    TEXT,
  UNIQUE(host_id, cidr)
);
CREATE TABLE IF NOT EXISTS services (
  id       INTEGER PRIMARY KEY,
  host_id  INTEGER NOT NULL REFERENCES hosts(id),
  port     INTEGER NOT NULL,
  proto    TEXT NOT NULL DEFAULT 'tcp',
  name     TEXT,
  product  TEXT,
  version  TEXT,
  state    TEXT DEFAULT 'open',
  banner   TEXT,
  UNIQUE(host_id, port, proto)
);
CREATE TABLE IF NOT EXISTS findings (
  id          INTEGER PRIMARY KEY,
  host_id     INTEGER REFERENCES hosts(id),
  service_id  INTEGER REFERENCES services(id),
  severity    TEXT NOT NULL,
  title       TEXT NOT NULL,
  description TEXT,
  evidence    TEXT,
  source      TEXT,
  status      TEXT DEFAULT 'open',
  confidence  TEXT DEFAULT 'unknown',   -- unknown | possible | verified | not_affected
  created_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS credentials (
  id         INTEGER PRIMARY KEY,
  host_id    INTEGER REFERENCES hosts(id),
  username   TEXT,
  secret     TEXT,
  kind       TEXT,
  source     TEXT,
  note       TEXT
);
CREATE TABLE IF NOT EXISTS suggestions (
  id          INTEGER PRIMARY KEY,
  host_id     INTEGER REFERENCES hosts(id),
  service_id  INTEGER REFERENCES services(id),
  rule_id     TEXT NOT NULL,
  text        TEXT NOT NULL,
  why         TEXT NOT NULL,
  origin      TEXT NOT NULL DEFAULT 'rule',
  status      TEXT DEFAULT 'new',
  created_at  TEXT NOT NULL
);
-- SQLite considera due NULL distinti in un vincolo UNIQUE, cosi' service_id o
-- host_id nulli romperebbero la deduplica: uso COALESCE in un indice unico.
CREATE UNIQUE INDEX IF NOT EXISTS ux_findings
  ON findings(COALESCE(host_id, -1), title);
CREATE UNIQUE INDEX IF NOT EXISTS ux_suggestions
  ON suggestions(rule_id, COALESCE(service_id, -1), COALESCE(host_id, -1), text);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _make_private(path: str) -> None:
    """Il DB contiene credenziali in chiaro: lo legge solo il proprietario (0600), con
    qualunque umask. Un DB vecchio con permessi larghi viene stretto; se non e' tuo e non si
    puo', l'errore arriva all'operatore invece di proseguire. I file -journal, -wal e -shm
    prendono i permessi del DB: ci pensa SQLite."""
    if os.name != "posix" or path == ":memory:":
        return
    try:
        os.close(os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600))
    except FileExistsError:
        if stat.S_IMODE(os.stat(path).st_mode) & 0o077:
            os.chmod(path, 0o600)


class State:
    """Involucro sottile attorno a una connessione SQLite."""

    def __init__(self, path: str = "engagement.db"):
        self.path = path
        _make_private(path)
        # same_thread spento non serve: restiamo in un solo thread, ma esplicito
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(SCHEMA)
        self._migrate()
        self.conn.commit()

    def _migrate(self) -> None:
        # database creato da una versione precedente: aggiungo le colonne mancanti
        cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(hosts)")}
        if "access" not in cols:
            self.conn.execute("ALTER TABLE hosts ADD COLUMN access TEXT DEFAULT 'none'")
        icols = {r["name"] for r in self.conn.execute("PRAGMA table_info(imports)")}
        if "sha256" not in icols:
            self.conn.execute("ALTER TABLE imports ADD COLUMN sha256 TEXT")
        if "raw_path" not in icols:
            self.conn.execute("ALTER TABLE imports ADD COLUMN raw_path TEXT")
        fcols = {r["name"] for r in self.conn.execute("PRAGMA table_info(findings)")}
        if "confidence" not in fcols:
            self.conn.execute("ALTER TABLE findings ADD COLUMN confidence TEXT DEFAULT 'unknown'")

    def close(self) -> None:
        self.conn.close()

    # --- scrittura ---------------------------------------------------------

    def record_import(self, tool: str, source: Optional[str],
                      sha256: Optional[str] = None, raw_path: Optional[str] = None) -> None:
        self.conn.execute(
            "INSERT INTO imports(tool, source, sha256, raw_path, imported_at) "
            "VALUES(?,?,?,?,?)",
            (tool, source, sha256, raw_path, _now()),
        )
        self.conn.commit()

    def upsert_host(self, host: Host) -> int:
        # COALESCE: un secondo import non cancella cio' che un altro ha trovato
        self.conn.execute(
            """INSERT INTO hosts(ip, hostname, os, notes) VALUES(?,?,?,?)
               ON CONFLICT(ip) DO UPDATE SET
                 hostname = COALESCE(excluded.hostname, hosts.hostname),
                 os       = COALESCE(excluded.os, hosts.os),
                 notes    = COALESCE(excluded.notes, hosts.notes)""",
            (host.ip, host.hostname, host.os, host.notes),
        )
        self.conn.commit()
        row = self.conn.execute("SELECT id FROM hosts WHERE ip=?", (host.ip,)).fetchone()
        return int(row["id"])

    def upsert_service(self, host_id: int, service: Service) -> int:
        self.conn.execute(
            """INSERT INTO services(host_id, port, proto, name, product, version, state, banner)
               VALUES(?,?,?,?,?,?,?,?)
               ON CONFLICT(host_id, port, proto) DO UPDATE SET
                 name    = COALESCE(excluded.name, services.name),
                 product = COALESCE(excluded.product, services.product),
                 version = COALESCE(excluded.version, services.version),
                 state   = COALESCE(excluded.state, services.state),
                 banner  = COALESCE(excluded.banner, services.banner)""",
            (host_id, service.port, service.proto, service.name, service.product,
             service.version, service.state, service.banner),
        )
        self.conn.commit()
        row = self.conn.execute(
            "SELECT id FROM services WHERE host_id=? AND port=? AND proto=?",
            (host_id, service.port, service.proto),
        ).fetchone()
        return int(row["id"])

    def add_finding(self, finding: Finding, host_id: Optional[int] = None,
                    service_id: Optional[int] = None) -> None:
        # UNIQUE(host_id, title): un finding ripetuto dallo stesso import non si duplica
        self.conn.execute(
            """INSERT INTO findings(host_id, service_id, severity, title, description,
                                    evidence, source, status, confidence, created_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT DO NOTHING""",
            (host_id, service_id, finding.severity, finding.title, finding.description,
             finding.evidence, finding.source, finding.status,
             getattr(finding, "confidence", "unknown"), _now()),
        )
        self.conn.commit()

    def set_finding_confidence(self, finding_id: int, confidence: str) -> bool:
        """Imposta lo stato di conferma di un finding. True se l'id esiste."""
        cur = self.conn.execute(
            "UPDATE findings SET confidence=? WHERE id=?", (confidence, finding_id),
        )
        self.conn.commit()
        return cur.rowcount > 0

    def findings_with_host(self) -> List[sqlite3.Row]:
        return self.conn.execute(
            "SELECT f.*, h.ip AS host_ip FROM findings f "
            "LEFT JOIN hosts h ON h.id = f.host_id ORDER BY f.id"
        ).fetchall()

    def set_access(self, ip: str, level: str) -> bool:
        """Segna quanto un host e' 'in mano' (none|foothold|root). True se l'host esiste."""
        cur = self.conn.execute("UPDATE hosts SET access=? WHERE ip=?", (level, ip))
        self.conn.commit()
        return cur.rowcount > 0

    def add_network(self, host_id: int, cidr: str, note: Optional[str] = None) -> None:
        self.conn.execute(
            "INSERT INTO host_networks(host_id, cidr, note) VALUES(?,?,?) "
            "ON CONFLICT(host_id, cidr) DO NOTHING",
            (host_id, cidr, note),
        )
        self.conn.commit()

    def networks(self) -> List[sqlite3.Row]:
        return self.conn.execute(
            "SELECT n.*, h.ip AS host_ip FROM host_networks n "
            "JOIN hosts h ON h.id = n.host_id ORDER BY n.host_id"
        ).fetchall()

    def add_scope(self, kind: str, cidr: str, note: Optional[str] = None) -> None:
        self.conn.execute(
            "INSERT INTO scope(kind, cidr, note) VALUES(?,?,?) "
            "ON CONFLICT(kind, cidr) DO NOTHING",
            (kind, cidr, note),
        )
        self.conn.commit()

    def scope(self) -> List[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM scope ORDER BY kind, cidr").fetchall()

    def ip_in_scope(self, ip: str) -> Optional[bool]:
        """True/False se c'e' uno scope definito, None se non c'e' (nessun controllo).
        Un 'deny' vince su un 'allow'; con soli allow, tutto cio' che non e' consentito
        e' fuori; con soli deny, tutto cio' che non e' negato e' dentro. Un valore che
        non e' un IP (es. un hostname) non viene giudicato: None."""
        import ipaddress
        rows = self.scope()
        if not rows:
            return None
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None

        def _in(kind: str) -> bool:
            for r in rows:
                if r["kind"] != kind:
                    continue
                try:
                    if addr in ipaddress.ip_network(r["cidr"], strict=False):
                        return True
                except ValueError:
                    continue
            return False

        if _in("deny"):
            return False
        if any(r["kind"] == "allow" for r in rows):
            return _in("allow")
        return True

    def add_journal(self, command: str, host_ip: Optional[str] = None,
                    purpose: Optional[str] = None, tool: Optional[str] = None,
                    exit_code: Optional[int] = None, stdout_path: Optional[str] = None,
                    stderr_path: Optional[str] = None, sha256: Optional[str] = None) -> int:
        cur = self.conn.execute(
            """INSERT INTO journal(command, host_ip, purpose, tool, exit_code,
                                   stdout_path, stderr_path, sha256, ran_at)
               VALUES(?,?,?,?,?,?,?,?,?)""",
            (command, host_ip, purpose, tool, exit_code, stdout_path, stderr_path,
             sha256, _now()),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def journal(self, query: Optional[str] = None, host: Optional[str] = None,
                tool: Optional[str] = None) -> List[sqlite3.Row]:
        sql = "SELECT * FROM journal"
        where, params = [], []
        if query:
            where.append("command LIKE ?")
            params.append(f"%{query}%")
        if host:
            where.append("host_ip = ?")
            params.append(host)
        if tool:
            where.append("tool = ?")
            params.append(tool)
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id"
        return self.conn.execute(sql, params).fetchall()

    def add_credential(self, cred: Credential, host_id: Optional[int] = None) -> None:
        self.conn.execute(
            "INSERT INTO credentials(host_id, username, secret, kind, source, note) "
            "VALUES(?,?,?,?,?,?)",
            (host_id, cred.username, cred.secret, cred.kind, cred.source, cred.note),
        )
        self.conn.commit()

    def add_suggestion(self, s: Suggestion) -> bool:
        """Scrive un suggerimento; torna True se era nuovo, False se gia' presente."""
        cur = self.conn.execute(
            """INSERT INTO suggestions(host_id, service_id, rule_id, text, why, origin,
                                       status, created_at)
               VALUES(?,?,?,?,?,?,?,?)
               ON CONFLICT DO NOTHING""",
            (s.host_id, s.service_id, s.rule_id, s.text, s.why, s.origin, s.status, _now()),
        )
        self.conn.commit()
        return cur.rowcount > 0

    # --- lettura -----------------------------------------------------------

    def hosts(self) -> List[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM hosts ORDER BY ip").fetchall()

    def services(self, host_id: Optional[int] = None) -> List[sqlite3.Row]:
        if host_id is None:
            return self.conn.execute("SELECT * FROM services ORDER BY host_id, port").fetchall()
        return self.conn.execute(
            "SELECT * FROM services WHERE host_id=? ORDER BY port", (host_id,)
        ).fetchall()

    def findings(self, host_id: Optional[int] = None) -> List[sqlite3.Row]:
        if host_id is None:
            return self.conn.execute(
                "SELECT * FROM findings ORDER BY host_id, severity"
            ).fetchall()
        return self.conn.execute(
            "SELECT * FROM findings WHERE host_id=? ORDER BY severity", (host_id,)
        ).fetchall()

    def credentials(self) -> List[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM credentials ORDER BY host_id").fetchall()

    def replace_ai_notes(self, notes: List[Suggestion]) -> None:
        """Le note del modello valgono per lo stato di adesso: le nuove prendono il posto delle
        vecchie, altrimenti a ogni 'suggest' la lista crescerebbe con varianti della stessa frase."""
        self.conn.execute("DELETE FROM suggestions WHERE origin = 'ai'")
        self.conn.commit()
        for note in notes:
            self.add_suggestion(note)

    def suggestions(self, origin: Optional[str] = None) -> List[sqlite3.Row]:
        if origin is None:
            return self.conn.execute(
                "SELECT * FROM suggestions ORDER BY host_id, rule_id"
            ).fetchall()
        return self.conn.execute(
            "SELECT * FROM suggestions WHERE origin=? ORDER BY host_id, rule_id", (origin,)
        ).fetchall()
