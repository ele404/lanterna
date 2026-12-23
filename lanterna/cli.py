"""Interfaccia a riga di comando.

Comandi: import, show, suggest, report. Nessuno di questi tocca un bersaglio:
leggono file o stdin e scrivono il database, i suggerimenti e il report.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
import time
from typing import List, Optional, TextIO

from . import __version__, journal, watch, workspace
from .ingest import get_parser
from .knowledge import correlate, cvekb, engine
from .llm.factory import make_backend
from .models import CONFIDENCE, Credential, Host, ParseResult, Suggestion
from .report import generator
from .state import State


# --- persistenza di un ParseResult ----------------------------------------

def _persist(state: State, result: ParseResult) -> dict:
    counts = {"hosts": 0, "services": 0, "findings": 0, "credentials": 0}
    ip_to_id = {}
    for host, services in result.hosts:
        hid = state.upsert_host(host)
        ip_to_id[host.ip] = hid
        counts["hosts"] += 1
        for svc in services:
            state.upsert_service(hid, svc)
            counts["services"] += 1
    for f in result.findings:
        hid = ip_to_id.get(f.host_ip)
        if hid is None and f.host_ip:
            hid = state.upsert_host(Host(ip=f.host_ip))
            ip_to_id[f.host_ip] = hid
        state.add_finding(f, host_id=hid)
        counts["findings"] += 1
    for c in result.credentials:
        hid = ip_to_id.get(c.host_ip) if c.host_ip else None
        state.add_credential(c, host_id=hid)
        counts["credentials"] += 1
    return counts


def _hosts_with_services(state: State) -> List[tuple]:
    out = []
    for h in state.hosts():
        hd = dict(h)
        svcs = [dict(s) for s in state.services(h["id"])]
        out.append((hd, svcs))
    return out


def _persist_rule_suggestions(state: State, hosts: List[tuple],
                              rules_dir: Optional[str]) -> list:
    """Esegue regole per-servizio e correlazioni sull'intero stato, scrive i
    suggerimenti e restituisce solo quelli NUOVI. Usato da 'suggest' e da 'watch'
    (un punto solo, cosi' non divergono)."""
    rules = engine.load_rules(rules_dir)
    svc_by_host = {h["id"]: svcs for h, svcs in hosts}
    creds = [dict(c) for c in state.credentials()]
    nets = [dict(n) for n in state.networks()]
    finds = [dict(f) for f in state.findings()]
    corr = correlate.run([h for h, _ in hosts], svc_by_host, creds, nets, finds)
    # KB CVE locale: riferimenti da verificare in base a prodotto+versione dei servizi
    cve = cvekb.match(hosts)
    # una regola che vale per l'host puo' scattare su piu' porte con lo STESSO testo
    # (es. AD su 88 e 389): la si tiene una volta sola, per host e per testo
    seen = set()
    new = []
    for s in list(engine.run(rules, hosts)) + corr + cve:
        key = (s.rule_id, s.host_id, s.text)
        if key in seen:
            continue
        seen.add(key)
        if state.add_suggestion(s):
            new.append(s)
    return new


def _load_llm_config(config_path: Optional[str], err: TextIO) -> dict:
    """Legge [llm] dal TOML: backend e, per ollama, model/endpoint. Senza config,
    o in caso di problemi, torna backend 'none' (il tool funziona lo stesso, R2)."""
    cfg = {"backend": "none"}
    if not config_path:
        return cfg
    try:
        import tomllib  # Python 3.11+
    except ModuleNotFoundError:
        print("lanterna: TOML config needs Python 3.11+, LLM backend = none", file=err)
        return cfg
    try:
        with open(config_path, "rb") as fh:
            data = tomllib.load(fh)
        llm = data.get("llm", {}) if isinstance(data.get("llm"), dict) else {}
        cfg["backend"] = str(llm.get("backend", "none"))
        for key in ("model", "endpoint", "timeout"):
            if llm.get(key) is not None:
                cfg[key] = str(llm[key])
    except (OSError, ValueError) as exc:
        print(f"lanterna: config not readable ({exc}), LLM backend = none", file=err)
        return {"backend": "none"}
    return cfg


# --- comandi ---------------------------------------------------------------

def _store_raw(db_path: str, tool: str, source: Optional[str],
               data: bytes) -> tuple:
    """Salva una copia immutabile del grezzo in raw/<sha>.<ext> accanto al DB e
    restituisce (sha256, raw_path). La copia esiste per l'audit trail (R: traccia
    verificabile); se esiste gia' un file con lo stesso hash non lo riscrive."""
    sha = hashlib.sha256(data).hexdigest()
    db_dir = os.path.dirname(os.path.abspath(db_path))
    raw_dir = os.path.join(db_dir, "raw")
    os.makedirs(raw_dir, exist_ok=True)
    ext = (os.path.splitext(source)[1] if source and source != "stdin" else "") or f".{tool}"
    raw_path = os.path.join(raw_dir, sha + ext)
    if not os.path.exists(raw_path):
        with open(raw_path, "wb") as fh:
            fh.write(data)
    return sha, raw_path


def _cmd_import(args, out: TextIO, err: TextIO) -> int:
    parse = get_parser(args.tool)
    if args.stdin:
        data = sys.stdin.buffer.read() if hasattr(sys.stdin, "buffer") else sys.stdin.read().encode()
        raw = data.decode("utf-8", "replace")
        source = "stdin"
    else:
        if not args.file:
            print("error: provide a file or --stdin", file=err)
            return 2
        with open(args.file, "rb") as fh:
            data = fh.read()
        raw = data.decode("utf-8", "replace")
        source = args.file
    result = parse(raw)
    state = State(args.db)
    counts = _persist(state, result)
    sha, raw_path = _store_raw(args.db, args.tool, source, data)
    state.record_import(args.tool, source, sha256=sha, raw_path=raw_path)
    # controllo scope: avviso (non blocco) per gli host fuori dal perimetro autorizzato
    out_of_scope = [host.ip for host, _ in result.hosts if state.ip_in_scope(host.ip) is False]
    state.close()
    for w in result.warnings:
        print(f"  warning: {w}", file=err)
    for ip in out_of_scope:
        print(f"  SCOPE WARNING: {ip} is outside the authorized scope", file=err)
    print(f"Imported ({args.tool}): "
          f"{counts['hosts']} hosts, {counts['services']} services, "
          f"{counts['findings']} findings.", file=out)
    print(f"  raw copy: raw/{sha[:12]}… (full SHA-256 in the DB)", file=err)
    return 0


def _cmd_scope(args, out: TextIO, err: TextIO) -> int:
    state = State(args.db)
    if args.action == "add":
        if not args.cidr:
            print("error: 'scope add' needs a CIDR (e.g. 10.10.10.0/24)", file=err)
            state.close()
            return 2
        kind = "deny" if args.deny else "allow"
        state.add_scope(kind, args.cidr, args.note)
        print(f"Scope {kind}: {args.cidr}", file=out)
    else:  # list
        rows = state.scope()
        if not rows:
            print("No scope defined: every imported host is accepted.", file=out)
        for r in rows:
            line = f"  [{r['kind']}] {r['cidr']}"
            if r["note"]:
                line += f"  ({r['note']})"
            print(line, file=out)
    state.close()
    return 0


def _cmd_export(args, out: TextIO, err: TextIO) -> int:
    import csv
    state = State(args.db)
    rows = []
    for h in state.hosts():
        svcs = state.services(h["id"])
        if not svcs:
            rows.append((h["ip"], h["hostname"] or "", h["os"] or "", "", "", "", ""))
            continue
        for s in svcs:
            rows.append((h["ip"], h["hostname"] or "", h["os"] or "",
                         s["port"], s["proto"], s["name"] or "", s["version"] or ""))
    state.close()
    with open(args.output, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["ip", "hostname", "os", "port", "proto", "service", "version"])
        w.writerows(rows)
    print(f"CSV inventory ({len(rows)} rows) written to {args.output}", file=out)
    return 0


def _cmd_show(args, out: TextIO, err: TextIO) -> int:
    state = State(args.db)
    hosts = state.hosts()
    if not hosts:
        print("No hosts in the state. Import something with 'lanterna import'.", file=out)
        state.close()
        return 0
    for h in hosts:
        label = h["ip"] + (f" ({h['hostname']})" if h["hostname"] else "")
        if h["os"]:
            label += f" — {h['os']}"
        print(label, file=out)
        for s in state.services(h["id"]):
            extra = " ".join(x for x in (s["name"], s["version"]) if x)
            print(f"    {s['port']}/{s['proto']:<3} {s['state']:<12} {extra}", file=out)
        for f in state.findings(h["id"]):
            print(f"    [{f['severity']}] {f['title']}", file=out)
    state.close()
    return 0


def _oneline_rank(rule_id: str) -> int:
    # per l'hook: prima le correlazioni (i legami "sovra-umani"), poi Metasploit, poi il resto
    if rule_id.startswith("CORR"):
        return 0
    if rule_id.startswith("MSF"):
        return 1
    return 2


def _cmd_suggest(args, out: TextIO, err: TextIO) -> int:
    state = State(args.db)
    oneline = getattr(args, "oneline", False)
    hosts = _hosts_with_services(state)
    if not hosts:
        if not oneline:  # l'hook resta silenzioso quando non c'e' nulla
            print("No hosts: import something first.", file=out)
        state.close()
        return 0
    new_list = _persist_rule_suggestions(state, hosts, args.rules)
    new = len(new_list)

    if oneline:
        # modalita' hook: solo i NUOVI suggerimenti deterministici (niente LLM),
        # una riga sola col piu' rilevante; niente output se non c'e' nulla di nuovo.
        if new_list:
            top = sorted(new_list, key=lambda s: _oneline_rank(s.rule_id))[0]
            text = top.text if len(top.text) <= 100 else top.text[:97] + "..."
            print(f"lanterna: [{top.rule_id}] {text}", file=out)
        state.close()
        return 0

    exam = getattr(args, "exam", False)
    if exam:
        # modalita' esame: l'assistente LLM e' disattivato a prescindere dalla config.
        # Non dichiaro nulla "approvato": e' l'operatore a verificare le regole correnti.
        print("== EXAM MODE ==", file=out)
        print("  LLM assistant disabled. No feature here is 'exam-approved': ALWAYS "
              "check your exam's current official rules before using it.", file=out)
        notes = []
    else:
        # strato LLM opzionale: aggiunge note, non sostituisce nulla
        llm_cfg = _load_llm_config(args.config, err)
        backend = make_backend(llm_cfg.pop("backend"), **llm_cfg)
        context = {
            "hosts": [
                {"ip": h["ip"], "hostname": h.get("hostname"), "os": h.get("os"), "access": h.get("access"),
                 "services": [{k: s[k] for k in ("port", "name", "product", "version")}
                              for s in svcs]}
                for h, svcs in hosts
            ],
            "findings": [{"severity": f["severity"], "title": f["title"], "detail": f["description"]}
                         for f in state.findings()],
            # cio' che le regole hanno gia' detto: il modello deve aggiungere, non ripetere
            "suggested": [s["text"] for s in state.suggestions(origin="rule")],
        }
        try:
            notes = backend.enrich(context)
            if getattr(backend, "error", ""):
                print(f"lanterna: no AI notes: {backend.error}", file=err)
        except Exception as exc:  # un backend non deve mai fermare il tool (R2)
            print(f"lanterna: LLM backend error ({exc}), ignored", file=err)
            notes = []
    # le note AI valgono per QUESTA run: col modello spento, in modalita' esame o se non ha
    # aggiunto nulla, la sezione sparisce invece di mostrare i resti di una run precedente
    state.replace_ai_notes([Suggestion(rule_id="AI", text=n.text, why=n.why, origin="ai") for n in notes])

    # stampa: prima i passi per-servizio raggruppati per host, poi il chaining
    rows = state.suggestions()

    def _bucket(r):
        return "corr" if r["rule_id"].startswith("CORR") else \
               "msf" if r["rule_id"].startswith("MSF") else \
               "cve" if r["rule_id"].startswith("CVE-") else "svc"

    for h in hosts:
        hid = h[0]["id"]
        hsugg = [r for r in rows if r["host_id"] == hid and _bucket(r) == "svc"]
        if not hsugg:
            continue
        print(f"\n== {h[0]['ip']} ==", file=out)
        for r in hsugg:
            tag = "AI (verify)" if r["origin"] == "ai" else r["rule_id"]
            print(f"  [{tag}] {r['text']}", file=out)
            print(f"        why: {r['why']}", file=out)

    msf = [r for r in rows if _bucket(r) == "msf"]
    if msf:
        print("\n== Metasploit (what to search, to verify) ==", file=out)
        for r in msf:
            print(f"  [{r['rule_id']}] {r['text']}", file=out)
            print(f"        why: {r['why']}", file=out)

    cve = [r for r in rows if _bucket(r) == "cve"]
    if cve:
        print("\n== Known CVE references (verify, do not assume) ==", file=out)
        for r in cve:
            print(f"  [{r['rule_id']}] {r['text']}", file=out)
            print(f"        why: {r['why']}", file=out)

    chaining = [r for r in rows if r["rule_id"].startswith("CORR")]
    if chaining:
        print("\n== Chaining (easy-to-forget moves) ==", file=out)
        for r in chaining:
            print(f"  [{r['rule_id']}] {r['text']}", file=out)
            print(f"        why: {r['why']}", file=out)

    ai = [r for r in rows if r["origin"] == "ai" and r["host_id"] is None]
    if ai:
        print("\n== AI (verify) ==", file=out)
        for r in ai:
            print(f"  {r['text']}", file=out)
            print(f"        why: {r['why']}", file=out)
    print(f"\n{new} new suggestions.", file=out)
    state.close()
    return 0


def _cmd_own(args, out: TextIO, err: TextIO) -> int:
    level = "root" if args.root else "foothold"
    state = State(args.db)
    if not state.set_access(args.ip, level):
        state.upsert_host(Host(ip=args.ip))
        state.set_access(args.ip, level)
    state.close()
    print(f"{args.ip}: accesso = {level}", file=out)
    return 0


def _cmd_cred(args, out: TextIO, err: TextIO) -> int:
    if not args.user and not args.secret:
        print("error: at least --user or --secret is required", file=err)
        return 2
    state = State(args.db)
    hid = None
    if args.host:
        hid = state.upsert_host(Host(ip=args.host))
    state.add_credential(
        Credential(username=args.user, secret=args.secret, kind=args.kind, note=args.note),
        host_id=hid,
    )
    state.close()
    print("Credenziale registrata.", file=out)
    return 0


def _cmd_net(args, out: TextIO, err: TextIO) -> int:
    state = State(args.db)
    hid = state.upsert_host(Host(ip=args.ip))
    # se vedi la sottorete interna di un host, sei su quell'host: almeno foothold
    row = next((h for h in state.hosts() if h["ip"] == args.ip), None)
    if row is not None and row["access"] == "none":
        state.set_access(args.ip, "foothold")
    state.add_network(hid, args.cidr, args.note)
    state.close()
    print(f"Sottorete {args.cidr} registrata su {args.ip}.", file=out)
    return 0


def _cmd_report(args, out: TextIO, err: TextIO) -> int:
    state = State(args.db)
    text = generator.generate(state, sanitize=getattr(args, "sanitized", False))
    state.close()
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(text)
    kind = "Sanitized report" if getattr(args, "sanitized", False) else "Report"
    print(f"{kind} written to {args.output}", file=out)
    return 0


def _cmd_workspace(args, out: TextIO, err: TextIO) -> int:
    action = args.action
    needs_name = action in ("create", "use", "purge")
    if needs_name and not args.name:
        print(f"error: 'workspace {action}' needs a name", file=err)
        return 2
    if action == "create":
        workspace.create(args.name)
        print(f"Workspace '{args.name}' created and selected.", file=out)
        print(f"  data: {workspace.ws_dir(args.name)}", file=err)
    elif action == "list":
        cur = workspace.get_current()
        names = workspace.list_names()
        if not names:
            print("No workspaces yet. Create one with 'lanterna workspace create <name>'.",
                  file=out)
        for n in names:
            print(f"  {'*' if n == cur else ' '} {n}", file=out)
    elif action == "use":
        if not workspace.exists(args.name):
            print(f"error: workspace '{args.name}' does not exist", file=err)
            return 2
        workspace.set_current(args.name)
        print(f"Now using workspace '{args.name}'.", file=out)
    elif action == "purge":
        if not args.yes:
            print(f"error: refusing to purge '{args.name}' without --yes "
                  f"(this deletes its DB, raw files and reports)", file=err)
            return 2
        workspace.purge(args.name)
        print(f"Workspace '{args.name}' purged.", file=out)
    return 0


def _resolve_db(args) -> str:
    """Il DB da usare: --db esplicito, altrimenti il workspace corrente, altrimenti
    engagement.db nella cartella corrente (comportamento dell'MVP)."""
    if getattr(args, "db", None):
        return args.db
    cur = workspace.get_current()
    return str(workspace.ws_db(cur)) if cur else "engagement.db"


# --- journal (P3) ----------------------------------------------------------

def _journal_dir(db_path: str) -> str:
    db_dir = os.path.dirname(os.path.abspath(db_path))
    jdir = os.path.join(db_dir, "raw", "journal")
    os.makedirs(jdir, exist_ok=True)
    return jdir


def _auto_import(state: State, tool: str, text: str, source: str, sha: str,
                 raw_path: Optional[str], out: TextIO, err: TextIO) -> None:
    """Se l'output e' di un tool noto, lo importa nello stato (stesso percorso di
    'import', avvisi di scope inclusi)."""
    result = get_parser(tool)(text)
    counts = _persist(state, result)
    state.record_import(tool, source, sha256=sha, raw_path=raw_path)
    oos = [h.ip for h, _ in result.hosts if state.ip_in_scope(h.ip) is False]
    for w in result.warnings:
        print(f"  warning: {w}", file=err)
    for ip in oos:
        print(f"  SCOPE WARNING: {ip} is outside the authorized scope", file=err)
    print(f"  imported ({tool}): {counts['hosts']} hosts, {counts['services']} services, "
          f"{counts['findings']} findings -> run 'lanterna suggest'", file=out)


def _cmd_run(args, out: TextIO, err: TextIO) -> int:
    # R5: eseguiamo il comando DELL'OPERATORE e lo registriamo; non scegliamo noi
    # nulla e non originiamo attacchi.
    stdout, stderr, code = journal.run_and_capture(args.command, timeout=args.timeout,
                                                   umask=args.operator_umask)
    sha = journal.sha256_text(stdout)
    jdir = _journal_dir(args.db)
    op = os.path.join(jdir, sha + ".out")
    with open(op, "w", encoding="utf-8") as fh:
        fh.write(stdout)
    ep = None
    if stderr.strip():
        ep = os.path.join(jdir, sha + ".err")
        with open(ep, "w", encoding="utf-8") as fh:
            fh.write(stderr)
    state = State(args.db)
    state.add_journal(command=args.command, host_ip=args.host, purpose=args.purpose,
                      tool=args.tool, exit_code=code, stdout_path=op, stderr_path=ep,
                      sha256=sha)
    print(f"[exit {code}] {args.command}", file=out)
    print(f"  captured: raw/journal/{sha[:12]}… (exit {code})", file=err)
    if args.tool:
        _auto_import(state, args.tool, stdout, f"journal:{args.command}", sha, op, out, err)
    state.close()
    return 0


def _log_from_hook(args, out: TextIO, err: TextIO) -> int:
    """Una riga digitata nella shell: la registra gia' redatta e stampa al massimo un
    suggerimento. Senza workspace corrente non fa nulla, altrimenti l'hook lascerebbe
    un engagement.db in ogni cartella in cui apri un terminale."""
    if not workspace.get_current() or args.command.split()[:1] in ([], ["lanterna"]):
        return 0
    state = State(args.db)
    state.add_journal(command=journal.redact_secrets(args.command), host_ip=None,
                      purpose=None, tool=None, exit_code=args.exit_code,
                      stdout_path=None, sha256=journal.sha256_text(""))
    state.close()
    args.oneline = True
    return _cmd_suggest(args, out, err)


def _cmd_log(args, out: TextIO, err: TextIO) -> int:
    if args.hook:
        return _log_from_hook(args, out, err)
    if args.stdin:
        text = sys.stdin.read()
    elif args.output_file:
        with open(args.output_file, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    else:
        text = ""
    sha = journal.sha256_text(text)
    op = None
    if text:
        jdir = _journal_dir(args.db)
        op = os.path.join(jdir, sha + ".out")
        with open(op, "w", encoding="utf-8") as fh:
            fh.write(text)
    state = State(args.db)
    state.add_journal(command=args.command, host_ip=args.host, purpose=args.purpose,
                      tool=args.tool, exit_code=args.exit_code, stdout_path=op, sha256=sha)
    print(f"Recorded: {args.command}", file=out)
    if args.tool and text:
        _auto_import(state, args.tool, text, f"log:{args.command}", sha, op, out, err)
    state.close()
    return 0


def _watch_tick(state: State, dirpath: str, seen: dict, default_tool: Optional[str],
                rules_dir: Optional[str], out: TextIO, err: TextIO) -> tuple:
    """Un giro di watch: importa i file nuovi/cambiati e stampa i suggerimenti nuovi.
    Fattorizzato fuori dal loop cosi' e' testabile senza processi infiniti."""
    changed = watch.scan_new(dirpath, seen)
    n_files = 0
    for path, content in changed:
        tool = default_tool or watch.detect_tool(path, content)
        if not tool:
            continue  # non riconosciuto: il watch non indovina
        result = get_parser(tool)(content)
        _persist(state, result)
        state.record_import(tool, f"watch:{os.path.basename(path)}",
                            sha256=journal.sha256_text(content), raw_path=path)
        n_files += 1
        print(f"  + {os.path.basename(path)} ({tool}): {len(result.hosts)} hosts", file=out)
        for w in result.warnings:
            print(f"    warning: {w}", file=err)
    new = []
    if n_files:
        new = _persist_rule_suggestions(state, _hosts_with_services(state), rules_dir)
        for s in new:
            print(f"    -> [{s.rule_id}] {s.text}", file=out)
    return n_files, len(new)


def _cmd_watch(args, out: TextIO, err: TextIO) -> int:
    if not os.path.isdir(args.dir):
        print(f"error: not a directory: {args.dir}", file=err)
        return 2
    default_tool = None if args.tool in (None, "auto") else args.tool
    state = State(args.db)
    seen: dict = {}
    print(f"Watching {args.dir} for new tool output (Ctrl+C to stop)…", file=out)
    try:
        while True:
            _watch_tick(state, args.dir, seen, default_tool, args.rules, out, err)
            if hasattr(out, "flush"):
                out.flush()
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped.", file=out)
    finally:
        state.close()
    return 0


def _cmd_finding(args, out: TextIO, err: TextIO) -> int:
    state = State(args.db)
    if args.action == "list":
        rows = state.findings_with_host()
        if not rows:
            print("No findings.", file=out)
        for r in rows:
            host = f"  host={r['host_ip']}" if r["host_ip"] else ""
            print(f"  #{r['id']} [{r['severity']}] ({r['confidence']}) {r['title']}{host}",
                  file=out)
    else:  # set
        if args.id is None or not args.value:
            print("error: 'finding set' needs an id and a confidence "
                  f"({'|'.join(CONFIDENCE)})", file=err)
            state.close()
            return 2
        if not state.set_finding_confidence(args.id, args.value):
            print(f"error: no finding with id {args.id}", file=err)
            state.close()
            return 2
        print(f"Finding #{args.id} confidence = {args.value}", file=out)
    state.close()
    return 0


def _cmd_journal(args, out: TextIO, err: TextIO) -> int:
    state = State(args.db)
    rows = state.journal(query=args.query, host=args.host, tool=args.tool)
    state.close()
    if not rows:
        print("Journal empty.", file=out)
        return 0
    for r in rows:
        cmd = journal.redact_secrets(r["command"]) if args.redact else r["command"]
        line = f"  #{r['id']} [{r['ran_at']}] (exit {r['exit_code']}) {cmd}"
        if r["host_ip"]:
            line += f"  host={r['host_ip']}"
        if r["tool"]:
            line += f"  tool={r['tool']}"
        print(line, file=out)
    return 0


_HOOK_HEAD = r"""# lanterna shell hook ({sh}). Enable with:  eval "$(lanterna hook {sh})"
# Records the commands YOU type in the current workspace journal and prints the most
# relevant NEW suggestion, if any. It NEVER executes anything itself. Common password
# arguments are masked before saving, but not every form is recognised: with
# HISTCONTROL=ignorespace (bash) or HIST_IGNORE_SPACE (zsh), start a command with a
# space to keep it out. With no current workspace it does nothing.
"""

# zsh passa a preexec la riga digitata; la registro in precmd, quando c'e' l'esito
_HOOK_ZSH = _HOOK_HEAD.replace("{sh}", "zsh") + r"""autoload -Uz add-zsh-hook
_lanterna_cmd=""
_lanterna_preexec() {
  _lanterna_cmd="$1"
  [[ -o hist_ignore_space && "$1" == " "* ]] && _lanterna_cmd=""
}
_lanterna_precmd() {
  local ec=$?
  [[ -n "$_lanterna_cmd" ]] && command lanterna log --hook --exit "$ec" --command "$_lanterna_cmd" 2>/dev/null
  _lanterna_cmd=""
}
add-zsh-hook preexec _lanterna_preexec
add-zsh-hook precmd _lanterna_precmd
"""

# bash non ha preexec, e il trap DEBUG vede anche i comandi del prompt (la prima versione
# registrava solo se stessa). La cronologia invece ha la riga intera, pipe comprese.
_HOOK_BASH = _HOOK_HEAD.replace("{sh}", "bash") + r"""_lanterna_last=""
_lanterna_prompt() {
  local ec=$? line num
  line="$(HISTTIMEFORMAT= builtin history 1)"
  read -r num line <<< "$line"
  # al primo prompt c'e' l'ultimo comando della sessione precedente: non e' da registrare
  if [ -n "$_lanterna_last" ] && [ "$num" != "$_lanterna_last" ] && [ -n "$line" ]; then
    command lanterna log --hook --exit "$ec" --command "$line" 2>/dev/null
  fi
  _lanterna_last="${num:-0}"
  return "$ec"
}
case "${PROMPT_COMMAND:-}" in
  *_lanterna_prompt*) ;;
  *) PROMPT_COMMAND="_lanterna_prompt${PROMPT_COMMAND:+;$PROMPT_COMMAND}" ;;
esac
"""


def _cmd_hook(args, out: TextIO, err: TextIO) -> int:
    print(_HOOK_ZSH if args.shell == "zsh" else _HOOK_BASH, file=out)
    return 0


# --- parser degli argomenti ------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="lanterna",
        description="Offline assistant for authorized pentests: import, suggest, draft.",
    )
    p.add_argument("--version", action="version", version=f"lanterna {__version__}")
    p.add_argument("--db", default=None,
                   help="database path (default: the current workspace, else ./engagement.db)")
    p.add_argument("--config", default=None, help="TOML config file (optional)")
    p.add_argument("--rules", default=None, help="rules folder (default: the bundled ones)")
    p.add_argument("--exam", action="store_true",
                   help="exam mode: disable the LLM assistant and remind you to check the rules")
    sub = p.add_subparsers(dest="command", required=True)

    pi = sub.add_parser("import", help="import a tool's output into the state")
    pi.add_argument("file", nargs="?", help="file to import (or use --stdin)")
    pi.add_argument("--tool", required=True,
                    choices=["nmap", "ffuf", "feroxbuster", "nuclei", "enum4linux", "paste"])
    pi.add_argument("--stdin", action="store_true", help="read from stdin instead of a file")
    pi.set_defaults(func=_cmd_import)

    ps = sub.add_parser("show", help="show the current state")
    ps.set_defaults(func=_cmd_show)

    pg = sub.add_parser("suggest", help="suggest next steps from the state")
    pg.add_argument("--oneline", action="store_true",
                    help="print only the single most relevant NEW suggestion on one line "
                         "(deterministic, no LLM); used by the shell hook")
    pg.set_defaults(func=_cmd_suggest)

    po = sub.add_parser("own", help="mark a host as owned (foothold/root)")
    po.add_argument("ip")
    po.add_argument("--root", action="store_true", help="root/SYSTEM access instead of foothold")
    po.set_defaults(func=_cmd_own)

    pc = sub.add_parser("cred", help="record a found credential")
    pc.add_argument("--user", help="username")
    pc.add_argument("--secret", help="password/hash/key (stays only in the local DB)")
    pc.add_argument("--kind", choices=["password", "hash", "key", "token"], default="password")
    pc.add_argument("--host", help="IP of the host where you found it")
    pc.add_argument("--note", help="free-text note")
    pc.set_defaults(func=_cmd_cred)

    pn = sub.add_parser("net", help="record an internal subnet seen from a host you control")
    pn.add_argument("ip", help="host you control and see the subnet from")
    pn.add_argument("cidr", help="the internal subnet, e.g. 10.10.20.0/24")
    pn.add_argument("--note", help="free-text note")
    pn.set_defaults(func=_cmd_net)

    psc = sub.add_parser("scope", help="define or list the authorized scope (CIDR)")
    psc.add_argument("action", choices=["add", "list"])
    psc.add_argument("cidr", nargs="?", help="network in CIDR, e.g. 10.10.10.0/24 (for 'add')")
    psc.add_argument("--deny", action="store_true", help="mark the network as excluded instead of allowed")
    psc.add_argument("--note", help="free-text note")
    psc.set_defaults(func=_cmd_scope)

    pe = sub.add_parser("export", help="export the host/service inventory to CSV")
    pe.add_argument("-o", "--output", default="inventory.csv", help="CSV file (default inventory.csv)")
    pe.set_defaults(func=_cmd_export)

    pf = sub.add_parser("finding", help="list findings or set a finding's confidence")
    pf.add_argument("action", choices=["list", "set"])
    pf.add_argument("id", nargs="?", type=int, help="finding id (for set)")
    pf.add_argument("value", nargs="?", choices=CONFIDENCE, help="confidence (for set)")
    pf.set_defaults(func=_cmd_finding)

    pr = sub.add_parser("report", help="generate a draft Markdown report")
    pr.add_argument("-o", "--output", default="report.md", help="output file (default report.md)")
    pr.add_argument("--sanitized", action="store_true",
                    help="replace stored secrets, IPs, hostnames, domains and known accounts "
                         "with neutral labels (still read it before sharing)")
    pr.set_defaults(func=_cmd_report)

    pw = sub.add_parser("workspace", help="manage engagements (one DB per workspace)")
    pw.add_argument("action", choices=["create", "list", "use", "purge"])
    pw.add_argument("name", nargs="?", help="workspace name (for create/use/purge)")
    pw.add_argument("--yes", action="store_true", help="confirm a purge")
    pw.set_defaults(func=_cmd_workspace)

    prun = sub.add_parser("run",
                          help="run YOUR command, capture and journal its output "
                               "(records your command; never originates an attack)")
    prun.add_argument("command", help='the command to run, quoted, e.g. "nmap -sV 10.10.10.5"')
    prun.add_argument("--host", help="host this command relates to (for the journal)")
    prun.add_argument("--purpose", help="why you ran it")
    prun.add_argument("--tool", choices=["nmap", "ffuf", "feroxbuster", "nuclei", "enum4linux", "paste"],
                      help="if set, auto-import the output with this parser")
    prun.add_argument("--timeout", type=int, help="seconds before the command is interrupted")
    prun.set_defaults(func=_cmd_run)

    plog = sub.add_parser("log", help="record a command you ran elsewhere (no execution)")
    plog.add_argument("--command", required=True)
    plog.add_argument("--host")
    plog.add_argument("--purpose")
    plog.add_argument("--tool", choices=["nmap", "ffuf", "feroxbuster", "nuclei", "enum4linux", "paste"],
                      help="if set, auto-import the pasted output with this parser")
    plog.add_argument("--exit", type=int, default=0, dest="exit_code", help="the command's exit code")
    plog.add_argument("--output-file", dest="output_file", help="file holding the command's output")
    plog.add_argument("--stdin", action="store_true", help="read the output from stdin")
    plog.add_argument("--hook", action="store_true", help=argparse.SUPPRESS)
    plog.set_defaults(func=_cmd_log)

    pj = sub.add_parser("journal", help="list or search the command journal")
    pj.add_argument("--query", help="substring to search in the command")
    pj.add_argument("--host")
    pj.add_argument("--tool", choices=["nmap", "ffuf", "feroxbuster", "nuclei", "enum4linux", "paste"])
    pj.add_argument("--redact", action="store_true", help="mask secrets when showing commands")
    pj.set_defaults(func=_cmd_journal)

    pwatch = sub.add_parser("watch",
                            help="watch a folder and auto-import new tool output, "
                                 "printing new suggestions (Ctrl+C to stop)")
    pwatch.add_argument("dir", help="folder to watch (drop your tool output here)")
    pwatch.add_argument("--tool",
                        choices=["auto", "nmap", "ffuf", "feroxbuster", "nuclei", "enum4linux", "paste"],
                        default="auto",
                        help="parser for every file (default: auto-detect per file)")
    pwatch.add_argument("--interval", type=float, default=2.0, help="seconds between checks")
    pwatch.set_defaults(func=_cmd_watch)

    phook = sub.add_parser("hook",
                           help="print a shell snippet (bash/zsh) that records your "
                                "commands in the journal and shows a one-line suggestion")
    phook.add_argument("shell", choices=["bash", "zsh"], help="which shell")
    phook.set_defaults(func=_cmd_hook)
    return p


def main(argv: Optional[List[str]] = None, out: Optional[TextIO] = None,
         err: Optional[TextIO] = None) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    parser = build_parser()
    args = parser.parse_args(argv)
    # il DB effettivo dipende dal workspace corrente, se --db non e' esplicito
    args.db = _resolve_db(args)
    # copie grezze, journal, report e CSV descrivono i sistemi del cliente: 0600, cartelle 0700
    args.operator_umask = os.umask(0o077)
    try:
        return args.func(args, out, err)
    except (OSError, ValueError, engine.RuleError) as exc:
        print(f"error: {exc}", file=err)
        return 2
    finally:
        os.umask(args.operator_umask)
