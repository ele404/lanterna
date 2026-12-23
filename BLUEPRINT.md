# Lanterna — full product blueprint

This document is the single source of truth for building the full version of Lanterna.
It is written to be executed step by step by a developer or an LLM with no other
context. Read it top to bottom before writing any code. When in doubt, this file wins.

Lanterna grows out of the MVP (`lanterna-mvp`). The MVP already works: it imports
nmap/ffuf/pasted output into a local SQLite state, suggests next steps from a rule base
(each with a reason), correlates across hosts, drafts a Markdown report, holds an
authorized scope, keeps hashed raw copies, and has an optional (off) local LLM seam.
The full product **extends that code**; it does not restart from zero.

---

## 1. What Lanterna is (identity)

Lanterna is an **offline, human-in-the-loop pentest co-pilot**. It reads the output the
operator produces, keeps the whole engagement in one local place, and — this is the
point — tells the operator the next useful move **with the reason behind it**, including
the non-obvious moves that connect hosts which look unrelated. It drafts the report at
the end. It never touches a target.

The core reasoning is a **deterministic rule engine**, not a model. Every suggestion is
reproducible and carries its rule id and a `why`. An optional **local** LLM layer sits on
top and only *adds* notes, clearly labelled, never replacing or acting.

One line: *the model, if any, suggests; the operator decides; nothing leaves the machine.*

### What "best of its kind" means here (read this, it sets scope)

The 2026 landscape is crowded: autonomous agents (PentestGPT, PentAGI, CAI, Strix) run
the engagement themselves, and reporting platforms (Ghostwriter, SysReptor, Faraday,
Reconmap, PwnDoc) manage findings and deliverables. A few tools (HydraSight, METATRON,
PentestGPT's legacy copilot) already occupy the "local, human-in-the-loop, suggest-only"
space. See `docs/positioning.md`.

So Lanterna does **not** try to beat funded teams at autonomy or at enterprise reporting.
It wins by being the sharpest tool in one narrow identity: **rules-first and auditable,
deterministic cross-engagement correlation, a personal knowledge base that grows with the
operator, and air-gapped by contract.** Every feature below must serve that identity. A
feature that only reaches parity with an autonomous agent or a reporting suite is out of
scope unless it serves this identity.

---

## 2. Non-negotiable rules (R)

These hold for every module and every milestone. A change that breaks one of these is
wrong even if it passes tests.

- **R1 — Offline-first.** The core runs with no network. Nothing in the core calls out.
- **R2 — The tool works with no LLM.** The LLM layer is optional and defaults to off.
  With it off, behaviour is identical minus the extra notes. The core never depends on it.
- **R3 — Air-gapped by contract.** Engagement data never leaves the machine. A non-local
  LLM backend (any remote API) is refused by default and can only be enabled with an
  explicit, per-run flag that prints a loud warning and is itself blocked while a scope
  is loaded that is marked confidential. Prefer a local backend (Ollama) always.
- **R4 — Human-in-the-loop.** Lanterna suggests; it never runs a scan, an exploit, or any
  command against a target. Output is text for a human to weigh and run.
- **R5 — Never execute against a target.** No module may send a packet to a scope host.
  Modules that run local commands (e.g. the journal wrapper) run the operator's own
  command on the operator's machine, capture its output, and never originate an attack.
- **R6 — Determinism and explainability.** The rule engine and correlation are
  deterministic: same state in, same suggestions out, in a stable order. Every suggestion
  carries a stable id and a `why`. The LLM layer is the only non-deterministic part and
  its output is always labelled `AI (verify)`.
- **R7 — Authorized use only, enforced.** Every host is checked against the engagement
  scope; out-of-scope hosts are flagged. The scope is a safety net, never permission.
- **R8 — No secrets in version control.** State DB, raw tool output, reports, and any
  loot live outside the repo and are git-ignored. Reports can be exported sanitized.
- **R9 — The knowledge base only knows what is authored.** No rule claims a vulnerability
  from a version string alone; version→vuln hints are framed as candidates to verify.
  Knowledge comes from the operator's own notes and public methodology, distilled, never
  copied verbatim from copyrighted material.
- **R10 — Data minimization and retention.** Store only what is needed. Provide an
  explicit purge of an engagement (state + raw + reports). Secrets are never stored in
  plaintext in a shared export and are redactable before sharing.
- **R11 — Conventions.** Code comments in Italian. Everything user-facing in English:
  docs, README, identifiers, commit messages, CLI output, rule text. Minimal pinned
  dependencies. Python 3.9–3.14. Every parser and every rule path has tests. A
  responsible-use note ships with the tool.
- **R12 — Build on the MVP.** Reuse the `lanterna` package. Do not fork or rewrite a
  module that already works; extend it behind its existing seams.

---

## 3. Architecture

The MVP's one law holds and extends: **parsers and recorders write state; everything else
reads state.** The state (SQLite) is the single source of truth. New capabilities are new
readers or new writers around the same state, so each is testable and replaceable alone.

```
            tool output (files / stdin / journal)
                         |
                   [ ingest ]  parsers: nmap, ffuf, + new ones
                         |
                   [ state ]  SQLite: the single source of truth
                    /    |    \
          [ knowledge ]  [ report ]  [ llm (optional, local) ]
          rules + correlate            adds "AI (verify)" notes
                    |
             [ surfaces ]  CLI (now) · watch mode · shell hook · TUI (later)
```

New vs MVP, by layer:

- **ingest**: add parsers (gobuster/feroxbuster, enum4linux, nuclei, maybe a Burp/ZAP
  XML). Same contract: `parse(raw) -> ParseResult`, never touch the DB, never crash on
  bad input, warn and skip.
- **state**: add tables for workspaces, evidence, command journal, a local CVE/reference
  knowledge base, and richer host/finding status. Keep migrations additive (`_migrate`).
- **knowledge**: more rules (grow eJPT→OSCP), more correlation rules, and a confidence
  model (possible / verified / not-affected / unknown) instead of bare candidates.
- **report**: keep Markdown; add sanitized export and (later) a second format only if a
  real need appears. Reuse the MVP generator.
- **llm**: implement the local Ollama backend behind the existing interface; add RAG over
  the operator's own notes. Never implement a backend that breaks R3.
- **surfaces**: the MVP is CLI-only and that stays the primary surface. Add an
  event-driven *watch mode* and an optional *shell hook* (the "copilot" feel), then a TUI.
  A web UI is explicitly deferred and is not required for the product to be complete.

---

## 4. Modules (responsibility · in · out · done-when)

Each module is independent and tested. "Done-when" is its acceptance test.

### 4.1 Workspaces & scope (extends MVP scope)
- **Responsibility:** one engagement = one workspace (its own DB + raw dir). Store client,
  dates, authorized and excluded ranges, exclusions, and status.
- **In:** CLI commands. **Out:** scoped state; out-of-scope warnings on import.
- **Done-when:** creating, listing, selecting a workspace works; an import into a workspace
  checks scope; a purge removes the workspace's data; tests cover each.

### 4.2 Ingest parsers (extends MVP)
- **Responsibility:** turn more tool outputs into the normalized model.
- **Priority order:** gobuster/feroxbuster (text/json) → enum4linux (text) → nuclei (json)
  → optional Burp/ZAP (xml). Prefer structured input; regret regex.
- **Done-when:** each parser has a synthetic sample in `tests/data/`, a test that it parses
  the good case and warns-and-skips the bad case, and is registered in the CLI `--tool`.

### 4.3 Command & evidence journal  (the bridge to "real-time")
- **Responsibility:** record what the operator ran, its output, timestamp, host, and
  purpose; keep an immutable hashed copy (chain-of-custody style). Optionally auto-import
  the output if it is from a known tool.
- **In:** `lanterna run "<command>"` (runs the operator's own command locally, captures
  stdout/stderr/exit, R5 applies — it is the operator's command, not an attack originated
  by Lanterna), or manual `lanterna log`.
- **Out:** journal entries in state; raw captures under the workspace; new suggestions if
  the output was importable.
- **Done-when:** a run is captured with hash + timestamp; secrets can be redacted before
  export; search by host/tool/keyword works; tests cover capture and redaction.

### 4.4 Knowledge base & confidence (extends MVP rules)
- **Responsibility:** per-service and host rules (grow the set), cross-host correlation
  (grow it), and a local CVE/reference store with a confidence state per finding
  (possible / verified / not-affected / unknown) and a source URL. Never assert a vuln
  from a banner (R9).
- **Done-when:** rules validate and load; each new rule has a `why`, a reference, and a
  test asserting it fires on the intended state and not otherwise; findings carry a
  confidence the operator can set; the report shows confidence.

### 4.5 Correlation ("over-human" layer)
- **Responsibility:** read the whole state and surface the non-obvious links: credential
  reuse, pass-the-hash, pivot into a seen subnet, same build across distant hosts
  (already in MVP), plus new ones: shared hostname/domain, a username seen in one place
  matching a credential found elsewhere, a service version shared by N hosts (one fix →
  many). Deterministic, each with a stable id and `why`.
- **Done-when:** each correlation rule has a test with a crafted multi-host state; output
  is ordered and stable; nothing fires on an empty or single-host state that shouldn't.

### 4.6 LLM layer (optional, local)
- **Responsibility:** implement the Ollama backend behind the MVP's `LLMBackend`
  interface. Feed it a summary of the state plus RAG over the operator's own notes; return
  notes labelled `AI (verify)`. It only adds; it never edits a rule suggestion or acts.
- **Guardrails:** R2 (works without it), R3 (air-gapped; refuse remote backends by
  default), R6 (labelled, non-deterministic, segregated).
- **Done-when:** with Ollama present, `suggest` gains labelled notes; with it absent or
  the daemon down, the tool behaves exactly as with backend `none`; a remote backend is
  refused unless the explicit unsafe flag is set and no confidential scope is loaded;
  tests cover the fallback and the refusal.

### 4.7 Surfaces
- **CLI (primary):** the MVP CLI, extended with the new commands. Always the baseline.
- **Watch mode:** `lanterna watch <dir>` stays running, notices new tool-output files,
  imports them, and prints the newly-changed suggestions. Event-driven, not per-keystroke.
- **Shell hook (optional):** a documented bash/zsh `preexec`/`precmd` snippet that feeds
  the journal and shows a one-line suggestion in the terminal. This is the "copilot" feel.
- **TUI (later):** a single always-open panel (e.g. Textual) that refreshes on state
  change. Deferred; not required for "complete".
- **Done-when:** watch mode imports a file dropped into the dir and updates suggestions
  within a second or two; the shell hook snippet is documented and manually verified; the
  TUI, if built, reads the same state and adds no new state-writing path.

### 4.8 Report (extends MVP)
- **Responsibility:** keep the Markdown draft; add a sanitized export (secrets/PII removed)
  and scope/methodology/confidence sections. Keep the draft watermark.
- **Done-when:** a sanitized report contains no stored secret; confidence and scope appear;
  tests check the sanitization and the structure.

---

## 5. Data model evolution

Additive only. Never drop a column; migrate forward. New tables (sketch):

- **DECIDED (P0): one DB per workspace.** Each engagement is a folder under the Lanterna
  home (`$LANTERNA_HOME` or `~/.local/share/lanterna/workspaces/<name>/`) with its own
  `engagement.db` and `raw/`. The "registry" is just those folders plus a `current`
  pointer file — no shared `workspaces` table. This isolates engagements and makes purge a
  folder delete (R8/R10). Workspace meta (client, dates, status) will live in a small
  `meta` table inside each workspace DB when needed.
- `journal(id, command, host_id, purpose, stdout_path, stderr_path, exit_code, sha256, ran_at)`
- `evidence(id, finding_id, path, sha256, source, captured_at)`
- `kb_refs(id, product, version_range, cve, url, note)` and a `confidence` column on
  `findings` (possible | verified | not_affected | unknown).
- extend `scope` with a `confidential` flag (drives R3).

---

## 6. Milestones (build order; each ends green before the next)

"Green" = tests pass on Python 3.9–3.14, ruff clean, no secrets committed, the module's
doc updated, responsible-use note still accurate. Build in this order.

- **P0 — Foundation decisions.** Confirm the identity and non-goals above. Decide
  one-DB-per-workspace vs workspaces table (record the decision in §5). Set up the new
  repo from the MVP code, CI matrix, and this blueprint. *Done:* repo builds, MVP tests
  pass under the new repo, CI green. **(Done — decision recorded in §5; 67 MVP tests pass
  under this repo.)**
- **P1 — Workspaces & scope.** §4.1. *Done:* its acceptance test. **(Done — `workspace`
  module and `lanterna workspace create/list/use/purge`; one DB per workspace; CLI routes
  the DB to the current workspace when `--db` is omitted; 8 tests in `test_workspace.py`.)**
- **P2 — More parsers.** §4.2, in the stated priority order, one parser per step. *Done:*
  each parser's acceptance test. **(Done for the core set — `feroxbuster` (JSON-lines web
  discovery) and `nuclei` (JSON-lines findings carrying the severity nuclei assigns),
  auto-detected by watch; `enum4linux` (TEXT SMB/AD output → SMB service, domain/workgroup,
  null-session, OS, enumerated users and shares, each anchored to stable tokens with
  warn-and-skip). Optional Burp/ZAP XML remain, not required for v1.0. Tests in
  `test_web_parsers.py` and `test_enum4linux.py`.)**
- **P3 — Command & evidence journal.** §4.3. This is the bridge to the "real-time" feel
  and the highest-value new capability. *Done:* its acceptance test. **(Done — `run`
  (execute the operator's own command, capture output with SHA-256 under the workspace,
  optional auto-import), `log` (record a command run elsewhere), and `journal`
  (list/search, with `--redact` masking secrets); 9 tests in `test_journal.py`.)**
- **P4 — Knowledge base & confidence.** §4.4. Grow rules toward OSCP as the operator
  learns; each addition is a tested rule. *Done:* its acceptance test. **(Done — findings
  carry a confidence state (unknown|possible|verified|not_affected); parsers set it
  (nuclei=possible, ffuf/feroxbuster=verified); `lanterna finding list/set` and the report
  show it. Added OSCP-level Active Directory methodology rules (AD-ENUM, AD-ACCOUNTS;
  suggest-only, with references) and a curated `docs/learning-resources.md` map
  (eJPT→OSCP→OSEP) with licenses and the distil-don't-copy rule. And a local CVE/reference
  store (`knowledge/cve/*.yaml` + `cvekb.py`): offline (R3), curated by hand, references
  only — a strict schema forbids operational fields (command/exploit/payload/module), so
  each entry points at a CVE and its official source and asks the operator to verify, never
  how to exploit (R9). It fires on product+version and surfaces as a verify-first CVE
  section in `suggest` and the report. Growing rules toward OSCP stays ongoing by nature.
  Tests in `test_confidence.py`, `test_ad_rules.py` and `test_cvekb.py`.)**
- **P5 — Correlation growth.** §4.5. *Done:* its acceptance test. **(Done — two new
  deterministic cross-host correlations on top of the MVP's reuse / PtH / pivot /
  same-build set: `CORR-SHAREDNAME-001` groups hosts whose hostnames share a domain suffix
  (same AD environment → enumerate the domain, map trusts, not host-by-host) and
  `CORR-CREDUSER-001` flags an account seen on ≥2 hosts (likely shared/domain account →
  check reach and privilege). Both have a stable id + `why`, fire only on ≥2 distinct
  hosts, and stay silent on empty/single-host state. The "service version shared by N
  hosts" case from §4.5 was already covered by `CORR-SAMEBUILD-001` in the MVP. Tests in
  `test_correlate_p5.py`.)**
- **P10 — Two more correlations (0.16.0).** Links the local model found once but a rule can
  find every time: **(Done — `CORR-ACCT-001` takes usernames enumerated on one host (from
  enum4linux findings, generic accounts dropped) and points them at another host's auth
  surfaces (login ports and web login pages); `CORR-NAME-001` flags a share whose name
  echoes a share or web path on a different host (prefix match, ≥4 chars), e.g. a `backups`
  share and a `/backup` web path. Both read the stable finding format our own parsers emit,
  stay deterministic with a stable id + `why`, and fire only across distinct hosts. Tests in
  `test_correlate_names_accounts.py`.)**
- **P11 — OSCP service rules (0.17.0).** Methodology for services the eJPT set didn't cover,
  same contract (what to enumerate and why, references, no exploit code or payloads):
  `DNS-ENUM-001` (zone transfer), `SNMP-ENUM-001` (public community), `SMTP-ENUM-001` (user
  enumeration), `NFS-ENUM-001` (exports, no_root_squash), `LDAP-ANON-001` (anonymous bind),
  `RDP-ENUM-001` + `RDP-BLUEKEEP-001` (CVE-2019-0708, Windows-only, scanner-first like
  EternalBlue), `MSSQL-ENUM-001` (post-auth, sysadmin/xp_cmdshell/linked servers) and
  `WINRM-ENUM-001`. Tests in `test_oscp_service_rules.py`.
- **P12 — AD attack-path rules (0.18.0).** The OSCP/OSEP Active Directory chains, still
  methodology only (what to enumerate or check, with the concrete tool named, no exploit or
  payload): `AD-ACCOUNTS-001` now names GetUserSPNs.py / GetNPUsers.py / Rubeus for
  Kerberoasting and AS-REP roasting; `AD-DELEGATION-001` maps unconstrained/constrained/RBCD
  delegation (BloodHound, findDelegation.py); `AD-ACL-001` hunts dangerous ACEs
  (GenericAll, WriteDacl, ...) with BloodHound; `AD-RELAY-001` flags SMB signing left off as
  an NTLM-relay path (ntlmrelayx), Windows-only like EternalBlue. Tests in
  `test_ad_advanced_rules.py`.
- **P13 — ADCS and ZeroLogon (0.19.0).** Two more AD candidates, detection-first and
  methodology only: `ADCS-ESC-001` enumerates AD Certificate Services templates (certipy
  find) and flags misconfigurations (ESC1/ESC8...); `AD-ZEROLOGON-001` names CVE-2020-1472
  on a Windows DC but points only to a non-destructive checker and warns that the exploit
  is destructive to the domain (authorized labs, owner sign-off). Tests added to
  `test_ad_advanced_rules.py`.
- **P6 — Local LLM layer.** §4.6. Only after the deterministic core is solid, so the tool
  is proven useful with no model. *Done:* its acceptance test. **(Done — `OllamaBackend`
  talks to a LOCAL Ollama (localhost:11434) over stdlib urllib, adds `AI (verify)` notes on
  top of the rules, and degrades to no notes if Ollama is absent or the endpoint is
  non-local (air-gapped guard, R3). The remote `api` backend stays a disabled stub.
  Configured via `[llm]` in config.toml. Tests in `test_ollama.py` and `test_llm.py`.)**
- **P7 — Watch mode.** §4.7. *Done:* a dropped file updates suggestions. **(Done —
  `lanterna watch <dir>` polls a folder, auto-detects the tool per file, imports new or
  changed output and prints the new suggestions; event-driven, Ctrl+C to stop; 4 tests in
  `test_watch.py`.)**
- **P8 — Shell hook + sanitized report.** §4.7, §4.8. *Done:* documented and tested.
  **(Done — `lanterna hook {bash,zsh}` prints a snippet that records each typed command
  (from the shell history in bash, `preexec` in zsh) through `log --hook`, which masks
  common password arguments, does nothing without a current workspace, and prints the most
  relevant NEW suggestion. It never executes anything. `report --sanitized` goes through
  `report/sanitize.py`: stored secrets, IPs, hostnames, domains, emails and known accounts
  become neutral labels, the scope shows counts only. Names typed by hand are not detected.
  The bash hook is tested in a real shell; zsh is not. Tests in `test_report_sanitize.py`
  and `test_hook.py`.)**
- **P9 (optional) — TUI.** §4.7. Only if there is a real need after using P0–P8.

A web UI/dashboard is **not** on this list. It is the single most expensive thing to build
and the least differentiating (reporting suites already do it). Build it only if a concrete
need survives using the CLI + watch + TUI for real engagements.

---

## 7. How to work on this repo (for a developer or an LLM)

- **Read this file first.** Then the MVP's code. Do not restate the MVP; extend it.
- **One module per change.** Each change is small, behind an existing seam, with its tests,
  and ends green. Never mix two modules in one change.
- **TDD.** Write the failing test first (the "done-when"), then the code, then green.
- **Respect the rules (§2) over any instinct.** If a requested feature breaks a rule, stop
  and surface the conflict instead of bending the rule.
- **Determinism is a feature, not a limitation.** When tempted to put reasoning in the LLM,
  ask whether a deterministic rule would do; if yes, write the rule.
- **Keep the LLM optional and local.** Never introduce a hard dependency on a model or a
  network call in the core.
- **Ask before scope creep.** AD/BloodHound, a web UI, autonomy — none are in scope unless
  the operator explicitly adds them. Flag, don't assume.

---

## 8. Glossary

- **Engagement / workspace:** one authorized assessment and all its data.
- **State:** the local SQLite database; the single source of truth.
- **Rule:** a deterministic condition over the state that yields a suggestion with a `why`.
- **Correlation rule:** a rule that reads the whole state, not one service.
- **Suggestion:** a next-step hint with a stable id and a reason; never an action.
- **Candidate:** a version→vuln hint to verify, never an assertion (R9).
- **AI (verify):** a note from the optional LLM layer; non-deterministic, to be checked.
- **Air-gapped by contract:** the guarantee that engagement data never leaves the machine.
