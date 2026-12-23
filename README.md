# lanterna

An offline, human-in-the-loop pentest co-pilot: it holds the whole engagement in one
local place, suggests the next useful move with the reason behind it (including the links
between hosts that look unrelated), and drafts the report. It never touches a target.

This is the full version of Lanterna. The proof-of-concept lives in a separate repo
(`lanterna-mvp`) and already works; this repo extends that code into the full product. If
you are starting here, read [BLUEPRINT.md](BLUEPRINT.md) first — it is the step-by-step
plan — and [docs/positioning.md](docs/positioning.md) for why this tool exists next to the
dozens of others.

> **Status: the planned milestones are built.** On top of the MVP code this repo now has
> **P0** (repo seeded from the MVP), **P1** (workspaces, one DB per engagement), **P2**
> (parsers: feroxbuster, nuclei and enum4linux on top of nmap/ffuf/pasted text), **P3**
> (command & evidence journal), **P4** (confidence state on findings plus a local
> CVE/reference store), **P5** (cross-host correlations), **P6** (an optional local LLM via
> Ollama, air-gapped and off by default), **P7** (watch mode) and **P8** (shell hook +
> sanitized report), plus an OSCP layer: service rules (DNS, SNMP, SMTP, NFS, LDAP, RDP,
> MSSQL, WinRM) and Active Directory attack-path rules, and a curated learning-resources
> map. 199 tests, run on Python 3.9–3.14. What is left is optional: a TUI (P9) and whatever
> a real engagement turns out to need. A personal project, not a commercial product.

> **Not an attack tool.** Lanterna runs no scans and no exploits and ships no payloads.
> Everything it prints is text for a human to weigh and run on an authorized target.

## What makes it different

The reasoning is a **deterministic rule engine**, not a model: every suggestion is
reproducible and carries its reason. An optional **local** LLM layer only adds notes,
clearly labelled, and never acts. Lanterna itself opens no network connection (the optional
LLM talks only to a local Ollama), so the engagement data it stores does not leave the
machine. Commands you run through `lanterna run` are ordinary processes and do whatever they
would on their own: the guarantee is about Lanterna, not about the tools you drive with it.

- **Rules-first, LLM-optional** — works with no model at all; the LLM only adds.
- **Deterministic cross-host correlation** — credential reuse, pass-the-hash, pivoting,
  the same build on hosts that look unrelated, a username enumerated on one host to try on
  another's logins, a share and a web path that share a name: the links a tired operator
  forgets, found instantly and the same way every time.
- **A knowledge base that grows with the operator** — the rules are the author's own
  study notes, versioned (eJPT → OSCP): SMB, FTP, SSH, web and AD, plus DNS, SNMP, SMTP,
  NFS, LDAP, RDP, MSSQL and WinRM, each pointing at what to enumerate and why, never an
  exploit or a payload.
- **Air-gapped by contract** — Lanterna sends nothing off the machine on its own; the tools
  you run through it still behave as they always do. The clean answer to the
  confidentiality/GDPR problem, with that one honest caveat.

## Try the current build

```bash
pip install -e .                     # installs the `lanterna` command (needs only PyYAML)

lanterna workspace create acme-ext   # one engagement = one isolated workspace
lanterna scope add 10.10.10.0/24     # authorized scope (optional, warns on out-of-scope)
lanterna import --tool nmap scan.xml # routes into the current workspace, no --db needed
lanterna import --tool enum4linux e4l.txt   # SMB/AD: domain, null session, users, shares
lanterna run "nmap -sV 10.10.10.5" --tool nmap   # runs YOUR command, journals it, imports the output
lanterna watch ./out                 # stays open: auto-imports new output here and prints new suggestions
lanterna suggest                     # next steps, each with its reason
lanterna journal --redact            # review what you ran (secrets masked)
lanterna report -o report.md
lanterna report --sanitized -o share.md   # secrets, addresses, domains and accounts replaced: still read it before sharing
lanterna workspace purge acme-ext --yes   # deletes the engagement's DB, raw and reports
```

Optional "copilot" feel — have the shell record your commands and print one suggestion
after each (deterministic, never executes anything; disable by removing the line). It writes
only to the current workspace, masks the common password arguments before saving, and has
been tested in a real bash; the zsh version has not been run yet:

```bash
eval "$(lanterna hook zsh)"    # or: eval "$(lanterna hook bash)"  — add to ~/.zshrc / ~/.bashrc
```

Each workspace lives under `$LANTERNA_HOME` (default `~/.local/share/lanterna/`) with its
own database and hashed raw copies; nothing leaves the machine.

## Design

- [BLUEPRINT.md](BLUEPRINT.md) — identity, non-negotiable rules, architecture, modules,
  and the milestone-by-milestone build order, written to be followed step by step.
- [docs/positioning.md](docs/positioning.md) — the 2026 landscape and Lanterna's niche.
- [docs/learning-resources.md](docs/learning-resources.md) — curated free sources
  (eJPT→OSCP→OSEP), their licenses, and how to turn them into rules without copying.
- [CHANGELOG.md](CHANGELOG.md) — what changed in each version.

## License

MIT, see [LICENSE](LICENSE). Provided as is, without warranty.
Authorized use only.
