# How it works

```
tool output ──▶ parser ──▶ state (SQLite) ──▶ rule engine ──▶ suggestions
 (file/stdin)                   │                             (with "why")
                                └──────────▶ report generator ──▶ report.md
                                └──────────▶ llm layer (optional) ──▶ AI notes
```

The design rule is simple: **parsers write state, everyone else reads state.** No
component talks to another directly, so each is testable and replaceable on its own.

## Parsers (`ingest/`)

One file per source. Each exposes `parse(raw) -> ParseResult` and returns normalized
objects (`Host`, `Service`, `Finding`). A parser never touches the database and never
crashes on messy input: it skips what it cannot read and records a warning.

- `nmap.py` — nmap XML (`nmap -oX`). Preferred: structured and stable.
- `ffuf.py` — ffuf JSON (`ffuf -of json`). Interesting HTTP results become findings.
- `feroxbuster.py` — feroxbuster JSON-lines (`--json`). Web content discovery, like ffuf.
- `nuclei.py` — nuclei JSON-lines (`-jsonl`). Each match becomes a finding, keeping the
  severity nuclei assigns.
- `generic.py` — best-effort parse of pasted nmap *text* output. Modest by design.

## State (`state.py`)

A local SQLite database, the single source of truth. Upserts are idempotent (host by
IP, service by host+port+proto), so importing the same scan twice does not duplicate
anything. One place knows SQL; everything else uses the model objects.

It also holds the authorized scope (allowed and excluded CIDRs). On import, each host
IP is checked against it: a host outside the scope is flagged with a warning but still
stored, so nothing is silently dropped. With no scope defined, no check runs. Every
import is recorded with the SHA-256 of its raw file and the path of an immutable copy
kept under `raw/`, so the state can always be traced back to what produced it.

## Rule engine (`knowledge/`)

Rules are **data, not code**: YAML files under `knowledge/rules/`. Each maps a condition
over the state to one or more suggestions, every one with a `why` and a reference. The
engine is deterministic and offline. The knowledge comes from the author’s own notes
(the `ejpt-notes` repository) and public methodology, distilled — never copied.

The engine only knows what is authored. That is a feature (no hallucination, every
suggestion explained) and a limit (it won’t suggest what you didn’t write). This is how
the tool grows with the author: each technique learned becomes a rule.

## Correlation rules (`knowledge/correlate.py`)

Per-service rules look at one service at a time. Correlation rules look at the **whole
state** and suggest the non-obvious, easy-to-forget moves:

- credential reuse — you have credentials and another host authenticates → try them there;
- pass-the-hash — you have an NTLM hash and a host runs SMB/WinRM → authenticate with the hash;
- pivoting — you control a host that sees an internal subnet → pivot and rescan behind it;
- a reminder to check interfaces on a host you own but haven't inspected yet;
- the same build on several hosts that look unrelated (clones: one exploit/cred covers all).

There is also a Metasploit-oriented set of per-service rules that suggest **what to search
in msfconsole and why** for known version-vulnerability pairs (e.g. vsftpd 2.3.4, Samba 3.0
usermap, an EternalBlue candidate on SMB). They are candidates to verify; the tool never
runs a module.

They are Python (not YAML) because their conditions are existential queries over the
aggregate state, which simple YAML cannot express. They stay deterministic and
explainable: each has a stable id and a `why`. The extra state they need —
which hosts you own (`own`), credentials (`cred`), discovered subnets (`net`) — is
recorded with the matching CLI commands.

## Report (`report/`)

Pure-Python Markdown generation from the state (no templating dependency in the MVP).
The report is always watermarked as a draft for human review.

## LLM layer (`llm/`)

Optional and pluggable. `base.LLMBackend` defines the interface; `NullBackend` (the
default) returns nothing, which is what makes the tool identical with the LLM off.
`ollama.py` is implemented: it talks to a **local** Ollama (localhost:11434) over the
standard library and adds notes. It refuses a non-local endpoint, so engagement data
cannot leave the machine (air-gapped, R3), and if Ollama is not running it simply returns
no notes (R2). `api.py` (a remote API) stays a disabled stub by design. An LLM only
*adds* notes on top of rule output, labelled `AI (verify)`; it never edits or replaces a
rule suggestion.

A 7B model left alone writes generic notes ("scan for open ports", "review the
configuration") or command lines with invented flags. Neither is the point here: the
rules already cover the per-host steps. The model is asked for one thing the rules do not
do well — a link across hosts that is easy to miss when you read one machine at a time (an
account, name or version seen in more than one place; a store of files on one host that
may matter to a service on another). So it receives the state *including the detail of each
finding* (accounts, shares, paths — where those links live) plus the steps already
suggested, and must answer in JSON, in plain words, with a target chosen from a closed list
of the hosts and services that exist. The code then drops what is generic, repeated, a bare
command, or about an unknown target, so a run may print fewer notes than the model wrote, or
none. The more tools you have imported (not just an nmap scan), the more the model has to
connect. Notes describe the current state: each run replaces the previous ones.

## A note on parsing untrusted XML

nmap XML comes from the operator's own scan, so the threat model is light, but the
parser is still defensive. It uses the standard-library `ElementTree`, which does not
resolve *external* entities; it does expand *internal* ones, so a file containing an
`<!ENTITY>` definition (the "billion laughs" shape) is refused outright, since real nmap
output never defines entities. A malformed port or a broken document becomes a warning
and the rest of the scan is still imported, rather than a crash that loses everything.
