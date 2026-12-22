# Learning resources (and how they feed Lanterna)

A curated map of free, high-quality sources to grow the knowledge base from eJPT toward
OSCP and OSEP level. Read this before adding rules or notes.

## The rule that governs this file

Lanterna hosts **methodology**, not weapons. Distil what you learn into your own words as
**rules** (deterministic, tested, with a `why` and a `reference`) or concise notes — never
paste someone else's text, and never add payloads, exploit code, or AV/EDR-evasion /
C2 how-to (R4, R5, R9). "Up to OSEP" here means the *methodology and study map* reaches
that level; the rules stay conceptual pointers ("consider X, verify"), not operational
attack code.

Licenses matter when you reuse text:

- **MIT / permissive** — reuse freely with attribution, even if Lanterna ever goes
  commercial. (PayloadsAllTheThings is MIT.)
- **CC BY-NC** — learn and distil with attribution for a *non-commercial* project; do
  **not** bundle its text if Lanterna becomes a paid product (your "pentest for SMBs"
  idea). (HackTricks is CC BY-NC 4.0.)
- **Unclear / check first** — open the repo's LICENSE before copying anything; when in
  doubt, learn from it and write your own.
- **Never** — official OSCP/PWK/OSEP course material and the pirated "OSCP notes" dumps on
  Scribd and similar. Copyrighted; off limits.

## Sources by topic (all free to read)

### Web
- **PayloadsAllTheThings** (GitHub, MIT) — payloads and bypasses by vulnerability class.
  The safest to reuse. Great for web and for the Methodology-and-Resources folder.
- **OWASP Web Security Testing Guide** and **OWASP Cheat Sheet Series** — open,
  authoritative web methodology.

### Enumeration / privilege escalation
- **GTFOBins** (Unix) and **LOLBAS** (Windows) — curated references of built-in binaries
  abused for privesc / living-off-the-land. Open data; cite the entry.
- **HackTricks** (CC BY-NC) — broad wiki for enumeration, privesc, post-exploitation.
  Learn and distil with attribution.

### Active Directory (OSCP → OSEP territory)
- **The Hacker Recipes** (thehacker.recipes, free/open — check repo license before
  bundling) — clear AD methodology: recon, movement, credentials, delegation.
- **ired.team** (free) — AD & Kerberos technique reference.
- **Orange Cyberdefense AD pentest mindmap** (ocd-mindmaps) — the whole AD attack path on
  one map; excellent as a checklist skeleton to turn into rules.
- **GOAD — Game of Active Directory** (Orange Cyberdefense, GPL-3.0) — a vulnerable AD lab
  to *practise* on (not content to bundle). The place to verify any AD rule you write.

### Structured references
- **MITRE ATT&CK** — open, structured TTPs; good for tagging rules by technique.
- **SecLists** — wordlists (data, not methodology).

### Practice & learning (not for bundling)
- **HackTheBox / TryHackMe** and **IppSec's** HTB walkthroughs — the best free practical
  learning; watch, then write a rule for each new technique you actually understood.

## OSEP-level topics: study, don't ship

OSEP is about evasion, AV/EDR bypass, custom payloads, C2 and advanced lateral movement.
Lanterna deliberately does **not** encode these as runnable technique. What it *can* hold
is the methodology awareness around them: "this host is a likely pivot — record the subnet
and plan movement" (already in the correlation rules), "domain present — map paths first".
Learn the OSEP material from the sources above and from the official course; keep the tool
on the methodology side of the line.

## How a source becomes part of Lanterna

1. You learn a technique and understand *when* and *why* it applies.
2. If it fits an "if state X, then consider Y, because Z" shape → write a **rule** in
   `knowledge/rules/` with a `why` and a `reference` to the source, plus a test. Preferred.
3. If it's fuzzier → add a short note to the RAG corpus (your own words).
4. Never add the source's text verbatim, payloads, or evasion/C2 how-to.
