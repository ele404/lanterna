# lanterna

An offline, human-in-the-loop pentest co-pilot: it holds the whole engagement in one
local place, suggests the next useful move with the reason behind it (including the links
between hosts that look unrelated), and drafts the report. It never touches a target.

This is the full version of Lanterna. The proof-of-concept lives in a separate repo
(`lanterna-mvp`) and already works; this repo extends that code into the full product. If
you are starting here, read [BLUEPRINT.md](BLUEPRINT.md) first — it is the step-by-step
plan — and [docs/positioning.md](docs/positioning.md) for why this tool exists next to the
dozens of others.

> **Status: in design.** The architecture, rules and roadmap are written; the full-product
> code is being built milestone by milestone on top of the MVP. Nothing here is a finished
> product yet.

> **Not an attack tool.** Lanterna runs no scans and no exploits and ships no payloads.
> Everything it prints is text for a human to weigh and run on an authorized target.

## What makes it different

The reasoning is a **deterministic rule engine**, not a model: every suggestion is
reproducible and carries its reason. An optional **local** LLM layer only adds notes,
clearly labelled, and never acts. Engagement data never leaves the machine, by design.

- **Rules-first, LLM-optional** — works with no model at all; the LLM only adds.
- **Deterministic cross-host correlation** — credential reuse, pass-the-hash, pivoting,
  the same build on hosts that look unrelated: the links a tired operator forgets.
- **A knowledge base that grows with the operator** — the rules are the author's own
  study notes, versioned (eJPT → OSCP).
- **Air-gapped by contract** — the clean answer to the confidentiality/GDPR problem.

## Design

- [BLUEPRINT.md](BLUEPRINT.md) — identity, non-negotiable rules, architecture, modules,
  and the milestone-by-milestone build order, written to be followed step by step.
- [docs/positioning.md](docs/positioning.md) — the 2026 landscape and Lanterna's niche.

## License

MIT (see the MVP repo for the license text to reuse). Provided as is, without warranty.
Authorized use only.
