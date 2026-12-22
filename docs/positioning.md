# Positioning — where Lanterna sits, and why it is worth building

A snapshot of the field as of late 2026, and the honest case for Lanterna's niche. This
is not marketing: it exists so that whoever builds Lanterna does not drift into rebuilding
something that already exists and is better funded.

## The field, in three groups

**1. Autonomous AI agents** — they run the engagement themselves.
- *PentestGPT* — the pioneer of the category; points an LLM at a target and works through
  recon → exploit → walkthrough, and in its default mode keeps no human in the loop. A
  legacy interactive mode still works as a local copilot (via Ollama) that interprets tool
  output and suggests steps.
- *PentAGI* — the most complete self-hostable autonomous multi-agent harness.
- *CAI (Cybersecurity AI)* — a flexible agent framework with many model backends.
- *Strix, Shannon, ptai, Zen-AI-Pentest* and dozens more. Several run local models and
  keep data on disk; some (ptai) even "write the report themselves" and prove findings.

Lanterna is deliberately **not** in this group. Autonomy is the opposite of its identity.

**2. Reporting & engagement management** — they organize findings and produce deliverables.
- *Ghostwriter (SpecterOps)* — engagement management, evidence/oplog, and a strong Jinja2
  Word/PPTX/Excel reporting engine; team-oriented.
- *SysReptor* — design-in-HTML, write-in-Markdown, render-to-PDF; strong on OSCP/HTB
  templates; cloud or self-hosted.
- *Faraday* — normalizes and deduplicates output from 120+ tools into one vulnerability
  view; the heavyweight aggregator.
- *Reconmap* — plans, automates and reports the whole engagement lifecycle; command
  automation and output parsing.
- *PwnDoc / PwnDoc-ng, WriteHat, AuditForge, vulnrepo* — findings → customizable Docx/HTML.

Lanterna overlaps here only at the edge (it drafts a report), and does not try to beat
these at reporting. It stays a terminal tool.

**3. Local, human-in-the-loop assistants** — the closest neighbours.
- *HydraSight* — explicitly "not a chatbot, not a cloud, not an autonomous agent: the
  model plans, the gates decide, you confirm"; offline/air-gapped with a local model and a
  privacy gateway; MIT. This is the nearest thing to Lanterna's stated pitch.
- *METATRON* — a fully offline, local-LLM AI-pentest framework for Linux.
- *PentestGPT legacy copilot* — local, suggest-next-step, maintains a task tree.

This is the group Lanterna competes in, and it is no longer empty.

## The honest conclusion

"Local + human-in-the-loop + suggests next steps + keeps data on the machine" is, by late
2026, a described and occupied position. Being *the best of the kind* purely on those
words is not achievable for a solo student project against funded teams with benchmarks.

So Lanterna's value is sharper and narrower than "best AI pentest tool":

1. **Rules-first, LLM-optional.** The neighbours are model-first — the reasoning *is* the
   LLM, even when local. Lanterna's reasoning is a deterministic, auditable rule engine
   that works with **no model at all**; the LLM only adds labelled notes. That means
   reproducible suggestions, no hallucination in the core, and a tool that runs on a
   potato. Few, if any, in group 3 lead with a no-model deterministic core.
2. **Deterministic cross-engagement correlation.** The "over-human" layer — credential
   reuse, same-build, pivot, shared identities across hosts that look unrelated — computed
   deterministically and explained, not hidden inside a model. Reporting tools don't do
   it; agents do it opaquely.
3. **A personal knowledge base that grows with the operator.** The rules are literally the
   operator's own study notes (eJPT → OSCP), versioned and auditable. This is unique
   because it is personal; it is also what makes Lanterna a *learning* tool, not only an
   assessment tool.
4. **Air-gapped by contract.** Not "we support local models" but "engagement data cannot
   leave the machine, by design" — the clean answer to the GDPR problem that every
   cloud-calling agent has.

Lanterna is therefore best understood as **a principled, auditable, personal co-pilot** —
and, for its author, as a portfolio piece that demonstrates clean design, testing, and
judgment. That is a bar a solo project can actually clear and be proud of. Chasing
feature-parity with autonomous agents is not.

## What to watch (so the niche stays honest)

- If HydraSight / METATRON mature, re-check what still differentiates Lanterna; keep the
  rules-first + deterministic-correlation + personal-KB combination as the line.
- Do not add autonomy to "keep up." It would trade the one defensible identity for a race
  Lanterna cannot win.
