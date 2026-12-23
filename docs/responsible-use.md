# Responsible use

lanterna is a **reporting and methodology aid**, not an attack tool. It reads
output the operator already produced, keeps it in a local database, suggests next
steps from a rule base, and drafts a report. It never touches a target.

- **Authorized engagements only.** Use it on data from tests you are authorized to
  run: your own labs, lab platforms, or engagements with written permission. You can
  record the authorized scope (`lanterna scope add`); an imported host outside it is
  flagged with a warning. The check is a safety net, not permission: it warns, it does
  not grant.
- **Exam mode.** `lanterna --exam` turns the optional LLM layer off and prints a
  reminder. It does not make any feature "exam-approved": exam rules change, so check
  your provider's current rules before every exam and disable whatever they do not
  allow.
- **Raw copies hold sensitive data.** Each import is copied under `raw/` and hashed
  (SHA-256) for an audit trail. Those copies, the database and the reports contain IPs,
  versions and sometimes credentials; they are git-ignored and must never be committed
  or shared unredacted.
- **The journal runs your own commands.** `lanterna run` executes the command you type,
  on your own machine, and records it (R5); it never selects a target or originates an
  attack. Captured output can contain secrets — it is stored locally under the workspace
  and git-ignored, and `lanterna journal --redact` masks common secrets when you show or
  share it.
- **It does not act.** lanterna never runs a scan, an exploit, or any command. The
  suggestions it prints are text for a human to consider and run, on an authorized
  target, after judgement.
- **Secrets are stored as plain text.** `lanterna cred --secret` writes the value in the
  database. The database, raw copies, journal and reports are created readable by you only
  (mode 600), and a database that was more open is tightened when it is opened, but anyone
  who can read your files or a backup of them can read it. Leave `--secret` out when you do
  not need it, and purge the workspace at the end.
- **It contains no exploits or payloads.** The rule base holds standard, documented,
  operator-run commands and methodology, with a rationale for each. It does not ship
  credential lists, payloads, or exploit code, and contributions that add them are
  out of scope.
- **Engagement data stays local (R3, R8).** The state database, raw tool output and
  reports hold sensitive data (IPs, versions, sometimes credentials). They are
  git-ignored and live outside the repository. Never commit them.
- **The optional LLM layer defaults to off and is local-only.** The Ollama backend talks
  only to a local endpoint (localhost); a non-local endpoint is refused, so engagement
  data cannot leave the machine (air-gapped, R3). If Ollama is not running the tool
  behaves exactly as with the LLM off. The remote `api` backend is a disabled stub by
  design; do not use an external API on a real engagement.
- **The report is a draft.** Every finding and suggestion must be verified by the
  operator before anything is acted on or delivered.

The author takes no responsibility for misuse.
