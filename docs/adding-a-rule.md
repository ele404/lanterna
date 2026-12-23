# Adding a rule

Rules are the knowledge base. This is how the tool levels up (eJPT → OSCP): every
technique you learn and understand becomes a rule.

1. Open or create a YAML file under `lanterna/knowledge/rules/` (group by service).
2. Add a rule:

```yaml
- id: SMB-ENUM-001            # unique, stable (used in the suggestions log and tests)
  level: ejpt                 # ejpt | oscp | ...
  when:                       # all keys must match (logical AND)
    service.port: {in: [139, 445]}
  suggest:
    - text: "enum4linux -a {host.ip}"
      why: "Broad SMB enumeration: shares, users, OS, domain."
  references:
    - "ejpt-notes: cheatsheets/enumeration.md"
  tags: [enumeration, smb]
```

## The matching language (MVP)

Keys in `when` are dotted paths resolved against the context (`host.*`, `service.*`).
Values:

- a string or number → exact match (case-insensitive for strings): `service.port: 21`
- `{contains: "v1"}` → case-insensitive substring of the actual value
- `{in: [80, 443]}` → membership
- `{not_contains: [samba]}` → none of these words appears; also true when the value is unknown

If **all** `when` keys reference only `host.*`, the rule is evaluated once per host;
otherwise once per service.

## Placeholders

`{host.ip}`, `{service.port}`, `{service.version}` … are filled from the same context.
Unknown placeholders are left as-is. The text is shown to the operator, never executed.

## Rules for rules

- Every suggestion needs a `why` and a `reference` (regola R6, R9).
- Only standard, documented, operator-run commands. **No exploit code or payloads.**
- Add a test in `tests/test_engine.py` asserting the rule fires on the intended state
  and not otherwise.
