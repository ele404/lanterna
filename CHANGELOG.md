# Changelog

All notable changes to the full version of Lanterna. The format follows
[Keep a Changelog](https://keepachangelog.com/); versions are the ones in
`pyproject.toml`. Dates are when the change was made, not released.

Everything here stays within the project's rules (see `BLUEPRINT.md`): offline,
rules-first, human-in-the-loop, no exploit code and no payloads.

## [Unreleased]
### Fixed
- LANT-03: `.gitignore` now excludes SQLite side files (`-wal`, `-shm`, `.sqlite`), nested
  result directories and tool output in any folder, matching the MVP; added a repository
  test that checks it. Synthetic fixtures under `tests/data/` stay tracked.
### Changed
- README states the air-gap guarantee more precisely: Lanterna opens no network connection of
  its own, but commands run through `lanterna run` are ordinary processes.

## [0.19.0] - 2026-12-23
### Added
- Two more Active Directory candidates, detection-first and methodology only:
  `ADCS-ESC-001` (enumerate AD CS templates with certipy, flag ESC misconfigurations) and
  `AD-ZEROLOGON-001` (CVE-2020-1472 on a Windows DC, non-destructive checker only, with an
  explicit warning that the exploit is destructive to the domain).

## [0.18.1] - 2026-12-23
### Changed
- Honest status in the `README` (the planned milestones P0–P8 are built) and a note in
  `config.example.toml` that the local LLM is optional, not a dependency.
- Added this changelog.

## [0.18.0] - 2026-12-23
### Added
- Active Directory attack-path rules, methodology only: `AD-ACCOUNTS-001` now names the
  concrete tools (GetUserSPNs.py / GetNPUsers.py / Rubeus) for Kerberoasting and AS-REP
  roasting; `AD-DELEGATION-001` (unconstrained/constrained/RBCD delegation);
  `AD-ACL-001` (dangerous ACEs via BloodHound); `AD-RELAY-001` (SMB signing off as an
  NTLM-relay path, Windows-only).
### Fixed
- A rule that applies to the whole host (AD, SMB) is no longer shown twice on a host with
  several matching ports, such as a domain controller on 88 and 389.

## [0.17.0] - 2026-12-23
### Added
- OSCP service rules, methodology only: DNS zone transfer, SNMP (`public` community), SMTP
  user enumeration, NFS exports / `no_root_squash`, LDAP anonymous bind, RDP enumeration
  plus BlueKeep (CVE-2019-0708, Windows-only, scanner-first), MSSQL (post-auth
  sysadmin/xp_cmdshell/linked servers) and WinRM.

## [0.16.1] - 2026-12-23
### Fixed
- With the model off (or in exam mode, or when it adds nothing), `suggest` no longer
  prints the `AI (verify)` notes left over from an earlier run.

## [0.16.0] - 2026-12-23
### Added
- Two deterministic cross-host correlations that previously only the local model found:
  `CORR-ACCT-001` (usernames enumerated on one host, to try on another's auth surfaces)
  and `CORR-NAME-001` (a share whose name echoes a share or web path on another host).

## [0.15.3] - 2026-12-23
### Changed
- The local model's notes must name a real host or service and read as a link, not a
  command; generic, repeated or command-shaped notes are dropped in code. The model now
  receives the detail of each finding (accounts, shares, paths), where the links live.
### Fixed
- `MSF-SMB-ETERNALBLUE` and the SMBv1 hint are limited to Windows: they no longer fire on
  a Samba server or a Linux host.

## [0.15.1] - [0.15.2] - 2026-12-23
### Fixed
- The sanitized report no longer leaked stored passwords, users, domain, addresses; the
  bash hook records the operator's commands, not itself.
- The database, raw copies and reports are created readable by the owner only (mode 600).
- CVE reference corrections (Webmin/MiniServ match, ProFTPD version ranges).
- The local Ollama backend ignores any proxy and refuses a non-local endpoint, so
  engagement data cannot leave the machine.

## [0.5.0] - [0.15.0] - 2026-12
### Added
- Initial build of the full product on top of the MVP, milestone by milestone (P0–P8):
  workspaces, parsers, the command/evidence journal, the confidence model and local CVE
  store, cross-host correlations, the optional local LLM seam, watch mode, the shell hook
  and the sanitized report. See `BLUEPRINT.md` for the milestones.
