# ADR 0079: Defer live M4 owner-host acceptance and dependent owner-host runs

Status: Accepted (owner decision, 2026-11-28, relayed through babysitter oversight). The owner deferred the live owner-host runs named in this decision, accepted that deferral, and directed work to continue on the other more important v1 items.

## Context

On 2026-11-28 the owner executed Steps 1–2 of the frozen owner M4 run sheet on real hardware (SHA-256 `98f7d0ea…`). Both Steps 1 and 2 passed. The run used three manual workarounds for bugs in the frozen helpers, and those frozen files were not modified.

`owner-elevated.ps1` (SHA-256 `29ac3552…`) passed a 63-character `-Description` to `New-LocalUser`, above the 48-character Windows limit, and called `Add-LocalGroupMember -Member` with a `SecurityIdentifier`, which PowerShell 7 does not bind. `init-non-elevated-prereqs.ps1` (SHA-256 `9177a9b3…`) called `Set-Acl` at medium integrity against protected, owner-private DACLs. A sweep caught a fourth site at line 1352 of that helper.

PR #415 (`626ac162`) fixes all four sites under `scripts/m4-stage/` (`owner-elevated.ps1`, `init-non-elevated-prereqs.ps1`, and `test-m4-stage-helpers.ps1`). The deterministic medium-integrity regression suite is 35/35. The frozen copies on disk stay the hashes above. Those helper fixes do not execute run sheet Steps 3–5.

## Decision

Live M4 owner-host acceptance (run sheet Steps 3–5) and the owner-host live runs that depend on it are **accepted as deferred (owner 2026-11-28)**. The dependent runs are live M5, the live static VM on the owner host, and the live Cloudflare tunnel. They are not v1 blockers.

Every affected path stays strictly **unverified on real hardware**. This decision records no pass for those paths. Steps 1–2 passing, with the three manual workarounds, is not M4 acceptance and is not a pass for Steps 3–5, live M5, the live static VM, or the live tunnel.

All frozen M4 stage artifacts remain on disk so the owner can run Steps 3–5 later: `D:\Temp\arx-m4-stage\*`, `D:\ArxcovoData\qualify\bin\*`, and `D:\ArxcovoData\qualify\stage\*`. Separate post-B2i static stage artifacts under `D:\ArxcovoData\qualify-static\bin\*` stay in place as well. This ADR does not change those files.

Remaining v1 engineering moves to work that this decision does not defer. That work is Mac mini and Linux host onboarding readiness for the hardware arriving about 2026-12-01, using the existing manual runbook, and the open v1 correctness and security known issues. PR #416 (`a6e7205c`, [ADR 0080](0080-linux-installed-cluster-service-boundary.md)) landed installed Linux cluster activation under standard rights. Root-only paths and real Linux systemd activation stay **unverified on real hardware**. A native read-only `arxd service preflight` subcommand is post-v1 ([docs/ROADMAP.md](../ROADMAP.md)). Closed PR #414 showed that an external Python reimplementation does not converge, and delegated oversight did not approve an advisory Python preflight. This decision does not start that subcommand, other post-v1 features, or the Night Orbit dashboard redesign.

## Consequences

- v1 does not wait on live M4 Steps 3–5, live M5, the live static VM on the owner host, or the live Cloudflare tunnel. [docs/ROADMAP.md](../ROADMAP.md) lists that deferral under Known issues / later release. [docs/PROGRESS.md](../PROGRESS.md) records the same status.
- No document may treat those paths as accepted or as passed. The label stays **unverified on real hardware**.
- The owner can still run Steps 3–5 later from the frozen sheet and stage tree. The repo copies under `scripts/m4-stage/` are the reviewed fixes. They are not a substitute for that live run.
- Steps 1–2 are recorded as passed on 2026-11-28 with three manual workarounds. The four helper bug sites are fixed in PR #415 with 35/35 deterministic medium-integrity regression tests. That PR left the frozen files unchanged.
- Builders continue non-deferred v1 work: Mac mini and Linux host onboarding readiness for the hardware arriving about 2026-12-01, using the existing manual runbook, and open v1 correctness and security issues. The native read-only `arxd service preflight` subcommand stays post-v1. Other post-v1 features and the Night Orbit dashboard redesign stay unstarted.
