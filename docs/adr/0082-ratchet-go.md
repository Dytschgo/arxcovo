# ADR 0082: Start the post-v1 ratchet

Status: Accepted (owner decision, 2026-11-29, relayed through babysitter oversight).

## Context

The owner judged that v1 work is far enough along to start post-v1 improvement. Remaining v1 engineering under ADR 0079 (Mac mini and Linux host onboarding readiness, open correctness and security issues) continues. Live M4 owner-host acceptance (run sheet Steps 3–5), live M5, the live static VM on the owner host and the live Cloudflare tunnel are accepted as deferred ([ADR 0079](0079-defer-m4-owner-host-acceptance.md)). Those paths stay **unverified on real hardware**.

The draft hill-climb plan from 2026-11-29 said nothing would start until all four Phase 0 gates were met. On 2026-11-29 the owner said: "Now it's time for the ratchet, let's go."

## Decision

[docs/RATCHET.md](../RATCHET.md) is the plan of record for post-v1 improvement work. The owner's go changes the draft rollout as follows:

1. **G1 is met** through the accepted deferral in ADR 0079. This is not a pass for any deferred path.
2. **G2 and G3 are prepared in parallel.** Agents get the installed service on this PC (G2) and the owner's main static VM (G3) ready to execute. G3, when met, means an Ubuntu web server on Docker Compose with an active backup policy and one tested restore. The owner steps are the deferred run sheet Steps 3–5, UAC prompts, and the Cloudflare token if services will be public. They go to the owner as one ordered list. No other lane waits for them.
3. **Phase 1 (G4) starts now.** It covers the scoreboard collectors, `metrics/baseline.json`, a `ratchet` CI check and a dashboard Health page. The `ratchet` check is advisory until the baseline has settled. Making it required is a later reviewed PR.
4. **Lanes A, B and C start first.** Lanes D, E and F start once the `ratchet` check is live. Until G2 and G3 are met, lanes use only CI, fixtures and clones, never the owner host's live service or a main static VM.
5. **Every iteration is logged** in `metrics/experiments.jsonl`, failed and reverted ideas included.
6. **Budget:** up to 3 builders and 2 reviewers per day. A lane whose fitness stays flat for 10 iterations stops and reports.

Everything in `AGENTS.md` still applies, including model routing, independent review, required checks, the three-failure rule, D: scratch, publishing off by default and the no-delete fence for static VMs and backups. Experiments never touch the main static VM. A change reaches it only after 24 hours on a canary. A change to settled design needs an ADR and owner approval.

## Consequences

- Post-v1 work is now allowed, but only as measured ratchet iterations. Other [ROADMAP](../ROADMAP.md) features still need their own owner decision.
- The frozen M4 run sheet (SHA-256 `98f7d0ea…`) and `D:\ArxcovoData\qualify\stage\` stay unchanged. The owner runs Steps 3–5 from them.
- [docs/PROGRESS.md](../PROGRESS.md) gets a Ratchet section, updated only through batched docs-only PRs. The owner gets a weekly digest with the fitness trend, top wins, reverted experiments and any decisions needed.
- The coordinator restores `ci-time-budget` as a required check after the first working v1, as recorded in AGENTS.md and the ROADMAP (owner 2026-11-25). Lane C's CI-speed work is measured against the same wall-time data.
