# Arxcovo Ratchet: the post-v1 hill-climb plan

**Goal:** after v1, agents keep making Arxcovo better: fewer bugs, faster CI, stronger tests, cleaner code and a more stable app. Every change has to be **measured**, and a change counts only if the numbers improve.

**Status:** active from 2026-11-29. The owner said "Now it's time for the ratchet, let's go." [ADR 0082](adr/0082-ratchet-go.md) records that decision and how it changes the rollout below.

**Owner go, 2026-11-29 (overrides the draft rollout where they differ):**

- G1 counts as met only through the owner's deferral. [docs/PROGRESS.md](PROGRESS.md) records that M4 acceptance has not passed, and live M4 Steps 3–5, live M5, the live static VM and the live Cloudflare tunnel are **accepted as deferred** ([ADR 0079](adr/0079-defer-m4-owner-host-acceptance.md)). That deferral is not a pass. Those paths stay **unverified on real hardware**.
- Agents prepare G2 and G3 in parallel with Phase 1 and get them ready to execute. Both need owner steps: the deferred M4 run sheet Steps 3–5, UAC prompts, and a Cloudflare token if services will be public. The coordinator gives the owner one ordered list of those steps. Other lanes do not wait for G2 or G3.
- Phase 1 (G4) starts now. The `ratchet` check stays advisory until the baseline has settled. The coordinator makes it required in a later reviewed PR.
- Lanes A, B and C start first. Lanes D, E and F start once the `ratchet` check is live. Lanes that measure the main static VM or this PC's installed service (A's live inputs, F) use only CI, fixtures and clones until G2 and G3 are met.
- Daily budget for ratchet iterations: up to 3 builders and 2 reviewers. This is a ratchet throughput limit, not a change to the AGENTS.md agent rules. Side work under the AGENTS.md routing (triage, CI scripts, docs) runs alongside on the side-work models.
- Owner decisions on 2026-11-29 ([ADR 0084](adr/0084-owner-gate-decisions-2026-11-29.md)) close interim G2 on a healthy logon-task start plus a smoke check, with no 48-hour soak. A real Windows service is still built. G3 gets a 270 GiB cap for its new volumes, and Calm Life is the first service on the main VM.
- The [G3 staging run sheet](g3-staging-run-sheet.md) covers the isolated contract-5 volumes, stock TEST, DNS recovery and the Docker evidence checklist.
- The frozen M4 run sheet (`D:\Temp\arx-m4-stage\DYLAN-RUN-SHEET.md`, SHA-256 `98f7d0ea…`) and `D:\ArxcovoData\qualify\stage\` stay unchanged. Steps 1–2 passed on 2026-11-28.

---

## Phase 0: Gates (all must be true before any hill-climbing)

> The owner go above overrides this rule: G2 and G3 are prepared in parallel, and lanes do not wait for them.

| Gate | Done when |
|---|---|
| G1 v1 complete | `docs/PROGRESS.md` shows M1–M6, static VMs and Cloudflare complete. Owner-deferred runs count only if they are marked "accepted as deferred". |
| G2 Installed here | `arxd` runs as an installed service on this PC with the dashboard reachable, and has run healthy for 48 hours with no crash or restart loop. |
| G3 Main static VM | An agent created the owner's **main static VM** through Arxcovo: an Ubuntu web server running Docker Compose. Its owner services are running, its backup policy is active, and a restore has been tested once. |
| G4 Baseline | All Phase 1 metrics have been measured once and committed as `metrics/baseline.json`. |

> **Honest note on G3:** a real static VM on this PC needs the VM path to work on real hardware. That means the deferred M4 run (Steps 3–5) and the static-VM qualification have to run first, about 2 hours with the owner at the PC. Publishing services to the internet also needs the Cloudflare token step. G3 therefore pulls those deferred runs back in.

---

## Phase 1: The hill (one scoreboard, one number)

All metrics are collected automatically, either in CI or by a nightly job on this PC, and published to the dashboard as a **Health** page.

| Area | Metric | Baseline → stretch target |
|---|---|---|
| Stability | `arxd` crash-free hours on this PC | measure → 30 days |
| Stability | Failed VM/agent operations per 100 (from the journal) | measure → < 0.5 |
| Stability | Main static VM uptime (external probe) | measure → 99.9 % |
| Flakes | Tests that fail and then pass on rerun (nightly N=20 runs) | measure → 0 for 30 days |
| CI | Main CI wall time, p50 and p90 | ~12 min → p50 < 5 min |
| CI | `windows_ci_tests_skipped` (recent maximum on ReFS) | 232 → 0 ([#533](https://github.com/Dytschgo/arxcovo/issues/533)) |
| CI | Minutes per week that main is red | measure → < 30 |
| Bugs | Open known issues weighted by severity (P1=10, P2=3, P3=1) | measure → 0 P1/P2 |
| Bugs | Time from bug report to merged fix | measure → < 24 h |
| Tests | Mutation score on the safety core (fences, custody, ACLs, egress) | measure → 80 % |
| Tests | Line and branch coverage (`cargo llvm-cov`) | measure → +15 points |
| Code | Clippy pedantic warnings, `unsafe` blocks, files over 2,000 lines | measure → halve each |
| Product | Dashboard p95 latency, VM clone-to-ready time | measure → −50 % |

**Fitness** = the weighted sum of the normalized metrics against `metrics/baseline.json`. The advisory `ratchet` check uses the base commit's collector to compare the PR head with the exact base commit's measured static metrics. The numeric guards fail when a metric worsens beyond its noise band. The known-issue guard compares ROADMAP entries and fails when a fixed entry is reopened or deleted, or when an existing open issue's severity increases. It reports newly recorded issues for review. The weighted open count still contributes to fitness and is measured for each new base. See [ADR 0083](adr/0083-ratchet-base-measurements.md) and the [collector rules](../tools/ratchet/README.md#fitness-and-pr-check).

---

## Phase 2: The loop (how agents hill-climb)

Each iteration is one small PR with one concern:

1. **Pick.** Take the candidate with the highest expected fitness gain per unit of cost from the backlog. The backlog combines ROADMAP known issues, scoreboard outliers and telemetry.
2. **Prove.** For a bug, write the failing test first (red). For speed, measure before the change.
3. **Change.** Make the smallest change that moves the metric.
4. **Measure.** Re-run the metric. Keep the change only if fitness goes up and no guarded metric regresses.
5. **Review.** An independent reviewer approves it, and the required checks are green. Neither rule changes.
6. **Log.** Record the idea, the result and the numbers in `metrics/experiments.jsonl`, failed ideas included, so no agent retries a known dead end.

**Experiment record.** Each line of `metrics/experiments.jsonl` is one JSON object for one iteration:

```json
{"date":"2026-11-30","lane":"C","pr":431,"idea":"cache cargo registry on D:","metric":"ci_wall_p50_s","before":720,"after":640,"kept":true,"builder":"sol-6.2-high","reviewer":"opus-5.5-high","notes":"3 main runs each side"}
```

**Who writes the line (coordinator, 2026-11-29).** The builder puts the experiment line in the PR description. The coordinator appends the lines to `metrics/experiments.jsonl` in batched docs-only PRs. Builder PRs do not edit the file. Every builder PR used to append its own line, and each merge then conflicted every open PR on this file.

`pr` is `null` when an idea was dropped before a PR. A reverted or dropped experiment keeps its line with `"kept":false` and a reason in `notes`. Lines are only ever added, never edited or removed. The Phase 1 collectors may add fields. They do not rename these.

**Parallel lanes**, three at first and up to six once things are stable:

| Lane | What it does |
|---|---|
| A. Bug hunter | Turns crashes, journal errors and dashboard errors on this PC and the main VM into reproduced tests, then fixes them. |
| B. Flake killer | Runs the nightly 20× test sweep. Fixes the root cause, or quarantines the case with an issue. |
| C. CI speed | Adds `sccache` on D:, `cargo nextest`, test sharding and smarter path filters, and moves slow live suites to a nightly job. |
| D. Code health | Splits the largest files, deletes dead code, tightens module boundaries. Mutation tests guard each step. |
| E. Test strength | Runs `cargo-mutants` on the safety core, adds property tests, and fuzzes the parsers (`cargo-fuzz`): MCP frames, config and enrollment JSON. |
| F. Real-world soak | Chaos tests on **a clone** of the main static VM: kill `arxd` mid-operation, fill the disk, cut the network, reboot. Recovery must succeed every time. |

---

## Phase 3: Guardrails (these never change)

- **The main static VM is never touched by an experiment.** Lanes work on clones or canaries. The main VM gets a change only after it has passed on a canary for 24 hours.
- Every rule in `AGENTS.md` still applies: independent review, nothing bypassing verify, all scratch on D:, no secrets, nothing touching LabManager or existing VMs, publishing off by default, and agents never deleting static VMs or backups.
- Settled design is not up for change: a structural change needs an ADR **and** owner approval.
- **Budget:** a daily cap on agent hours and CI minutes. When it's used up, the loop pauses until the next day.
- **Auto-stop:** if fitness stays flat for 10 iterations in a row, the lane stops and reports instead of grinding.
- **Weekly digest** to the owner: fitness trend, top 5 wins, reverted experiments and anything that needs a decision.

---

## Rollout

> The owner go above overrides this draft schedule.

| When | What |
|---|---|
| Week 0 | Close gates G1–G3: the deferred M4/static run, the install, and the main static VM created by an agent. |
| Week 1 | Build the scoreboard, the `ratchet` check, the Health page and `metrics/baseline.json` (G4). |
| Week 2 | Start lanes A, B and C (bugs, flakes, CI speed). They give the fastest visible wins. |
| Week 3+ | Add lanes D, E and F. Lanes keep running as long as fitness keeps climbing. |

## The "delusional" finish line

- CI under 5 minutes.
- No flaky test for 30 days.
- No open P1 or P2 bug.
- 80 % mutation score on everything that guards the owner's PC.
- `arxd` crash-free for 30 days.
- The main static VM at 99.9 % uptime.
- Any bug the owner reports fixed, reviewed and merged within 24 hours with no owner help.
