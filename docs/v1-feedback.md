# Arxcovo v1 Owner Feedback & Pin Policy

Intake route for issues found while running the [v1 Owner Test Kit](owner-test-kit.md) on the owner's Windows PC.

---

## Where to file feedback

Report each issue through either channel:

1. **GitHub issue** in `Dytschgo/arxcovo` with the label **`v1-feedback`** (if the `v1-feedback` label has not yet been created in repository settings, create it once or prefix the title with `[v1-feedback]`), **or**
2. **Direct message to the coordinator** (for example in the active coordinator thread) using the same fields below.

---

## Bug report template

Copy and fill in these six fields. **Never paste secrets** — no passwords, API tokens, `client.json` contents, DPAPI ciphertext, session cookies, CSRF tokens, raw SIDs, Windows usernames, hostnames, private IPs, or raw SQLite databases (`AGENTS.md`, `docs/service-install.md`).

```markdown
### v1 feedback report

- **Pinned build SHA:** `df94760138d25082c0d8dbaa9b57936fe0c2b94c`
- **Checklist step:** `<e.g. M2.3, M6.1, SV.1, or Install step 3.3>`
- **What happened vs. what was expected:**
  - Expected: `<expected behavior or output>`
  - Observed: `<actual behavior or output>`
- **Exact error token or exit code:** `<e.g. arxd: service-owner-required (exit 4), HTTP 503 owner_dashboard_isolation_unverified, or MCP reason>`
- **Logs / evidence location (local path only — never paste secrets):** `<e.g. CLI stderr, Windows System Event Log (Service Control Manager 7024/7031/7036), Activity feed row ID, or D:\ArxcovoOwnerTest\...>`
- **Severity guess:** `<P1 (correctness / security / data-loss / blocks v1 acceptance) | P2 (non-blocking defect) | P3 (marginal / intermittent / cosmetic)>`
```

### Where Windows diagnostics live

At pinned build `df94760138d25082c0d8dbaa9b57936fe0c2b94c`, `arxd` does **not** write a dedicated Windows service log file on disk (checked across `crates/arxd/src/`). Capture diagnostics from:

- **CLI / foreground stderr:** `arxd` emits fixed error tokens (`arxd: <token>`) and exit codes (`crates/arxd/src/main.rs`, `crates/arxd/src/service/owner_cli.rs`).
- **Windows Event Viewer → Windows Logs → System:** Service Control Manager (`SCM`) events `7024`, `7031`, and `7036` record service start/stop failures and recovery actions (`docs/g2-acceptance.md` § "Endpoint recovery and IPC refusal evidence").
- **Activity feed:** read sanitized rows via MCP `list_activity` or the dashboard Activity view; record only the row ID and fixed status fields (never attach `activity.sqlite3`).
- **Acceptance evidence directories on D:** (when running M2/G2/M4/M5/static VM suites), e.g., sanitized `m2-mcp.jsonl`, `g2-evidence.json`, or `acceptance.json`.

---

## Triage rule

Verbatim from `AGENTS.md` (owner, 2026-11-23; ADR 0056):

> Triage bugs by product impact (owner, 2026-11-23): a strange or intermittent failure that does not hold up a v1 feature or its acceptance check, or whose impact on the end product is marginal (the owner's wording), goes to docs/ROADMAP.md "Known issues / later release" with evidence if it cannot be fixed quickly; if it reddens main, quarantine that single case through the existing route. Correctness, security and data-loss bugs are fixed before merge.

In practice:
- **Correctness, security, and data-loss bugs** (and anything that blocks a non-deferred v1 feature or acceptance check) are prioritized for a fix before moving forward.
- **Strange, intermittent, or marginal issues** that cannot be fixed quickly and do not hold up a v1 feature or acceptance check are recorded in `docs/ROADMAP.md` under **Known issues / later release** with reproduction evidence (and single-case quarantined if they redden `main`).

---

## Test-install pin rule

1. **Your test install stays pinned.** `D:\ArxcovoOwnerTest\` and your installed Windows service / foreground test configuration remain on the current pinned build SHA (`df94760138d25082c0d8dbaa9b57936fe0c2b94c`) until you explicitly ask to move.
2. **Ratchet never touches your test install.** Ratchet hill-climb lanes continue merging measured PRs to `main`, but agents never modify `D:\ArxcovoOwnerTest\`, your installed `C:\Program Files\Arxcovo\` service, or `C:\ProgramData\Arxcovo\`.
3. **Re-pinning happens only on green `main`, between sessions.** The coordinator proposes a new pin only from a `main` commit whose `main` CI run is completely green, includes a short changelog from the previous pin, and proposes it only between your test sessions.

---

## How a fix flows back

1. The coordinator files or assigns a normal **one-concern PR** on `main` with a meaningful regression test reproducing the reported failure (`AGENTS.md`).
2. The PR passes all required CI checks and receives an authoritative `agent-review` from an **independent reviewer** separate from the builder. Only the coordinator merges.
3. Once `main` CI on the merged commit is green, the coordinator proposes a **re-pin** (new SHA + short changelog since the old pin) between your test sessions so you can check out the new SHA in `D:\ArxcovoOwnerTest\src`, rebuild, and retest at your own pace.
