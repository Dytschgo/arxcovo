# Arxcovo v1 Owner Feedback & Pin Policy

Intake route for issues found while running the [v1 Owner Test Kit](owner-test-kit.md) on the owner's Windows PC.

---

## Where to file feedback

Report each issue through either channel:

1. **GitHub issue** in `Dytschgo/arxcovo` with the label **`v1-feedback`** (if the `v1-feedback` label has not yet been created in repository settings, create it once or prefix the title with `[v1-feedback]`), **or**
2. **Direct message to the coordinator** (for example in the active coordinator thread) using the same fields below.

---

## Bug report template

Copy and fill in these six fields. **Never paste secrets or private identifiers** — no passwords, API tokens, `client.json` contents, DPAPI ciphertext, session cookies, CSRF tokens, raw SIDs, Windows usernames, hostnames, private IPs, or raw SQLite databases (`AGENTS.md`, `docs/service-install.md`). Use a fixed error token, sanitized status fields, and an evidence type or redacted relative path. Keep absolute owner paths, configuration, outputs containing private values, and raw logs local.

```markdown
### v1 feedback report

- **Pinned build SHA:** `<40-char SHA of the build actually tested; initial pin df94760138d25082c0d8dbaa9b57936fe0c2b94c>`
- **Checklist step:** `<e.g. M2.3, M6.1 (Foreground or Installed), SV.1, or Install step 4.2>`
- **What happened vs. what was expected:**
  - Expected: `<expected sanitized outcome or fixed status field>`
  - Observed: `<observed sanitized outcome or fixed status field; keep private values local>`
- **Exact error token or exit code:** `<e.g. arxd: service-owner-required (exit 4), HTTP 503 owner_dashboard_isolation_unverified, or MCP reason>`
- **Logs / evidence location (evidence type or redacted relative path only — keep absolute owner paths and raw logs local; never paste secrets):** `<e.g. CLI stderr, Windows System Event Log (Service Control Manager 7024/7031/7036), Activity feed row ID, or evidence/m2-mcp.jsonl>`
- **Severity guess:** `<P1 (correctness / security / data-loss / blocks v1 acceptance) | P2 (non-blocking defect) | P3 (marginal / intermittent / cosmetic)>`
```

### Where Windows diagnostics live

At pinned build `df94760138d25082c0d8dbaa9b57936fe0c2b94c`, `arxd` does **not** write a dedicated Windows service log file on disk (checked across `crates/arxd/src/`). Capture diagnostics locally from:

- **CLI / foreground stderr:** `arxd` emits fixed error tokens (`arxd: <token>`) and exit codes (`crates/arxd/src/main.rs`, `crates/arxd/src/service/owner_cli.rs`).
- **Windows Event Viewer → Windows Logs → System:** Service Control Manager (`SCM`) events `7024`, `7031`, and `7036` record service start/stop failures and recovery actions (`docs/g2-acceptance.md` § "Endpoint recovery and IPC refusal evidence").
- **Activity feed:** read sanitized rows via MCP `list_activity` or the dashboard Activity view; report only the row ID and fixed status fields (never attach `activity.sqlite3`).
- **Acceptance evidence directories on D:** (when running M2/G2/M4/M5/static VM suites), e.g., sanitized `m2-mcp.jsonl`, `g2-evidence.json`, or `acceptance.json` — cite only the evidence type or redacted relative path in public issues.

---

## Triage rule

Verbatim from `AGENTS.md` (owner, 2026-11-23; ADR 0056):

> Triage bugs by product impact (owner, 2026-11-23): a strange or intermittent failure that does not hold up a v1 feature or its acceptance check, or whose impact on the end product is marginal (the owner's wording), goes to docs/ROADMAP.md "Known issues / later release" with evidence if it cannot be fixed quickly; if it reddens main, quarantine that single case through the existing route. Correctness, security and data-loss bugs are fixed before merge.

In practice:
- **Correctness, security, and data-loss bugs** (and anything that holds up a non-deferred v1 feature or acceptance check) are fixed before merge.
- **Non-blocking strange or intermittent issues, or issues with marginal product impact** that cannot be fixed quickly are triaged to `docs/ROADMAP.md` under **Known issues / later release** with evidence (and single-case quarantined if they redden `main`).

---

## Test-install pin rule

1. **Your test install stays pinned.** `D:\ArxcovoOwnerTest\` and your installed Windows service or foreground test artifacts remain on the build SHA you pinned until you explicitly ask to move.
2. **Ratchet never touches your test install.** Ratchet hill-climb lanes continue merging measured PRs to `main`, but agents leave the owner checkout (`D:\ArxcovoOwnerTest\`), installed executable, dashboard tree, SCM registration, and `C:\ProgramData\Arxcovo\` untouched.
3. **Re-pinning happens only on green `main`, between sessions.** The coordinator proposes a new pin only from a `main` commit whose `main` CI run is completely green, includes the green `main` SHA, CI run, and a short changelog from the previous pin, and proposes it only between your test sessions.

---

## How a fix flows back

1. The coordinator files or assigns a normal **one-concern PR** on `main` with a meaningful regression test reproducing the reported failure (`AGENTS.md`).
2. The PR passes all required CI checks and receives an authoritative `agent-review` from an **independent reviewer** separate from the builder. Only the coordinator merges.
3. Once `main` CI on the merged commit is green, the coordinator proposes a **re-pin** (green `main` SHA, CI run, and short changelog since the previous pin) between your test sessions.
4. After you accept a re-pin proposal, follow **[Step 4.4 (Retained-state restart, same-pin re-install, re-pin & partial-install recovery)](owner-test-kit.md#step-44--retained-state-restart-same-pin-re-install-re-pin--partial-install-recovery)** and `docs/service-install.md` (§ "Windows service dashboard and owner-session profile (ADR 0086)" & § "Start, stop and reboot"):
   - Verify ownership and the old binary hash before mutating anything; stop immediately on foreign or ambiguous state.
   - Check out the new SHA cleanly in `D:\ArxcovoOwnerTest\src`, rebuild with the D: scratch prelude, and generate the new `BinarySha256` and `UiManifestSha256` receipt.
   - For an installed service re-pin, stop with the old binary (and uninstall with the old binary if service registration changed), move the old `dashboard` tree out before staging the verified replacement, replace `arxd.exe` by copy, re-install/start while preserving retained `C:\ProgramData\Arxcovo\` state, and complete post-start image/session/listener attribution before resuming testing.
   - Record the new installed binary hash and dashboard manifest digest locally before resuming testing.
