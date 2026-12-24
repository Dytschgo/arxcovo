# ADR 0100 Step 5 whole-path review: inventory and checklist

Prepared against main `cb138b26b` (refreshed from `5420d70f4` in Docs Batch 73).
**Step 5 is not ready to open.** One code gate in section 2 is still open: the D2-2
launch and B2 readiness join, `PUBLICATION_CLOSED` and the shipping credential history.
Statuses, line numbers and "absent" findings describe that commit unless a row says
otherwise, so re-check them at the commit under review.

**Record for the frozen commit `aa3f69eba` (2026-12-24):**
[step5-record-aa3f69eba.md](step5-record-aa3f69eba.md). It re-checks every row below at that
commit and holds the verdict. The text below stays as the history.

## 1. Purpose, scope and honesty boundary

Step 5 is the whole-path review between the Step 4 operator documents and Step 6, the
ELF and v5 package that carries [LH-07 and LH-08](linux-hosts-plan.md#ticket-map) to
Sentinel. [ADR 0100](adr/0100-linux-test-v1-composition-and-userspace-producers.md#steps-and-acceptance)
locks the order. Its step table stops at 3e. [PROGRESS](PROGRESS.md) records
"Step 5 whole-path review → Step 6 ELF + v5 package" (at `cb138b26b`, line 1169).

**Every installed Linux host, KVM, Sentinel, LH-07 and LH-08 path is
unverified on real hardware** until Step 6 qualification under
[Path A](adr/0088-homelab-agent-sudo-via-secret-cards.md). A Step 5 pass does not
change that label. It grants no authority to run anything on Sentinel.

**Path under review:** PID 1 service start → entry validation → ordinary bootstrap →
stage → P0, P1, P2, P3 → B1 actor → release → TEST dispatch → withdrawal, cleanup and
restart recovery.

**Rules for the review:**

- Record each check as `pass`, `refuse` or `unknown`. Only `pass` satisfies it.
  Missing, stale or ambiguous evidence is `unknown`.
- A Linux test that was only compiled or linked is an open gap
  ([PROGRESS](PROGRESS.md), at `cb138b26b`, line 1013). State the executed Linux test count.
- Reviewers work in separate threads from the builders and from each other. Model
  routing follows the active rules in [AGENTS.md](../AGENTS.md). B2 also needs a
  security review from a different model family than its builder.
- Open the Step 5 change as a draft PR first, so hosted Linux CI runs before review.

## 2. Pre-entry gate matrix (status at `cb138b26b`)

Open Step 5 only when every row is `Done` at one frozen commit. Rows marked
**Open** or **Pending** block that. At `cb138b26b` exactly one gate is open: the
[Step 3e launch and publication row](#the-only-open-pre-step-5-code-gate) below.
Every `Done` status is hosted CI, fixture or review evidence only, never hardware
evidence.

| Gate | Status | Evidence on main | Still needed |
| --- | --- | --- | --- |
| Proof 1: static SQLite | Done for build, loader and library tests | [Workflow](../.github/workflows/linux-static-sqlite.yml), [run 49612256777](https://github.com/Dytschgo/arxcovo/actions/runs/49612256777) (`workflow_dispatch`) on the D2-3 frozen commit `a4cc2b8ca` | The workflow is path-filtered. Dispatch it at the review commit. Privileged entry is not covered. |
| Proof 2: paired NSS | Done | Live pass [run 49608060771](https://github.com/Dytschgo/arxcovo/actions/runs/49608060771) on `a4cc2b8ca` | Nothing for the gate. It used synthetic accounts under software emulation (`accel=tcg,thread=single`) and gives no installed or hardware credit. |
| Proof 3: ELF entry | Done | Live pass [run 49608068776](https://github.com/Dytschgo/arxcovo/actions/runs/49608068776) on `a4cc2b8ca`, both shipping boots in one job. Built on [#956](https://github.com/Dytschgo/arxcovo/pull/956), [#957](https://github.com/Dytschgo/arxcovo/pull/957), [#964](https://github.com/Dytschgo/arxcovo/pull/964), [#970](https://github.com/Dytschgo/arxcovo/pull/970) and [#973](https://github.com/Dytschgo/arxcovo/pull/973) | Nothing for the gate. It ran on the pinned guest under software emulation and gives no installed or hardware credit. Installed paths are **unverified on real hardware** |
| D2-1 (`0xc1`) | Done | [#880](https://github.com/Dytschgo/arxcovo/pull/880). TEST closed | Nothing |
| D2-2 (`0x1c1`) | Done | Packaged [`arxd.service`](../packaging/linux/arxd.service) (`--unit-abi=d2-2`, `Delegate=cpu cpuset memory pids`), [`arx-lookup.service`](../packaging/linux/arx-lookup.service) and the [drop-in](../packaging/linux/50-arxcovo-standard-rights.conf). PRs [#991](https://github.com/Dytschgo/arxcovo/pull/991), [#992](https://github.com/Dytschgo/arxcovo/pull/992), [#993](https://github.com/Dytschgo/arxcovo/pull/993), [#994](https://github.com/Dytschgo/arxcovo/pull/994), [#996](https://github.com/Dytschgo/arxcovo/pull/996) and [#998](https://github.com/Dytschgo/arxcovo/pull/998) ([Batch 70](PROGRESS.md#docs-batch-70--main-9a728f3f4-2026-12-15) and [Batch 71](PROGRESS.md#docs-batch-71--main-a4cc2b8ca-2026-12-15)) | Nothing for the gate. Hosted CI and QEMU TCG evidence only: **unverified on real hardware** |
| D2-3 | Done, 7 of 7 items | [#1006](https://github.com/Dytschgo/arxcovo/pull/1006) records D2-3 on the frozen commit `a4cc2b8ca7ba0209d4cd122a907ffb0f8c5c2317` ([Batch 71](PROGRESS.md#docs-batch-71--main-a4cc2b8ca-2026-12-15)) | Nothing for the gate. The frozen commit is older than `cb138b26b`, so Step 5 must re-run the checks that apply at its own frozen commit. |
| Step 3c-1 | Done, with the Section 3 test closure landed | [#873](https://github.com/Dytschgo/arxcovo/pull/873); A1, A2 and B1 test closure in [#1010](https://github.com/Dytschgo/arxcovo/pull/1010) (`67709c5a3`, Claude `claude-opus-5-5` high cross-family R1 and merge-update PASS, zero production code change) | Section 3 records the executed tests. The final A1, A2 and B1 dispositions (`fixed` or `accepted again`) are **pending in Step 5** and belong to the whole-path reviewers. |
| Step 3c-3 | Done: deferral closed | [#875](https://github.com/Dytschgo/arxcovo/pull/875) (V23, journal, offline settlement), recovery tests [#892](https://github.com/Dytschgo/arxcovo/pull/892). Installed-create Tx 1 and Tx 2: [#1011](https://github.com/Dytschgo/arxcovo/pull/1011) (`f22970070`): `NoStorageAdmission` replaced, `#[cfg(test)]` removed from [`SupervisorJournal::bind`](../crates/arxd/src/vm/linux_storage/native/installed/custody/journal.rs#L127), unlocked ARXQ pair bind and ack, Tx 2 bound-grant, epoch and checkpoint recheck. LH-08 `open_restart_media` and `Request::Restart` custody: [#1012](https://github.com/Dytschgo/arxcovo/pull/1012) (`cb138b26b`). Claude `claude-opus-5-5` high cross-family R1 PASS on both | Nothing for the gate. Re-check at the review commit. **Step 6 carries the external root resource provisioner contract** ([#1011](https://github.com/Dytschgo/arxcovo/pull/1011) review nit 1): the in-repo manager handles `BindClone` (`helper/responder.rs:261-293`), while the external provisioner must implement `BoundObserver` (supplying the bound observer grant with `setup` consumed by `helper/stock/observer.rs:33-44,118-119`), `RetireAdmission` and `CloneMedia` (`helper/resource.rs:76-102,145-188`). Without baseline provisioning, manager startup (`responder.rs:165-169`) and admission provisioning (`responder.rs:563-571`) refuse before Tx 1; with an otherwise functional provisioner missing the new commands, a production create fails closed after Tx 1 (during `BindClone` if `BoundObserver` `setup` or `RetireAdmission` is missing, or at `CloneMedia` in `session/create.rs:168-180`) into `preparing` plus `recovering`, permanently fencing the writer until daemon restart (nit 3). Hosted CI only: **unverified on real hardware**. |
| V24 private LH-03 reservation | Done | [#881](https://github.com/Dytschgo/arxcovo/pull/881) | Nothing |
| Step 3c-2 (B2) | Done | [#998](https://github.com/Dytschgo/arxcovo/pull/998) (`b11fed5ee`): `attest_accepted`, `owner_custody/service.rs` and the caller census in [`test_linux_owner_custody.py`](../tools/ci/authority-fence/test_linux_owner_custody.py). Separate Claude `claude-opus-5-5` high security review R2 and R3 PASS | Re-run the authority-fence suite and the caller census at the review commit (Section 4) |
| Step 3d (actor proxies and server) | Done | [#1007](https://github.com/Dytschgo/arxcovo/pull/1007) (`f2799b610`): `Produce`/`Media` verbs, `MAX_FDS = 6`, actor proxies replacing `NoMedia` and `UnavailableGuestProducers`, the service producer server, M1 `ActorCgroup::open` placement. Claude `claude-opus-5-5` high cross-family review R1, R2 and the merge-update PASS. The authenticated held-VM restart-media reopen landed afterwards in [#1012](https://github.com/Dytschgo/arxcovo/pull/1012) (`cb138b26b`) | Step 5 confirms that #1007 and #1012 together meet the Step 3d acceptance requirement for authenticated, drained restart-media handles ([owner decision 2026-12-10](PROGRESS.md#owner-decisions-recorded-2026-12-10)); this refresh did not re-check it. Every installed-actor path remains **unverified on real hardware** |
| Step 3e (stock-Arch producers) | Done in code, **Open: launch and publication gate** (the only open pre-Step-5 code gate) | [#1008](https://github.com/Dytschgo/arxcovo/pull/1008) (`5420d70f4`): `StockAllocatorIssuer`, `StockGroupQuota` with the confined `GroupQuotaObserver` and the `ext4_mount` quota view exception, `StockTrimPolicy` with the narrow `/usr/bin/mount` and `/bin/mount` grammar, and `HostStorageProducers::stock()` and `stock_writer()` wiring. [`provisioning.rs`](../crates/arxd/src/vm/linux_storage/native/provisioning.rs) was blob `d4b1fbe3163a373fb388fed5764d7b8dd55dcec7`, the exact approved blob, at `5420d70f4`; #1047 changed it later (see section 4). Claude `claude-opus-5-5` high R1 PASS | **Remaining for Step 5:** see [the only open code gate](#the-only-open-pre-step-5-code-gate) below. Review nits N1 to N4 go to Sentinel: see [the readiness runbook](sentinel-test-vm-readiness.md#effective-limits-data-mount-and-workload-separation). |
| Step 4 operator documents | Done | [#1009](https://github.com/Dytschgo/arxcovo/pull/1009) (`e8fdd0cc6`, independent Codex `gpt-6.3-astra` high R1 FAIL then R2 PASS): [readiness runbook](sentinel-test-vm-readiness.md), [operator evidence](linux-test-operator-evidence.md), [path collector](../scripts/sentinel-installed-paths.py), and [ADR 0099](adr/0099-installing-owner-linux-test-custody.md) **Accepted** (Step 4) | Re-check these at the Step 5 commit. They carry no authority to run anything on Sentinel. |

### The only open pre-Step-5 code gate

At `cb138b26b` all four items still refuse. They are one gate: Step 3e's production
join and ADR 0101's publication rule. Nothing in #1009 to #1012 touched them.

**Owner decision 2026-12-16
([Option 2: keep the check](adr/0101-limited-root-service-handshake.md#step-5-shipping-credential-history-gate-option-2-2026-12-16)).**

- **Step 5 builds it.** Wire `require_actor_launch()`, `registered_pair()` and
  `join_issuer_ready()`, and add the fail-closed deployment-side shipping-record pin
  verifier. The record is bound to the exact image, closure, environment and policy
  digests. Missing, mismatched and CI-only fixture records are refused.
- **TEST stays closed** until the Step 6 Sentinel shipping trace produces a matching
  shipping record under Path A one-use secret cards. The Step 6 runbook plans them card
  by card, and Dylan authorizes each one.

The decision is not an implementation. The table below still describes `cb138b26b`, the
row stays **Open** until the code and tests land, and nothing here grants Sentinel or
root authority.

| Item | Where at `cb138b26b` | State |
| --- | --- | --- |
| D2-2 launch in place of `require_actor_launch()` | [`launch.rs:996`](../crates/arxd/src/service/linux_test_installed/launch.rs#L996) calls `unix::bootstrap::require_actor_launch()?` | Refuses |
| `registered_pair()` | [`compose.rs:414`](../crates/arxd/src/service/linux_test_installed/native/compose.rs#L414) | Returns "no registered M1 pair for ... until Step 3e" |
| B2 readiness join `join_issuer_ready()` | [`peer.rs:690`](../crates/arxd/src/service/linux_test_installed/peer.rs#L690) | Bails with `PUBLICATION_CLOSED` |
| `PUBLICATION_CLOSED` | const at [`issuer_ready.rs:68`](../crates/arxd/src/service/launch/issuer_ready.rs#L68), applied by `publication_gate()` ([`compose.rs:308`](../crates/arxd/src/service/linux_test_installed/native/compose.rs#L308)) | Keeps TEST publication closed |
| ADR 0101 "Shipping credential history before deployment" | [acceptance row](adr/0101-limited-root-service-handshake.md#acceptance), moved to the Step 5 / TEST-open gate by the [2026-12-14 D2-3 amendment](adr/0101-limited-root-service-handshake.md#d2-3-check-list-2026-12-14) | Not yet qualified |

No other pre-entry row is open. Step 5 is still **not signed off** (Section 5).

Dispositions for these [ROADMAP](ROADMAP.md#known-issues--later-release) entries
(line numbers are as of `cb138b26b`; `docs/ROADMAP.md` is unchanged since `5420d70f4`):

- **Line 44, ADR 0101 Arch-guest rows:** deferred to Linux hardware under option C
  (owner 2026-12-11). Step 5 lists them as "deferred to Linux hardware
  qualification, unverified on real hardware" and does not close them.
- **Line 27, paired NSS unit hardening:** the production lookup unit's
  hardening landed in [#975](https://github.com/Dytschgo/arxcovo/pull/975)
  (`0be3c0baf`) and is part of [`arx-lookup.service`](../packaging/linux/arx-lookup.service).
  The three frozen proof units and the `stage.py` comment remain optional and
  deferred.
- **Line 46, Step 3c-1 fix 7 comments:** fixed in
  [#967](https://github.com/Dytschgo/arxcovo/pull/967) (`322de8752`). Nothing
  remains for Step 5.

## 3. Mandatory re-assessment: Step 3c-1 fix 8 A1, A2 and B1

[ROADMAP](ROADMAP.md#known-issues--later-release) lines 48–50 require this. The owner
accepted all three on 2026-12-11. Here B1 is the fix 8 item, not the ADR 0101 actor
attestor. ROADMAP line numbers come from the recording commit `432abaa55`. Each
`release.rs` range has since moved down by 8 lines.

| Item | Recorded range → range at `cb138b26b` (`release.rs` is byte-identical to `3473f9958`; the `runtime.rs` anchors are re-measured) | Questions to answer | Existing tests and the gap to close |
| --- | --- | --- | --- |
| **A1**: clock withdrawal skipped before shutdown | 564–569 → [572–577](../crates/arxd/src/service/linux_test_installed/release.rs#L572-L577). Hook: [`open.rs`](../crates/arxd/src/service/linux_test_installed/runtime/open.rs#L92-L104). Shutdown: [`stop_accepting`](../crates/arxd/src/service/linux_test_installed/runtime.rs#L1142) | If either `try_lock` fails, is admission still sealed by the grant close and `closed` flag? Can any checkpoint commit between the skip and shutdown? Can shutdown cancel the only observer and still report the selection closed? | [`clock_failure_waits_for_admitted_checkpoint_before_closing_release`](../crates/arxd/src/service/linux_test_installed/runtime/clock_fence.rs#L120) covers an admitted checkpoint. **Closed by [#1010](https://github.com/Dytschgo/arxcovo/pull/1010):** `fix8_a1_clock_skip_then_shutdown_recovers_on_reopen` (Section 3.1). |
| **A2**: failed inverse write is not retried by the observer | 567–569 → [575–577](../crates/arxd/src/service/linux_test_installed/release.rs#L575-L577). 393–400 → [401–408](../crates/arxd/src/service/linux_test_installed/release.rs#L401-L408). 694–699 → [702–707](../crates/arxd/src/service/linux_test_installed/release.rs#L702-L707) | With the durable row still `active` and no pending row, is every admission path refused for the rest of the service lifetime? What do the in-memory pending value and [`poll_release_health`](../crates/arxd/src/service/linux_test_installed/runtime.rs#L723) do? Does a successor refuse until the inverse completes? | [`inverse_write_failure_reopens_pending_until_drain_and_readback`](../crates/arxd/src/service/linux_test_installed/release/tests.rs#L332) covers the revoke path. **Closed by [#1010](https://github.com/Dytschgo/arxcovo/pull/1010):** `fix8_a2_failed_witness_inverse_stays_fenced_until_reopen` (Section 3.1). |
| **B1**: poisoned lock can leave the selection visibly selected | 933–940 → [941–948](../crates/arxd/src/service/linux_test_installed/release.rs#L941-L948). 518–528 → [526–536](../crates/arxd/src/service/linux_test_installed/release.rs#L526-L536) | Does every consumer of the visible selection pass through a gate that refuses after poison? What can a caller still read or dispatch? Do not claim selection closure for this case. | [`panicking_revoke`](../crates/arxd/src/service/linux_test_installed/release/tests/revoke_priority.rs#L246) covers waiting holders. **Closed by [#1010](https://github.com/Dytschgo/arxcovo/pull/1010):** `fix8_b1_poison_preserves_visible_selection_but_refuses_dispatch_until_reopen` (Section 3.1). |

For all three, confirm two properties at the review commit:

1. **No post-closure commit.** Start from the
   [withdrawal tests](../crates/arxd/src/service/linux_test_installed/release/tests/revoke_priority/withdrawal.rs)
   (passive, foreground and unresolved custody), then re-check the closure in
   [3.1](#31-test-closure-landed-in-1010-disposition-still-step-5s). Repeat for
   every commit and effect edge added by 3d, 3e, #1011 and #1012.
2. **Startup reconciliation.** [`ReleaseGate::open`](../crates/arxd/src/service/linux_test_installed/release.rs#L425)
   turns an `active` row without a pending row into a
   [`startup_recovery` obligation](../crates/arxd/src/service/linux_test_installed/release.rs#L1064-L1076)
   (recorded as 1056–1068). Show that the new runtime runs it and keeps TEST closed
   until drain, restoration and readback are confirmed.

Record each item as fixed, or as accepted again with its rationale. A post-closure
commit or a missed reconciliation blocks Step 5.

### 3.1 Test closure landed in #1010 (disposition still Step 5's)

[#1010](https://github.com/Dytschgo/arxcovo/pull/1010) (`67709c5a3`) added the three
regression tests below in
[`reassessment.rs`](../crates/arxd/src/service/application/tests/local_intake/installed_vm/withdrawal_order/reassessment.rs).
Each keeps the original unexpired grants and strict peer across the failure, shuts the
runtime down, reopens the same three journals under a new service invocation and runs
the `startup_recovery` proof: TEST stays closed through an unresolved live phase, a
failed restore, a wrong preimage and an untracked readback, and a fresh reservation
succeeds only after drain, restoration and readback. The storage-probe and
records-fencing helpers compile only for Linux x86_64 (`gnu` or `musl`), so the edge
coverage ran only on hosted `ubuntu-latest`. All three tests **executed** there
([job `152950279931`](https://github.com/Dytschgo/arxcovo/actions/runs/49658472171/job/152950279931)
on `31b1226b9`: 4,556 passed, 47 skipped; the merge-update head `5c8667661` reports the
same summary in [run `49661907362`](https://github.com/Dytschgo/arxcovo/actions/runs/49661907362)).
The 47 skipped tests did not run and include the `#[ignore]` sysfs fixture.

| Item | Executed test | What it shows |
| --- | --- | --- |
| A1 | `fix8_a1_clock_skip_then_shutdown_recovers_on_reopen` (both lock variants: a held release hold, or the held selection writer) | The `try_lock` skip is forced and proved (selection still `permits_public`, no in-memory pending). Admission is still sealed by the grant close and `closed` flag: no checkpoint commits, and the 3d and 3e probes and every MCP call refuse. The journal stays `active` with no pending row through drain, then `startup_recovery` closes it on reopen. |
| A2 | `fix8_a2_failed_witness_inverse_stays_fenced_until_reopen` | A trigger aborts only the `witness_loss` pending insert. Two `poll_release_health` retries restore but cannot complete, so the row stays `active` and everything stays refused until shutdown and reopen run `startup_recovery`. |
| B1 | `fix8_b1_poison_preserves_visible_selection_but_refuses_dispatch_until_reopen` (both lock variants) | The writer stays poisoned, `selection.is_closed()` stays false and `permits_public` stays true after two polls. The test makes no selection-closure claim. Every consumer, admission path and 3d or 3e edge still refuses; reopen then recovers. |

3d and 3e edge coverage in the same tests: `assert_records_fenced` (released
`held_immutable`, `birth_media` and `launcher` refuse while generation-only reads still
succeed, then every verb refuses and `total_changes` is unchanged) and
`arm_storage_probe` (after withdrawal, `PublishedWriter::withdraw` and `dispatch` refuse,
the `perform_guarded` recheck refuses before any packet and the guarded `confirmed=1`
update refuses).

[#1010](https://github.com/Dytschgo/arxcovo/pull/1010) changed no production behavior
(its `crates/arxd/src` edits are all `#[cfg(test)]`). The review nits were that
`RuntimeRelease` has no live positive control through the runtime adapter, that A1's "no
observer yield" assertion relies on current-thread scheduling, and that the
`assert_dispatch_closed` doc comment overstates its replay. They are not blockers.
**The final A1, A2 and B1 dispositions (`fixed` or `accepted again`) and the Section 5
fields stay `unknown` until the Step 5 whole-path reviewers record them.** The tests are
in-process fixtures, so the real helpers, KVM and Sentinel paths remain
**unverified on real hardware**.

## 4. Whole-path security, freeze and fence audit

### Authority fences and reviews

- [ ] Run the [authority-fence suite](../tools/ci/authority-fence) on Linux x86-64:
  `python3 -I -B -m unittest discover -s tools/ci/authority-fence -p 'test_*.py'`.
  The hosted-CI gap for its Linux-only compiler probes is **closed**:
  [#972](https://github.com/Dytschgo/arxcovo/pull/972) (`0b9801dfe`) added the
  `authority fence (ubuntu-latest)` job, which passed in 4m 15s
  ([job 151380913480](https://github.com/Dytschgo/arxcovo/actions/runs/49208024858/job/151380913480)).
  Record that job's result at the review commit.
- [ ] Pass the Windows [compile-fail gate](../tools/ci/authority-fence/check.py)
  (`check.py`) in CI at the review commit.
- [ ] Confirm the 3c-2 probes and the masked caller census from
  [ADR 0100](adr/0100-linux-test-v1-composition-and-userspace-producers.md#steps-and-acceptance)
  exist and pass. [#998](https://github.com/Dytschgo/arxcovo/pull/998) added `attest_accepted` and the masked caller census to
  [`test_linux_owner_custody.py`](../tools/ci/authority-fence/test_linux_owner_custody.py).
  Re-run both at the review commit and record the executed result.
- [ ] Diff the frozen set against base `1f1289745be9060d2bfbfe4ccf9d79963344b4ab`:

  ```sh
  c=crates/arxd/src/vm/linux_test_admission/owner_custody
  s=crates/arxd/src/vm/linux_storage/native
  git diff 1f1289745be9060d2bfbfe4ccf9d79963344b4ab -- \
    $c/native.rs $c/native $c/fixtures.rs \
    $s/owner_authority.rs $s/provisioning.rs
  ```

  It was empty at `3473f9958`. At `cb138b26b` it is not: `native.rs`,
  `native/installed.rs`, `native/scope.rs` and `provisioning.rs` differ (4 files,
  +145/−23, B2 and Step 3e). The set is identical at `5420d70f4`, so #1009 to #1012
  did not touch any frozen path (`git diff --stat 5420d70f4 cb138b26b` over the same
  paths is empty). Only the rows of the
  [ADR 0101 exception](adr/0101-limited-root-service-handshake.md#exact-exception-to-the-freeze)
  may differ, so Step 5 re-maps every hunk to a row at its own frozen commit. Mapping
  at `cb138b26b` (`git diff -U0` hunk positions are base-file lines, mechanically read
  from `git diff 1f1289745be9060d2bfbfe4ccf9d79963344b4ab..cb138b26b7755989f129f99ee6b8f3b7beda0143`):

  | Changed file | Hunks (base line) | ADR 0101 exception row |
  | --- | --- | --- |
  | `native.rs` | 148 (insert before the row's first line), 151, 153, 160 | `InstalledIssuer::child` 149–160 (A): the use-time `ChildUse::begin` bracket, the guarded registry lock and the `complete` check at return. The `InstalledIssuer::open_installed` 68–69 row has **no hunk** (permitted, unused). |
  | `native/installed.rs` | 62 | `Channel` 60–63 (A): the `link` field. |
  | `native/installed.rs` | 80, 83 | `ServiceAuthority::connect` 72–85 (A): `ChannelLink::bind`. |
  | `native/installed.rs` | 89, 100, 102, 109 | `ServiceAuthority::exchange` 87–110 (A): `begin`, bounded `try_lock` wait, `arm`, `wire`, `complete`. |
  | `native/scope.rs` | 78 | `KernelScopeObserver::pidfds` 78: the protected `ScopeSource`. |
  | `native/scope.rs` | 87 | `open_installed` 82–88: `ScopeSource::registered()`. |
  | `native/scope.rs` | 96 | `open_for_test` 96 only: passes `None`. |
  | `native/scope.rs` | 103, 125, 135, 143 | `open_with` 98–104, 124–125, 132–145: the `source` parameter, `check_record`, the original service pidfd. |
  | `native/scope.rs` | 175, 181, 192, 211 | `observe_live_scope` 175–212: `ScopeHook::capture`, the registered-source service sample, and the grant re-read and `at_return` check. |
  | `provisioning.rs` | 34, 82–91, before 383 | [Step 3e quota view exception](adr/0101-limited-root-service-handshake.md#step-3e-quota-view-exception-2026-12-12): `pub(super) mod mounts`, the single mount-info read with the pinned quota view, and the extracted `pub(super) fn mountinfo()`. Blob `d4b1fbe3163a373fb388fed5764d7b8dd55dcec7`, the required post-3e blob. |

  At `0f888f5c9` (2026-12-24) the frozen set differs from the base in 5 files (+218/−29).
  The rows above still hold, except for the `provisioning.rs` row, which this table
  replaces. Unchanged from the base: `fixtures.rs`, `owner_authority.rs` and, under `native/`, `child.rs`,
  `endpoints.rs`, `tests.rs`, `transfer.rs`, `transfer/tests.rs` and
  `transfer/tests/fixture.rs`. Changed or added since
  `cb138b26b`:

  | Changed file | Hunks (base line) | ADR 0101 exception row |
  | --- | --- | --- |
  | `native/installed.rs` | 208, 294 | [`O_PATH` exception, #1032](adr/0101-limited-root-service-handshake.md#pre-freeze-owner_custody-o_path-exception-pr-1032-2026-12-16), approved by the babysitter on 2026-12-16. Confirmed by the owner on 2026-12-24, after the fact. |
  | `native/installed/tests.rs` | 232 | The regression test for #1032, in a second frozen file. Confirmed by the owner on 2026-12-24, after the fact. |
  | `provisioning.rs` | 34; after 91 | Step 3e quota view exception, still as approved. |
  | `provisioning.rs` | 82–87, 109–113, 390 | **Merged without an approved row.** [#1047](adr/0101-limited-root-service-handshake.md#provisioningrs-change-pr-1047-2026-12-17-confirmed-by-the-owner-after-the-fact) changed the file to blob `48b836429e261f6eb85895bd5b8088cbc60ed434` and removed the Step 3e `mountinfo()` helper. Confirmed by the owner on 2026-12-24, after the fact. |

  Step 5 still has to verify, at its own commit, that no hunk falls outside these rows
  and that the stop-rule lines (for example `native/installed.rs:239–269` and the
  credential checks at `provisioning.rs` base lines 354–366) are byte-identical. At
  `0f888f5c9` both are: the nearest hunks are at base lines 208 and 294 in `installed.rs`,
  and at 109–113 and 390 in `provisioning.rs`. `owner_custody.rs` and the new `owner_custody/service.rs` are not frozen.
  Review them with B2.
- [ ] Independent product/code review and a separate cross-family security review of
  B2, and the recorded helper and IPC security review of 3c-1.

### ELF entry and static images

- [ ] Run [`verify_entry.py`](../tools/ci/entry_verify/README.md) on the shipping bytes
  of both `arxd` and `arxcovo-b1`, with the gate symbol and role tokens from Proof 3
  PR 2: `python3 -I -B tools/ci/entry_verify/verify_entry.py BINARY --json`.
- [ ] Source-review what the tool states it cannot prove: register-relative accesses,
  and which validation precedes each success edge.
- [ ] Pass both verifier test modules, with `ARX_ENTRY_VERIFY_REQUIRE_ELF=1` on Linux.
- [ ] Pass the Proof 3
  [vectors](adr/0101-limited-root-service-handshake.md#owner-decision-2026-12-13-d2-2-proof-3-entry-grounding-a1-and-b1)
  and six lifecycle cases on the pinned `systemd v259.5` guest.
- [ ] Run [`run-static-sqlite.py`](../scripts/run-static-sqlite.py) (static PIE, musl
  loader body, VFS slots, matching SQLite archives) with
  [`check-bound-sqlite.py`](../scripts/check-bound-sqlite.py), as described in
  [dev-scratch](dev-scratch.md#adr-0101-static-sqlite-checks-on-linux).
- [ ] No `PT_INTERP`, `DT_NEEDED`, NSS plugin or external loader in either image.
  Unit, drop-in, ABI, argv, environment and both images are pinned to one release,
  including interrupted upgrade and rollback.

### Capability and credential envelope

Source: [strict mask predicates](adr/0101-limited-root-service-handshake.md#strict-mask-predicates)
and the [privileged interval](adr/0101-limited-root-service-handshake.md#privileged-interval-and-independent-evidence).

- [ ] Installed supervisor bound is exactly `0x1c1` in the
  [drop-in](../packaging/linux/50-arxcovo-standard-rights.conf), service entry, every
  TID census, setup, cleanup, readiness, the storage helper peer check and
  [artifact test](../scripts/test-service-artifacts.py). The build broker stays `0xc1`.
  Mixed binary and unit pairs refuse before any worker thread.
- [ ] Main thread clears E8 (effective bit 8). The ordinary bootstrap strips E8 and P8
  ([`strip_setpcap`](../crates/arxd/src/service/unix/bootstrap.rs#L391)). Only the
  eligible main TID keeps P8 until the one B1 launch closes.
- [ ] NNP=1 everywhere. Zero initial securebits is validated. The inherited seccomp
  filter denies securebits changes, KEEPCAPS enable and ambient raise on every ABI.
- [ ] B1 goes `0x1c1` → `0x1c0` → five zero sets, verified before and after the held-fd
  exec. Actor, writer, observer, guest and QEMU threads hold five zero sets and the
  exact groups.

### ACLs, listeners and enrollment publication

Source: ADR 0101 [(a)](adr/0101-limited-root-service-handshake.md#a-enrollment-publication-and-b2)
and [(b)](adr/0101-limited-root-service-handshake.md#b-service-listener-and-private-runtime).

- [ ] `ARXENRL1` record is root:root `0440` with the exact raw ACL, published by sync,
  rename and parent sync
  ([`publish`](../crates/arxd/src/service/linux_test_installed/filesystem.rs#L493),
  [`verify_enrollment`](../crates/arxd/src/service/linux_test_installed/filesystem.rs#L539)).
  B2 detects a byte-identical replacement.
- [ ] `service/` is `0710` and `actor.sock` is `0620`, with no default ACL
  ([`bind`](../crates/arxd/src/service/linux_test_installed/filesystem.rs#L447)).
- [ ] `registration/` is `0700` and `launch.sock` is `0600`, both root:root. This B1
  listener was absent at `3473f9958`. The `registration` and `launch.sock` names are
  defined in `filesystem.rs`. This refresh did not re-measure the production
  listener, so verify it at the review commit.
- [ ] No listener descriptor is stored in PID 1 in v1. ADR 0101's
  [2026-12-14 Option B](adr/0101-limited-root-service-handshake.md#no-listener-descriptor-store-in-v1-2026-12-14)
  replaced the earlier four-slot-per-name `FDSTORE` design: `FileDescriptorStoreMax=0`
  and the inherited descriptor set exactly `{0, 1, 2}`. The supervisor holds the parent,
  pathname pin and record in process, and they end with the activation. Verify
  `FileDescriptorStoreMax=0` in the loaded unit and the `{0, 1, 2}` set at entry. Still
  verify one installation lock, safe recovery after a crash, and disputed leaves left
  unchanged.

### Storage and quota fences

- [ ] [V23](../crates/arxd/src/store/vm/linux_test.rs#L144) and
  [V24](../crates/arxd/src/store/vm/linux_test/qualification.rs#L25) migrate fresh and
  old stores. The ADR 0100 3c-3 crash, reopen, refusal and scope-reuse cases run.
- [ ] Missing producers refuse with `AllocatorUnavailable` before any listener. After
  [#1008](https://github.com/Dytschgo/arxcovo/pull/1008) `stock()` (manager roles,
  allocator, trim) and `stock_writer()` (allocator; separate confined observer serves
  quota) attempt stock construction and can still return `None`, so show the refusal
  still holds when stock construction returns `None` or a build or host lacks a stock
  producer, and that the quota view exception applies only to the pinned read-only
  ext4 view (nit N1 covers its mount namespace on Sentinel).
- [ ] Btrfs: `exclusive_operation` reads `none` on both sides of the sample. A paused
  balance counts as active. A bind-mounted leaf on another sysfs mount yields
  [`Balance::Unknown`](../crates/arxd/src/vm/linux_storage/native/owner_authority/metadata.rs#L29).
  Metadata margin and outer reserve are recorded.
- [ ] Ext4 group quota: hard byte and inode limits through the enrolled read-only view.
  Third aliases and wrong peer, group or capability fields refuse.
- [ ] [Trim exclusion](../crates/arxd/src/vm/linux_storage/native/provisioning/trim.rs#L28):
  `nodiscard`, timer and job inventory, and a stable thread roster. Failed queries
  refuse.
- [ ] No-delete fence: agents cannot delete static VMs or backups
  ([tests](../crates/arxd/src/mcp/vm/tests/delete_fence.rs)). Disputed custody keeps
  its charge and objects, and each charge is discharged at most once.

### Privacy and Path A hygiene

- [ ] No secrets or private owner data in source, logs, receipts, MCP responses, CI
  output or the sign-off record. MCP arguments are validated and reads are bounded.
- [ ] Public publishing stays off.
  [TEST enrollment](../crates/arxd/src/service/linux_test_vm_enrollment.rs#L112)
  refuses `allow_publishing`.
- [ ] Every root step follows the owner-approved path in
  [ADR 0088](adr/0088-homelab-agent-sudo-via-secret-cards.md) and
  [ADR 0093](adr/0093-sentinel-scoped-passwordless-sudo.md) as they stand when the step
  runs. Step 5 authorizes no root step and no card. Present state: the
  [amendment of 2026-12-21](adr/0093-sentinel-scoped-passwordless-sudo.md#amendment-2026-12-21-session-2-single-approval-runner).
  The Session 2 design is being revised with the owner. (Reworded on 2026-12-24. The row
  used to demand one secret card for every root step.)
- [ ] Offline collector tests pass:
  `python3 -I -B -m unittest discover -s scripts -p 'test_sentinel_installed_paths.py'`.
  Step 5 does not run the collector on Sentinel.

### Acceptance coverage

- [ ] Every row of the
  [ADR 0101 acceptance table](adr/0101-limited-root-service-handshake.md#acceptance),
  and both pre-Step-3e boundaries above it, has either executed CI evidence or an
  explicit "deferred to Linux hardware qualification, unverified on real hardware".
- [ ] The CI-only storage fixture is absent from shipping bytes, and its records cannot
  qualify them. Executed tests of the
  [shipping-record pin verifier](#the-only-open-pre-step-5-code-gate) show that it
  refuses a missing record, a mismatched record and a CI-only fixture record.
- [ ] Every ADR 0100 step row and 3c-3 amendment check maps to a named executed test or
  an open gap.
- [ ] `verify (ubuntu-latest)` and `verify (windows-latest)` pass, and
  `agent-review` is green. Record a separate link to the advisory macOS run from
  [`.github/workflows/ci-macos.yml`](../.github/workflows/ci-macos.yml), which
  contains the `rust` and `ui` jobs.

## 5. Step 5 → Step 6 sign-off record

Copy this table into the Step 5 record. Keep host identifiers, account names, paths and
raw observations private.

| Field | Value |
| --- | --- |
| Reviewed commit (full SHA) | `unknown` |
| Pre-entry matrix all `Done` at that commit | `unknown` |
| Product/code review: model family, verdict, link | `unknown` |
| Security review: model family (different from builder), verdict, link | `unknown` |
| Hosted checks: `verify` (Linux, Windows), `agent-review`, and advisory macOS (`ci-macos.yml`) links | `unknown` |
| Executed Linux test count and skipped count | `unknown` |
| Linux authority-fence probe result | `unknown` |
| Static SQLite run link | `unknown` |
| Paired NSS and Proof 3 run links | `unknown` |
| `verify_entry` results and SHA-256 of `arxd` and `arxcovo-b1` | `unknown` |
| Frozen-set diff result | `unknown` |
| A1 disposition | `unknown` |
| A2 disposition | `unknown` |
| B1 (fix 8) disposition | `unknown` |
| Other unresolved risks: severity, decision, who accepted | `unknown` |
| Open gaps (compiled-only or deferred tests) | `unknown` |
| Step 5 verdict | `unknown` |

**Hand-off to Step 6.** LH-07, LH-08, installed stock-Arch start and restart, KVM,
quota, mount, trim and socket behavior are **unverified on real hardware**. Step 6 lists
CI-executed Linux tests separately from the Sentinel run. It also carries the deferred
Arch-guest rows, the
[shipping credential history](adr/0101-limited-root-service-handshake.md#acceptance)
that deployment must require, and the `exclusive_operation` values and
`MIN_EXCLOP_KERNEL` that Sentinel must confirm before TEST opens.
