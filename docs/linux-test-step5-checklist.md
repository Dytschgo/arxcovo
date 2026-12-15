# ADR 0100 Step 5 whole-path review: inventory and checklist

Prepared against main `5420d70f4` (refreshed from `3473f9958` in the Step 4 PR).
**Step 5 is not ready to open.** Several gates in section 2 are open or pending.
Statuses, line numbers and "absent" findings describe that commit unless a row says
otherwise, so re-check them at the commit under review.

## 1. Purpose, scope and honesty boundary

Step 5 is the whole-path review between the Step 4 operator documents and Step 6, the
ELF and v5 package that carries [LH-07 and LH-08](linux-hosts-plan.md#ticket-map) to
Sentinel. [ADR 0100](adr/0100-linux-test-v1-composition-and-userspace-producers.md#steps-and-acceptance)
locks the order. Its step table stops at 3e. [PROGRESS](PROGRESS.md) records
"Step 5 whole-path review → Step 6 ELF + v5 package" (line 649).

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
  ([PROGRESS](PROGRESS.md), line 493). State the executed Linux test count.
- Reviewers work in separate threads from the builders and from each other. Model
  routing follows the active rules in [AGENTS.md](../AGENTS.md). B2 also needs a
  security review from a different model family than its builder.
- Open the Step 5 change as a draft PR first, so hosted Linux CI runs before review.

## 2. Pre-entry gate matrix (status at `5420d70f4`)

Open Step 5 only when every row is `Done` at one frozen commit. Rows marked
**Open** or **Pending** block that.

| Gate | Status | Evidence on main | Still needed |
| --- | --- | --- | --- |
| Proof 1: static SQLite | Done for build, loader and library tests | [Workflow](../.github/workflows/linux-static-sqlite.yml), [run 49612256777](https://github.com/Dytschgo/arxcovo/actions/runs/49612256777) (`workflow_dispatch`) on the D2-3 frozen commit `a4cc2b8ca` | The workflow is path-filtered. Dispatch it at the review commit. Privileged entry is not covered. |
| Proof 2: paired NSS | Done | Live pass [run 49608060771](https://github.com/Dytschgo/arxcovo/actions/runs/49608060771) on `a4cc2b8ca` | Nothing for the gate. It used synthetic accounts under software emulation (`accel=tcg,thread=single`) and gives no installed or hardware credit. |
| Proof 3: ELF entry | Done | Live pass [run 49608068776](https://github.com/Dytschgo/arxcovo/actions/runs/49608068776) on `a4cc2b8ca`, both shipping boots in one job. Built on [#956](https://github.com/Dytschgo/arxcovo/pull/956), [#957](https://github.com/Dytschgo/arxcovo/pull/957), [#964](https://github.com/Dytschgo/arxcovo/pull/964), [#970](https://github.com/Dytschgo/arxcovo/pull/970) and [#973](https://github.com/Dytschgo/arxcovo/pull/973) | Nothing for the gate. It ran on the pinned guest under software emulation and gives no installed or hardware credit. Installed paths are **unverified on real hardware** |
| D2-1 (`0xc1`) | Done | [#880](https://github.com/Dytschgo/arxcovo/pull/880). TEST closed | Nothing |
| D2-2 (`0x1c1`) | Done | Packaged [`arxd.service`](../packaging/linux/arxd.service) (`--unit-abi=d2-2`, `Delegate=cpu cpuset memory pids`), [`arx-lookup.service`](../packaging/linux/arx-lookup.service) and the [drop-in](../packaging/linux/50-arxcovo-standard-rights.conf). PRs [#991](https://github.com/Dytschgo/arxcovo/pull/991), [#992](https://github.com/Dytschgo/arxcovo/pull/992), [#993](https://github.com/Dytschgo/arxcovo/pull/993), [#994](https://github.com/Dytschgo/arxcovo/pull/994), [#996](https://github.com/Dytschgo/arxcovo/pull/996) and [#998](https://github.com/Dytschgo/arxcovo/pull/998) ([Batch 70](PROGRESS.md#docs-batch-70--main-9a728f3f4-2026-12-15) and [Batch 71](PROGRESS.md#docs-batch-71--main-a4cc2b8ca-2026-12-15)) | Nothing for the gate. Hosted CI and QEMU TCG evidence only: **unverified on real hardware** |
| D2-3 | Done, 7 of 7 items | [#1006](https://github.com/Dytschgo/arxcovo/pull/1006) records D2-3 on the frozen commit `a4cc2b8ca7ba0209d4cd122a907ffb0f8c5c2317` ([Batch 71](PROGRESS.md#docs-batch-71--main-a4cc2b8ca-2026-12-15)) | Nothing for the gate. The frozen commit is older than `5420d70f4`, so Step 5 must re-run the checks that apply at its own frozen commit. |
| Step 3c-1 | Done, with three open P3 items | [#873](https://github.com/Dytschgo/arxcovo/pull/873) | Section 3: A1, A2 and B1 re-assessment is **pending in Step 5** |
| Step 3c-3 | Merged with a deferral still open | [#875](https://github.com/Dytschgo/arxcovo/pull/875) (V23, journal, offline settlement), recovery tests [#892](https://github.com/Dytschgo/arxcovo/pull/892) | **Open.** Installed-create transactions 1 and 2 have no production caller at `5420d70f4`: [`journal.rs:127`](../crates/arxd/src/vm/linux_storage/native/installed/custody/journal.rs#L127) still reads "Installed-create Tx 1 adds the production caller" and gates `bind` behind `#[cfg(test)]`, and neither #1007 nor #1008 changed that. Show where each lands, or record the accepted deferral. |
| V24 private LH-03 reservation | Done | [#881](https://github.com/Dytschgo/arxcovo/pull/881) | Nothing |
| Step 3c-2 (B2) | Done | [#998](https://github.com/Dytschgo/arxcovo/pull/998) (`b11fed5ee`): `attest_accepted`, `owner_custody/service.rs` and the caller census in [`test_linux_owner_custody.py`](../tools/ci/authority-fence/test_linux_owner_custody.py). Separate Claude `claude-opus-5-5` high security review R2 and R3 PASS | Re-run the authority-fence suite and the caller census at the review commit (Section 4) |
| Step 3d (actor proxies and server) | Done | [#1007](https://github.com/Dytschgo/arxcovo/pull/1007) (`f2799b610`): `Produce`/`Media` verbs, `MAX_FDS = 6`, actor proxies replacing `NoMedia` and `UnavailableGuestProducers`, the service producer server, M1 `ActorCgroup::open` placement. Claude `claude-opus-5-5` high cross-family review R1, R2 and the merge-update PASS | Step 5 confirms that #1007 meets the Step 3d acceptance requirement for authenticated, drained restart-media handles ([owner decision 2026-12-10](PROGRESS.md#owner-decisions-recorded-2026-12-10)); this refresh did not re-check it. Every installed-actor path remains **unverified on real hardware** |
| Step 3e (stock-Arch producers) | Done in code, TEST still closed | [#1008](https://github.com/Dytschgo/arxcovo/pull/1008) (`5420d70f4`): `StockAllocatorIssuer`, `StockGroupQuota` with the confined `GroupQuotaObserver` and the `ext4_mount` quota view exception, `StockTrimPolicy` with the narrow `/usr/bin/mount` and `/bin/mount` grammar, and `HostStorageProducers::stock()` and `stock_writer()` wiring. [`provisioning.rs`](../crates/arxd/src/vm/linux_storage/native/provisioning.rs) is blob `d4b1fbe3163a373fb388fed5764d7b8dd55dcec7`, the exact approved blob. Claude `claude-opus-5-5` high R1 PASS | **Remaining for Step 5:** [`require_actor_launch()`](../crates/arxd/src/service/linux_test_installed/launch.rs#L996) still refuses; `registered_pair()` and `join_issuer_ready()` are not yet the production join; and `PUBLICATION_CLOSED` ([`compose.rs`](../crates/arxd/src/service/linux_test_installed/native/compose.rs#L305)) keeps TEST publication closed until the shipping credential-history and deployment checks exist. Review nits N1 to N4 go to Sentinel: see [the readiness runbook](sentinel-test-vm-readiness.md#effective-limits-data-mount-and-workload-separation). |
| Step 4 operator documents | Done when this PR merges | [Readiness runbook](sentinel-test-vm-readiness.md), [operator evidence](linux-test-operator-evidence.md), [path collector](../scripts/sentinel-installed-paths.py), and [ADR 0099](adr/0099-installing-owner-linux-test-custody.md) now **Accepted** (Step 4) | Re-check these at the Step 5 commit. They carry no authority to run anything on Sentinel. |

Dispositions for these [ROADMAP](ROADMAP.md#known-issues--later-release) entries
(line numbers are as of `5420d70f4`):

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

| Item | Recorded range → range at `3473f9958` (not re-measured at `5420d70f4`) | Questions to answer | Existing tests and the gap to close |
| --- | --- | --- | --- |
| **A1**: clock withdrawal skipped before shutdown | 564–569 → [572–577](../crates/arxd/src/service/linux_test_installed/release.rs#L572-L577). Hook: [`open.rs`](../crates/arxd/src/service/linux_test_installed/runtime/open.rs#L92-L104). Shutdown: [`stop_accepting`](../crates/arxd/src/service/linux_test_installed/runtime.rs#L1125) | If either `try_lock` fails, is admission still sealed by the grant close and `closed` flag? Can any checkpoint commit between the skip and shutdown? Can shutdown cancel the only observer and still report the selection closed? | [`clock_failure_waits_for_admitted_checkpoint_before_closing_release`](../crates/arxd/src/service/linux_test_installed/runtime/clock_fence.rs#L120) covers an admitted checkpoint. No test found that makes `try_lock` skip, shuts down and reopens. |
| **A2**: failed inverse write is not retried by the observer | 567–569 → [575–577](../crates/arxd/src/service/linux_test_installed/release.rs#L575-L577). 393–400 → [401–408](../crates/arxd/src/service/linux_test_installed/release.rs#L401-L408). 694–699 → [702–707](../crates/arxd/src/service/linux_test_installed/release.rs#L702-L707) | With the durable row still `active` and no pending row, is every admission path refused for the rest of the service lifetime? What do the in-memory pending value and [`poll_release_health`](../crates/arxd/src/service/linux_test_installed/runtime.rs#L706) do? Does a successor refuse until the inverse completes? | [`inverse_write_failure_reopens_pending_until_drain_and_readback`](../crates/arxd/src/service/linux_test_installed/release/tests.rs#L332) covers the revoke path. No test found for a failed witness-loss inverse write followed by reopen. |
| **B1**: poisoned lock can leave the selection visibly selected | 933–940 → [941–948](../crates/arxd/src/service/linux_test_installed/release.rs#L941-L948). 518–528 → [526–536](../crates/arxd/src/service/linux_test_installed/release.rs#L526-L536) | Does every consumer of the visible selection pass through a gate that refuses after poison? What can a caller still read or dispatch? Do not claim selection closure for this case. | [`panicking_revoke`](../crates/arxd/src/service/linux_test_installed/release/tests/revoke_priority.rs#L246) covers waiting holders. No test found for poison blocking observer cleanup, then reopen. |

For all three, confirm two properties at the review commit:

1. **No post-closure commit.** Start from the
   [withdrawal tests](../crates/arxd/src/service/linux_test_installed/release/tests/revoke_priority/withdrawal.rs)
   (passive, foreground and unresolved custody), then cover the gaps above. Repeat for
   every commit and effect edge added by 3d and 3e.
2. **Startup reconciliation.** [`ReleaseGate::open`](../crates/arxd/src/service/linux_test_installed/release.rs#L425)
   turns an `active` row without a pending row into a
   [`startup_recovery` obligation](../crates/arxd/src/service/linux_test_installed/release.rs#L1064-L1076)
   (recorded as 1056–1068). Show that the new runtime runs it and keeps TEST closed
   until drain, restoration and readback are confirmed.

Record each item as fixed, or as accepted again with its rationale. A post-closure
commit or a missed reconciliation blocks Step 5.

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

  It was empty at `3473f9958`. At `5420d70f4` it is not: `native.rs`,
  `native/installed.rs`, `native/scope.rs` and `provisioning.rs` differ (B2 and
  Step 3e). Only the rows of the
  [ADR 0101 exception](adr/0101-limited-root-service-handshake.md#exact-exception-to-the-freeze)
  may differ, so Step 5 maps every hunk to a row. `provisioning.rs` is blob
  `d4b1fbe3163a373fb388fed5764d7b8dd55dcec7` at `5420d70f4`, the required
  post-3e blob. `owner_custody.rs` and the new
  `owner_custody/service.rs` are not frozen. Review them with B2.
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
- [ ] Every root step is an exact Path A block with a one-use secret card under
  [ADR 0088](adr/0088-homelab-agent-sudo-via-secret-cards.md). The status-only grant in
  [ADR 0093](adr/0093-sentinel-scoped-passwordless-sudo.md) covers nothing else.
- [ ] Offline collector tests pass:
  `python3 -I -B -m unittest discover -s scripts -p 'test_sentinel_installed_paths.py'`.
  Step 5 does not run the collector on Sentinel.

### Acceptance coverage

- [ ] Every row of the
  [ADR 0101 acceptance table](adr/0101-limited-root-service-handshake.md#acceptance),
  and both pre-Step-3e boundaries above it, has either executed CI evidence or an
  explicit "deferred to Linux hardware qualification, unverified on real hardware".
- [ ] The CI-only storage fixture is absent from shipping bytes, and its records cannot
  qualify them.
- [ ] Every ADR 0100 step row and 3c-3 amendment check maps to a named executed test or
  an open gap.
- [ ] `verify` passes on all three operating systems and `agent-review` is green.

## 5. Step 5 → Step 6 sign-off record

Copy this table into the Step 5 record. Keep host identifiers, account names, paths and
raw observations private.

| Field | Value |
| --- | --- |
| Reviewed commit (full SHA) | `unknown` |
| Pre-entry matrix all `Done` at that commit | `unknown` |
| Product/code review: model family, verdict, link | `unknown` |
| Security review: model family (different from builder), verdict, link | `unknown` |
| Hosted checks: `verify` (Linux, Windows, macOS) and `agent-review` links | `unknown` |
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
