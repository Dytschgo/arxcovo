# Sentinel TEST operator evidence

**TEST stays closed.** Installed admission, KVM, storage enforcement and recovery
are **unverified on real hardware**. This reference grants no authority to change
Sentinel. Use the [LH-06 form](sentinel-test-vm-readiness.md#redacted-preflight-evidence-template)
and keep identifiers and raw observations private. Record a checked match as
`pass`, an observed mismatch as `refuse` and missing, stale or ambiguous evidence
as `unknown`. Only a pass satisfies a required check.

## What still blocks the run

Gate status in this section is as of `main` at `cb138b26b`. It is a snapshot, so
re-check it at the commit under review. Everything marked merged below ran only in
hosted CI or in-process fixtures.

- **Service state.** The D2-2 `arxd` unit pair, the hardening drop-in and the
  static `arx-lookup` unit are packaged in `packaging/linux` on `main`, and the
  D2-2 candidate has not been deployed to Sentinel; current installed state on
  Sentinel stays `unknown` pending an authorized receipt (an earlier preflight
  recorded a resident, enabled `arxd` unit). The ordinary service can report
  readiness with TEST closed. `require_actor_launch()` and `PUBLICATION_CLOSED`
  are still closed, so the production `TEST` launch gate stays closed.
- **Proofs 1–3 and D2-2/D2-3 qualification.** D2-3 passed all 7 items on one
  frozen commit, `a4cc2b8ca`
  ([Batch 71](PROGRESS.md#docs-batch-71--main-a4cc2b8ca-2026-12-15),
  [#1006](https://github.com/Dytschgo/arxcovo/pull/1006)). Proof 1 (static
  SQLite) ran in [run 49612256777](https://github.com/Dytschgo/arxcovo/actions/runs/49612256777).
  [Paired NSS proof 2](adr/0101-limited-root-service-handshake.md#paired-nss-proof)
  passed in [run 49608060771](https://github.com/Dytschgo/arxcovo/actions/runs/49608060771)
  with the static, locked `arx-lookup` identity (982:982), and
  [Proof 3 (ELF entry)](adr/0101-limited-root-service-handshake.md#owner-decision-2026-12-13-d2-2-proof-3-entry-grounding-a1-and-b1)
  passed in [run 49608068776](https://github.com/Dytschgo/arxcovo/actions/runs/49608068776).
  Both live proofs used synthetic accounts and the pinned `systemd` guest under
  QEMU TCG (`accel=tcg,thread=single`, `kvm_rw_access=no`) on a hosted runner.
  They give no installed or hardware credit. Ordinary Ubuntu and Sentinel
  logins cannot qualify the guest identity.
- **Steps 3c-2, 3c-3, 3d and 3e are merged.** Step 3c-2 (B2 service witness and
  readiness join) is [#998](https://github.com/Dytschgo/arxcovo/pull/998), Step
  3d (`Produce`/`Media` verbs, actor proxies and producer server) is
  [#1007](https://github.com/Dytschgo/arxcovo/pull/1007), and Step 3e (stock
  storage producers, confined quota observer and narrow stock `mount` grammar)
  is [#1008](https://github.com/Dytschgo/arxcovo/pull/1008). ADR 0100 order:
  3c-1 → 3c-2 and 3c-3 in parallel → 3d → 3e → Step 4 → Step 5 whole-path review →
  Step 6 packaging. The Fix 8 A1, A2 and B1 regression tests landed in
  [#1010](https://github.com/Dytschgo/arxcovo/pull/1010) with no production
  change; the Step 3c-3 production deferral is closed by installed-create Tx 1
  and Tx 2 in [#1011](https://github.com/Dytschgo/arxcovo/pull/1011) and the
  authenticated held-VM restart media reopen (`Request::Restart`, the LH-08
  path) in [#1012](https://github.com/Dytschgo/arxcovo/pull/1012). All three
  ran in hosted `ubuntu-latest` CI only: #1010 ran 4,556 passed / 47 skipped,
  #1011 ran 4,565 passed / 47 skipped, and #1012 ran 4,568 passed / 47 skipped.
- **Step 6 external root resource provisioner contract (from #1011).** The root
  resource provisioner sits outside this repository (no `ResourceCommand`
  variant has an in-repo server; the in-repo manager handles `BindClone` at
  `helper/responder.rs:261-293`). Alongside baseline provisioning, the external
  provisioner must implement the three new commands (`BoundObserver`,
  `RetireAdmission` and `CloneMedia`, `helper/resource.rs:76-102,145-188`),
  supply the bound observer grant with `setup` (which the observer consumes at
  `helper/stock/observer.rs:33-44,118-119`), and supply the sealed seed, VARS
  and linked disk. Without baseline provisioning, manager startup
  (`responder.rs:165-169`) and admission provisioning (`responder.rs:563-571`)
  refuse before Tx 1 with no Tx 1 charge. With an otherwise functional
  provisioner missing the new commands, a production create fails closed after
  Tx 1: missing `BoundObserver` `setup` or `RetireAdmission` fails during the
  manager's `BindClone` request, while missing only `CloneMedia` fails at the
  subsequent media request (`session/create.rs:168-180`). The seed pin is bound
  only by size (≤ 64 MiB), seals and content digest, so trust rests on the
  provisioner. The frozen `packaging/linux/test-private` documents do not
  describe these commands yet. Keep this as a Step 6 deployment note. It grants
  no authority to run anything on Sentinel.
- **A post-Tx 1 failure fences the writer permanently.** After Tx 1 commits,
  any failure (bind, stage, timeout or a failed Tx 2 recheck) leaves the clone
  `preparing` and `recovering`, and keeps the claim, the held generation and
  the confirmed checkpoint prefix, so the `preparing` charge stays for
  recovery. The published writer is fenced and the custody loop exits, so
  recovery needs a daemon restart (the ADR "Fence the session" rule). Use the
  [writer recovery tables](#when-to-stop-or-retain-a-charge) below for
  the charge.
- **Still open before Step 6.** Step 5 is the
  [whole-path review checklist](linux-test-step5-checklist.md) and is not ready
  to open. One code gate remains
  ([the only open pre-Step-5 code gate](linux-test-step5-checklist.md#the-only-open-pre-step-5-code-gate)):
  the D2-2 launch in place of `require_actor_launch()` with `registered_pair()`,
  the B2 readiness join `join_issuer_ready()`, and the deployment-side shipping
  credential-history pin verifier in place of unconditional `PUBLICATION_CLOSED`
  (owner decision 2026-12-16, Option 2: keep the check; wire the verifier and
  launch/join in Step 5, and produce the shipping trace on Sentinel under Path A
  in Step 6 before TEST opens). Step 5 then re-assesses the 3c-1 findings
  [A1, A2 and B1](linux-test-step5-checklist.md#3-mandatory-re-assessment-step-3c-1-fix-8-a1-a2-and-b1)
  (B1 is the fix 8 item, not the actor attestor; the tests exist, the
  disposition stays with Step 5). Step 6 carries the v5 package, the
  Path A hold (`systemd`, `systemd-libs`, `filesystem`), the Sentinel shipping
  trace before TEST opens, and `LH-07`/`LH-08`.
  A Step 5 pass leaves every installed Linux host, KVM, Sentinel, LH-07 and
  LH-08 path **unverified on real hardware**.
- **Stock storage producers landed in #1008 and are unexercised on hardware.**
  `HostStorageProducers::stock()` and `stock_writer()` now attempt stock
  producer construction and can still return `None`: `stock()` supplies manager
  roles, the stock allocator issuer and trim policy, `stock_writer()` supplies
  the allocator issuer, and the separate confined observer serves group quota
  (`provisioning.rs` is the approved blob `d4b1fbe3`). Their executed tests ran
  only in hosted `ubuntu-latest` CI: 4,553 passed, 47 skipped (the new
  `#[ignore]` real sysfs bind-mount test was skipped and gets no execution
  credit). Keep hosted results and
  fixture-backed P1–P3 separate from the required predeployment trace through P3
  with real shipping producers under
  [ADR 0101](adr/0101-limited-root-service-handshake.md#acceptance). Carry two
  Sentinel items from the #1008 review: confirm the quota observer unit shares
  the mount namespace where the pinned read-only ext4 view's mount ID is
  visible (N1), and run the `#[ignore]` real sysfs bind-mount test, recording
  `exclusive_operation` values and `MIN_EXCLOP_KERNEL`, in the hardware evidence
  pass (N4). See [the readiness runbook](sentinel-test-vm-readiness.md#effective-limits-data-mount-and-workload-separation).
- **TEST stays closed.** Nothing above authorizes a change to Sentinel.

## Preflight metadata is not qualification

The nonroot [path collector](../scripts/sentinel-installed-paths.py) reports two
[mount identity fields](sentinel-test-vm-readiness.md#installed-paths-before-lh-07)
on observed rows
([#958](https://github.com/Dytschgo/arxcovo/pull/958)):

- `mount_root_is_slash` is `false` for a bind mount or a subvolume such as Btrfs
  `@`. It is informational. Compare it with the approved layout.
- `device_match` reads `matched` or `mismatch` on ext4, xfs and tmpfs. A mismatch
  leaves that row's metadata `unknown` and stops descent. Btrfs rows read
  `btrfs_subvolume_uncompared`, so device identity there stays unverified.

Visible metadata alone never qualifies the installation or TEST. On Sentinel
both fields remain **unverified on real hardware**.

## What each result proves

1. **Installed qualification path.** Match the
   [service generation](sentinel-test-vm-readiness.md#platform-package-and-service-state) and [protected paths](sentinel-test-vm-readiness.md#installed-paths-before-lh-07)
   to the same deployment and boot. After ordinary readiness, require the
   authenticated five-file stage with matching v3 host, release and preparation.
   Verify the live thread roles, groups and capabilities under the loaded policy.
   P0 verifies storage. Store reconciliation and P1 writer binding precede both
   listeners. Require in-unit B1 registration, all three P2 lanes, issuer-ready
   and P3 binding of the B2 witness, ledger and qualifier.
   [Enrollment alone is provisional](adr/0101-limited-root-service-handshake.md#ordering-service-readiness-and-test-admission).
2. **LH-02 proves pause and release.** Require a confirmed one-use preparation
   spend before either probe. Verify KVM API 12 in the confined owner child
   and active KVM in paused QEMU. Match the [held QEMU and SeaBIOS assets](adr/0095-held-qemu-assets-for-linux-qualification.md#decision)
   by identity, length, full hash and independent fs-verity digest. Verify
   exclusive QMP custody and pause until exit. Confirm the child was reaped,
   containment emptied and release recorded durably. LH-02 failure leaves
   the preparation spent with no VM charge.
3. **LH-03 proves bounded storage.** Only after LH-02 succeeds may the same job
   reserve one private template clone. Require refusal before charging for
   a reused scope, group ID or anchor in the same journal. A disposal
   receipt alone cannot qualify storage.
4. **Installed dispatch** still requires a current pair, release gates, pinned
   Ubuntu template and clone support, authenticated local MCP and completed
   preflight. The production path needs its own journal-bound child, live KVM
   and continuation evidence. Use the separate [LH-07 and LH-08 receipts](sentinel-test-vm-readiness.md#installed-acceptance-receipts)
   for guest readiness, restart and cleanup. Keep publishing off.

## Storage evidence to retain

- **Custody.** Match the held Btrfs mount, filesystem and subvolume through
  the final unprivileged helper's read-only reopen. Require a root-owned
  directory with the installing owner's primary group, mode `0750` and no
  access or default POSIX ACL attributes. Its only entries are the root-owned
  workspace (`0600`) and read-only golden (`0400`) images. Reject `0711` or
  unproved ACL absence.
- **Capacity.** Record the [metadata estimate](adr/0100-linux-test-v1-composition-and-userspace-producers.md#honesty-statement),
  margin, remaining floor and outer reserve. Require a kernel that can
  distinguish a paused balance from idle. Require `exclusive_operation` to
  read `none` on both sides of
  the fresh sample. Match the ext4 writer and separate read-only quota view,
  reject extra aliases and verify discard and trim exclusion, hard group byte
  and inode limits, peak aggregate charge and remaining headroom.
- **Probe.** The reservation counts against capacity. Require an absent leaf,
  baseline usage and in-budget headroom. Verify that the headroom check and
  the writer each reject an oversized request. Require zero scope and allocation
  rows at acquisition and after both refusals. The first in-budget plan creates
  those rows. Only the original live probe may reacquire the same claim after
  its deliberate interruption. Verify each file's group and independent quota
  deltas, then baseline restoration and canonical disposal. Record probe-to-VM
  turnover and held-VM restart separately.
  Prepared disk and VARS [remain charged across stop](adr/0096-linux-test-storage-custody.md#claim-custody-and-recovery).

## When to stop or retain a charge

Use the [writer recovery tables](adr/0100-linux-test-v1-composition-and-userspace-producers.md#option-b-service-owned-writer-session-and-manager-confined-per-scope-helper)
with TEST closed. Preserve disputed objects, pins and outstanding charges.
A lost acknowledgment cannot undo a committed spend or justify replay.

| Observation | Decision |
| --- | --- |
| Writer start interrupted | Accept a pre-spawn refusal only if authenticated, challenge-matched and committed. If the issuer is gone and the start remains pending, stop. No same-boot retry or cleanup, even with an empty job or a service restart. Owner recovery requires a verified boot change and compatible prior-boot reconciliation. |
| Resolved start | Require a fresh sweep of all enrolled units and confirmed drainage of jobs, children, leases, observers and writable references. A failed unit or missing cgroup alone cannot prove drainage. |
| Reservation before first plan | After fencing and drainage, require exact rows, charge and proof of no held allocation, intent or authorized effect. A never-materialized cancellation discharges once without removal or disposal receipt. |
| Plan committed | Match the cleanup owner and claim. An absent `active` file without removal intent blocks settlement even at zero usage. Require verified identity and intent for removal, parent sync, fresh absence, independent zero excess bytes and objects, canonical receipt and successful cleanup activity. |
| Settlement durable, terminal write interrupted | Verify the pinned receipt, operation, scope and activity. Only the terminal record remains. Neither storage effects nor discharge may repeat. |

**Interrupted VM start.** A no-launch receipt requires the exact pending request,
no registered boot for it and release of any prior run. The VM stays stopped
with the prior release receipt and media charge intact. A registered boot
requires independent worker and transport release under its cleanup activity.
That release is either the closed attempt or the cancelled, unused
reservation permission below. A missing permission is not a proof: without a
valid closed attempt the boot stays quarantined.

## Cancelled Start and locked cases

The [ADR 0096 addition (2026-12-23)](adr/0096-linux-test-storage-custody.md)
recovers one case only: a Start refused before its reservation, with the
worker session still alive, on the same host boot, with the service still
running and its release still active, with the store free enough for the local
cancellation (at most 250 ms), and fully recorded before the VM's
lifetime ends. Fully recorded means `vm_operation` for that Start no longer
reads `pending`. An ordinary refusal keeps the session; an actor call that
errors is a locked case below. Expect `vm_start` to end
`failed`, no guest attempt, no media and no child. The VM is disposal-only: do
not restart it. A second Create is refused until expiry; on the native route
it answers `state_unavailable` (custody refuses the held clone), or `disk` if
the disk cap already refuses a second charge. At expiry, require one confirmed
cleanup, one disposal, one discharge and a settled allocation. Then a fresh
Create with a new request key is admitted.

**Lifetime ended first (known limit, accepted 2026-12-23).** If the VM's
lifetime ends while its refused Start is still being processed or recorded,
the Start can end `interrupted`, with its own cleanup `confirmed` or
`cleanup_unconfirmed`, and the disk may or may not be freed. The service may also fence:
every VM tool then answers `unknown tool or arguments` and no new VM is
accepted. If this happens, stop the run even if the service stays open. Record
the Start operation, the VM's state and whether the tools still answer. Keep the
store and all remaining rows. Get a separately reviewed recovery plan. The
[ADR](adr/0096-linux-test-storage-custody.md) lists this limit and two related
gaps in its proof checks.

**Store busy during the refusal (known limit, accepted 2026-12-23).** The local
cancellation has at most 250 ms from when it starts. If the store stays busy until
that time is up and the Start is left without a release proof, the service
fences: every VM tool then answers `unknown tool or arguments` and no new VM is
accepted. The Start stays `pending` in the store, but `vm_operation` can no longer
report it. The disk probably stays charged, also after the VM's lifetime ends. The
same can happen when a Start runs into its 30-second limit with its actor call
still outstanding. Stop the run. Keep the store and all remaining rows. Do not
restart the service to clear it. Get a separately reviewed recovery plan.

Every other case stays locked. No supported forced clearance exists, and no
case below is recovered after a reboot. The locked cases in this table release
no storage, but not every one writes nothing: a local cancellation may already
have committed, and expiry may still record its claim on the VM and run.

| Locked case | What the operator does |
| --- | --- |
| Daemon crash after the Start receipt | Stop the run. Keep the store, permission, run row, allocation and charge as evidence. Get a separately reviewed recovery plan. |
| Host reboot with a Pending permission, or a Cancelled one whose disposal did not finish | Stop the run. Keep the same evidence. Do not edit the writer row or the permission. Get a separately reviewed recovery plan. |
| Failed worker session (transport error, lane timeout, journal answer after its cutoff) | Stop the run. The boot may be released, but the disk stays charged and Create stays refused. Keep the permission, run row, allocation, charge and expiry claim state as evidence. Get a separately reviewed recovery plan. |
| Release withdrawn or actor lost before disposal | Stop the run. Keep the charge, claim and tombstone state as evidence. Get a separately reviewed recovery plan. |
| A Start transfer that stays stuck | Stop the run. Keep the evidence; the boot is never released through the stuck transfer. Get a separately reviewed recovery plan. |
| A reserved attempt (including a lost reservation reply) | Ordinary attempt reconciliation only; the permission is not a proof for it. |

A boot registered before v26 has no permission: cancellation never proves it,
but its ordinary closed attempt still does.

## Is the receipt still current?

Compare the [receipt pair](../crates/arxd/src/service/linux_test_installed/qualification.rs)
privately. Require distinct IDs from one preparation, each timed at its own
producer completion. On both UTC and monotonic clocks require observation
at or before now and expiry strictly after now. Recheck boot, invocation,
build, enrollment, golden, assets, cgroup, mount, writer, endpoint and LH-02
seccomp digest at publication and [use](../crates/arxd/src/service/linux_test_installed/release.rs).
Only the original live job can publish the pair. A lost final reply requires
the durable publication record. Never combine receipts from different runs.

A [successor service](adr/0101-limited-root-service-handshake.md#restart-requires-a-successor-bound-stage)
needs verified predecessor drainage, an inactive selection and fresh preparation
bound to its own invocation and boot. Reopening a store cannot revive a spend
or supply missing receipts. For disputed custody or interrupted generation
changes, follow [LH-06 recovery](sentinel-test-vm-readiness.md#recovery-and-later-authorization).
