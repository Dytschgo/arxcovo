# Sentinel TEST operator evidence

**TEST stays closed.** Installed admission, KVM, storage enforcement and recovery
are **unverified on real hardware**. This reference grants no authority to change
Sentinel. Use the [LH-06 form](sentinel-test-vm-readiness.md#redacted-preflight-evidence-template)
and keep identifiers and raw observations private. Record a checked match as
`pass`, an observed mismatch as `refuse` and missing, stale or ambiguous evidence
as `unknown`. Only a pass satisfies a required check.

## What still blocks the run

- The packaged D2-1 service can report ordinary readiness with TEST closed.
  [Paired NSS proof 2](adr/0101-limited-root-service-handshake.md#paired-nss-proof)
  remains open. In boot A the lookup service refused during bus discovery,
  before binding. Boot B never ran. Ordinary Ubuntu and Sentinel logins
  cannot qualify the guest identity. First-instruction environment proof 3
  and D2-2 remain blocked.
- Keep the [implementation order](adr/0100-linux-test-v1-composition-and-userspace-producers.md#steps-and-acceptance)
  of 3c-1 → 3c-2 and 3c-3 in parallel → 3d → 3e → Step 4 → Step 5 whole-path
  review → Step 6 packaging. B2 requires separate product and security reviews.
  Step 5 revisits the 3c-1 findings A1, A2 and B1.
- Stock storage producers are still absent. In the deferred two-build Arch
  matrix, expect shipping P0 to refuse with `AllocatorUnavailable` before either
  listener. Keep hosted results and fixture-backed P1–P3 separate from the
  required predeployment trace through P3 with real shipping producers under
  [ADR 0101](adr/0101-limited-root-service-handshake.md#acceptance).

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
