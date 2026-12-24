# 0096 Linux TEST storage custody

Status: Proposed for LH-03 review under [ADR 0092](0092-linux-test-vm-hosts.md).
Amended for v1 by [ADR 0100](0100-linux-test-v1-composition-and-userspace-producers.md).

> **Amendment (ADR 0100, 2026-12-09).** For v1 on stock Arch Linux, the
> locked, coherent Btrfs metadata observation described below is replaced by
> a conservative userspace estimate plus a headroom margin. Only
> `BTRFS_IOC_SPACE_INFO` supplies metadata `total` and `used` (the metadata
> entry's `total_bytes` and `used_bytes`) and the global reserve (the reserve
> entry's `total_bytes` target and `total_bytes - used_bytes` funded amount).
> Each sysfs pass reads only `bytes_reserved`, `bytes_pinned`, `bytes_readonly`,
> `bytes_zone_unusable` and `bytes_may_use`. Use the larger reading for each
> counter across the two passes. Balance state comes
> from the unprivileged `/sys/fs/btrfs/<fsid>/exclusive_operation`, which must
> read exactly `none` before and after (owner decision R1-B, 2026-12-10). The
> rejection of independent sysfs reads below applies to space reads only. Any
> other exclusive operation, and active, paused or unknown balance, fails
> closed. The ext4 group-quota observer uses `quotactl` enforcement checks,
> and trim exclusion uses a pinned mount unit plus systemd timer state.
> Storage custody binds after the private `VmStore` opens and before any actor
> socket exists. Admission arithmetic and every fail-closed refusal are
> unchanged. See ADR 0100 Decisions 1, 2 and 4.

## Storage identity and admission

Protected provisioning supplies the expected Btrfs filesystem and subvolume
identity, approved mount layout, exact ext4 capacity and backing identities.
Use a unique mount ID to compare live descriptors. Use a separate legacy
mount ID to resolve the calling thread's mountinfo row. The two observations
serve different purposes and both are required. The stable journal binds the
storage enrollment independently of boot-local device and mount numbers.

Admission requires a coherent observation of one logical Btrfs metadata
profile. Subtract used, reserved, pinned, read-only, zone-unusable and
may-use bytes, ungranted demand, the unfunded global reserve and any
unrepresented pending budget. A qualified allocator provider excludes
maintenance on that filesystem and profile from observation until admission
commits or the guarded effect completes. An active or paused balance or
conversion invalidates the permit even when the counters match. Independent
sysfs reads lack the required coherence. Cleanup requalifies custody without
a free-space admission check.

Verify the Sentinel workspace's explicit installed ext4 mount option
`nodiscard` and the protected policy that excludes scheduled and explicit
trim. Mountinfo must show no active discard. Ext4 can omit a default
`nodiscard` from mountinfo, so the protected provider verifies the configured
option on the exact held mount. The loop queue may still advertise discard.
The policy and mount are rechecked during enrollment and requalification.

## Claim custody and recovery

Bind an exclusive preprovisioned ext4 group quota domain to the exact
reservation before creation. Hold an enforcing writer domain across work
and recovery. The writer lock serializes workers inside the enforcing
domain. The confined observer reads allocated and reserved bytes and inode
count together and subtracts only the pinned infrastructure baseline.

Match named survivors to held descriptors and compare them with independent
accounting before mutation. Persist disposal intent before unlink, sync the
directory and require zero residual objects and bytes before releasing the
charge. Persist the terminal receipt with the same transaction. Keep the
prepared disk/VARS charge across stop and restart. At lease expiry, dispose
only under the designated cleanup owner's released fence. Persist the start
operation, activity, boot, worker and transport identity before the first
launch effect. Stop and recovery settle only that released run with its
current owner. Expiry pins its own cleanup activity before any unlink and
checks the same owner inside the unlink and final settlement transactions.

At startup, the ledger resolves an exact pending Start before generic
recovery when there is no registered boot for that request and any earlier
run is already released. SQLite's immediate transactions serialize registration and recovery. The interrupted receipt records confirmed no launch,
the VM remains stopped, and the prior release receipt and media charge are
retained. A registered boot still requires independent worker and transport
release under its designated cleanup activity.

> **Addition (owner decision, Dylan, 2026-12-23): cancelled, unused launch
> permission.** This adds exactly one way to prove that a registered boot never
> launched, for exactly one case: a Start is refused after boot registration and
> before reservation, with the worker session still alive, on the same host
> boot, while the service is still running and its release is still active, and
> local cancellation finishes within its slice, and the refused Start is fully
> recorded before the VM's lifetime ends. An ordinary refusal comes back as a
> `Refused` frame, so the session survives. An actor call that errors is not
> this case (see what stays locked), and neither is a busy store or a lifetime
> that ends first (see known limits). Nothing else is recovered by this
> addition.
>
> Boot registration commits one versioned `Pending` reservation permission
> (`linux_test_start_permit_v1`, VM schema v26) in the same transaction as the
> boot epoch. Registration refuses if a `Pending` permission is already
> outstanding; it never deletes one. The permission is bound to the scope,
> epoch, preparation, principal, owner, VM, generation, claim, Start operation,
> activity, boot, worker and transport. For an installed VM it is also bound to
> the persistent enrollment and its credential incarnation. It records the
> registering writer's journal, host boot, binding and epoch. The guest
> reservation transaction moves it to `Reserved` with the attempt insert.
>
> One verifier serves issue, spend, cancel and the storage readback. It
> requires every one of these to hold:
>
> - the guest attempt table matches its canonical definition. A missing one
>   refuses unless no permission is stored. (Every controller store open
>   also checks the V26 table, its indexes and its single-use trigger against
>   theirs. The backup-owner open checks only the schema version and the v22
>   installed tables. The read-only dashboard catalog open
>   (`DashboardCatalog::open`) checks only the schema version.);
> - the run row, the prepared allocation and the installed-VM enrollment (or
>   the anchor) still match exactly;
> - the writer journal, host boot and binding are the registering writer's,
>   with an epoch no older than it, as the writer row records them. During
>   prior-boot startup recovery that row still names the previous host boot, so
>   the storage readback also requires the permission's host boot to be the
>   current host boot: a permission cancelled on an earlier host boot refuses;
> - no attempt row names the boot or its operation.
>
> Spend and cancel also require the service's current writer grant. Cancel
> also matches the attested owner credentials to the enrollment.
>
> On a failed Start the service first seals the boot against new Start
> transfers. If a transfer is still outstanding, nothing is cancelled and no
> actor Release call is made: the boot stays unconfirmed and is retried when
> the transfer drains or at the next sweep. Otherwise the service tries local
> cancellation, `Pending` to `Cancelled` in one immediate transaction, within a
> bounded slice of the reap window, before any actor Release call. Exactly one
> transition wins, and the trigger forbids every other update. The cancelled
> permission, re-read with no contradicting attempt, is the worker and
> transport release (`CancelledBeforeReserve`). No worker bootstrap, endpoint
> lease or writable media exists without a committed reservation (ADR 0102),
> so no worker or transport was ever authorized.
>
> Local cancellation has three results. *Cancelled* is the release proof, with
> no actor Release call. *Not cancelled* means no permission names the boot
> (pre-v26, or its scope already settled) or a `Reserved` one does: the boot
> takes the unchanged actor route. *Contradicted* means a `Pending` or
> `Cancelled` permission that cancellation durably refuses (another target, a
> failed check, an attempt naming the boot or its operation, a run already
> released): nothing is released, no actor Release call is made and no release
> evidence is minted. A cancellation read as contradicted never falls through to
> another proof. Transient failures (the store lock, the cancellation cutoff, a
> writer grant the store no longer holds, a store error, or a ledger that does
> not open because its attempt table is missing or altered) are neither. They
> give no release evidence themselves and take the actor route, which mints
> evidence only from a closed attempt in the service's own ledger, so they
> release nothing for an unreserved boot and are retried at the next sweep. A
> missed cutoff does not prove that nothing was written: a commit already under
> way can still finish as `Cancelled`, and a later sweep reads it. If a cutoff
> hides a contradiction, the storage readback still refuses disposal for an
> unreserved boot (no closed attempt), a contradicted `Cancelled` permission, or
> a permission whose preparation and boot conflict with the run. A matching
> `Pending` permission reads as not cancelled there and leaves the ordinary
> closed-attempt proof in place, which matters only in an already inconsistent
> store.
>
> **A cancelled VM is disposal-only.** It cannot be restarted. The charge
> stays held, and a second Create is refused, until ordinary expiry. On the
> native route that refusal is `state_unavailable`: storage custody refuses to
> admit while a clone is held, before the VM store's own `busy` check. A disk
> cap that cannot fit a second charge answers `disk` first. Expiry disposal
> runs under its designated Expiry disposal owner with a live release. It
> disposes of the clone, discharges the prepared-media charge once and settles
> the allocation. A fresh Create is then the route. The failed Start's own
> activity, recorded as the run's release owner, is not a cleanup route.
>
> **Known limits (accepted by the owner, Dylan, 2026-12-23).** The first three
> were accepted directly. The fourth is the owner's agreed fallback: a code
> fix was tried, failed both independent reviews because it accepted more than a
> refused Start, and was dropped.
>
> 1. *The VM's lifetime ends while its refused Start is still being processed or
>    recorded.* The service may fence and stop accepting new VMs. The projector
>    tolerates two orders: an Expiry owner already pinned on the preparation and
>    the run, or a scoped expiry tombstone with a confirmed disposal receipt
>    that interrupted this Start in the same settlement. Then the Start ends
>    `interrupted`, not `failed`. Other orders can still fence, for example expiry
>    reaching the VM before the Start is marked accepted, or a Start call still
>    outstanding when the lifetime ends. The disk may already be freed when the
>    service fences. No unsafe launch or release follows.
> 2. *The second of those orders does not check the boot ID.* Expiry has already
>    cleared the stored boot intent, so a completion naming another boot is not
>    detected there. That needs an inconsistent journal. The branch writes
>    nothing and grants no launch or release.
> 3. *Its proof can be pruned first.* Each fresh Create, Start or Stop admission
>    prunes expired operation receipts, and the disposal receipt goes with them.
>    Activity retention keeps at most 128 terminal receipts (`MAX_RECEIPTS`),
>    cleanup-linked ones first and then the newest, and outbox and tombstone
>    retention can also remove the rows. A projection delayed past that fences.
> 4. *The store is busy while a Start is refused.* Local cancellation has at
>    most 250 ms from when it starts. If the store stays busy until that slice
>    ends and the actor route gives no proof, the Start completes with no
>    release proof, so its completion does not match the stored boot intent. The
>    service then fences until it stops: every VM tool refuses and no new VM is
>    accepted. The Start stays `pending`. A test that held the store for 700 ms
>    fenced every time. The disk probably stays charged, because the fence
>    closes the release authorization that disposal needs; that part is source
>    reading, not a test result. How often a store is busy that long has not
>    been measured. No unsafe launch or release was found.
>
> Any other terminal state also refuses and fences.
>
> **What stays locked (quarantined).** This addition does not recover:
>
> - a daemon crash after the Start receipt;
> - a host reboot with a `Pending` permission (no reboot cancellation exists),
>   or with a `Cancelled` one whose disposal has not finished;
> - a failed worker session: a transport error, a lane timeout or a journal
>   answer after its cutoff ends the session for every later call. The boot may
>   still be released by its cancelled permission, but disposal is refused, so
>   the disk stays charged and Create stays refused;
> - a withdrawn release or a lost actor before disposal completes;
> - a Start transfer that stays stuck.
>
> Any Start of a registered boot that completes without a release proof can
> fence the service as in known limit 4. A Start whose actor call is still
> outstanding when its 30-second budget ends can end that way. If the actor
> refuses before release begins and local cancellation succeeds, it has a proof
> and ends `failed` without this fence.
>
> It also proves nothing about a reserved attempt. A reservation whose reply
> was lost goes only through ordinary attempt reconciliation, and cancellation
> refuses it. A missing, conflicting, corrupt, legacy (pre-v26) or ambiguous
> permission proves nothing and is never backfilled from an absent attempt row
> or an empty cgroup. A boot registered before v26 has no permission, so
> cancellation never proves it, but its valid ordinary closure (a closed
> attempt) still releases it. Unregistered boots keep the existing no-launch
> receipt (`NeverLaunched`). In each case listed under what stays locked, the
> service releases no storage: nothing is disposed, discharged or settled, and
> the permission, run, allocation and charge stay as evidence. Some writes can still happen first: a
> local cancellation may already have committed, and expiry can still record
> its claim (the VM's lease cleanup route and Expiry activity, and the disposal
> owner pinned on the run and preparation).
> There is no supported forced clearance. The operator stops the run, keeps the
> evidence and gets a separately reviewed recovery plan
> ([operator evidence](../linux-test-operator-evidence.md#cancelled-start-and-locked-cases)).
>
> **Unchanged.** Restart rules, privileges, the actor trust boundary, the
> release latch, P1, and worker and transport exclusion for reserved attempts
> are unchanged. P1 runs on a new host boot, so it accepts no cancelled
> permission and keeps only its ordinary proofs. Residue such as a
> preparation's empty leaf is not removed by cancellation. Any failed check
> aborts its transaction with nothing committed. Settlement deletes the
> scope's permissions with its run. An existing database migrates to v26 with
> an empty table: boots it registered earlier have no permission and recover
> only through their ordinary closure. An unknown future schema version still
> refuses to open.

## Preparation runner

LH-04's slot creation, clone preparation and recovery share the canonical
contract in [linux_preparation.rs](../../crates/arxd/src/vm/linux_preparation.rs).
The runner holds the controller gate during each create, bounded write and
helper call. It commits each filesystem checkpoint in a separate transaction
after the gated create returns. Recovery commits an unlink intent before
entering the effect fence and rechecks the designated owner while unlinking.
The shared runner and storage session use the same platform configuration.
Linux ioctl and native storage verification remain restricted to x86-64 LP64
GNU and musl.

The protected provisioning profile, enforcing writer policy, confined quota
observer, coherent Btrfs metadata producer and installed Slice F dispatch
still require qualification. Native dispatch stays dormant. Quota, mounts,
disk allocation and disposal are **unverified on real hardware**.
