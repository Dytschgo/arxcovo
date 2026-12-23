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
> launched. Boot registration commits one versioned `Pending` reservation
> permission (`linux_test_start_permit_v1`, VM schema v26) in the same
> transaction as the boot epoch. The permission is bound to the scope, epoch,
> preparation, principal, owner, VM, generation, claim, enrollment (installed
> VMs), Start operation, activity, boot, worker and transport. It also records
> the registering writer's journal, host boot, binding and epoch. The guest
> reservation transaction moves it to `Reserved` with the attempt insert.
> Recovery may move only `Pending` to `Cancelled`, in one immediate
> transaction, and only if all of these hold:
>
> - the service's current writer authority is verified;
> - the run row, prepared allocation and installed-VM or anchor binding still
>   match exactly;
> - the writer journal is the same, and a changed host boot has a newer
>   (reconciled) writer epoch;
> - no attempt row names the boot or its operation;
> - no Start transfer for the boot is outstanding in the service proxy.
>
> Exactly one transition wins. A trigger forbids every other update, so neither
> terminal state returns to `Pending`. The cancelled permission, re-read with no
> contradicting attempt, is the worker and transport release
> (`CancelledBeforeReserve`). No worker bootstrap, endpoint lease or writable
> media exists without a committed reservation (ADR 0102), so no worker or
> transport was ever authorized.
>
> **What it does not permit.** It is not a proof for a reserved attempt. A
> reservation whose reply was lost goes only through ordinary attempt
> reconciliation, and cancellation refuses it. A missing, conflicting, corrupt,
> legacy (pre-v26) or ambiguous permission proves nothing and is never
> backfilled from an absent attempt row or an empty cgroup. Unregistered boots
> keep the existing no-launch receipt (`NeverLaunched`). The failed Start's own
> activity, recorded as the run's release owner, is not a cleanup route:
> storage still settles only under the designated Expiry disposal owner, or a
> Recovery owner after restart. The prepared-media charge is kept until
> ordinary expiry or disposal. Restart rules, privileges, the actor trust
> boundary and worker and transport exclusion for reserved attempts are
> unchanged. Residue such as a preparation's empty leaf is not removed by
> cancellation.
>
> **Failure behavior.** Any failed check aborts the transaction with nothing
> committed. The boot stays quarantined exactly as before this addition.
> Recovery is idempotent: cancelling an already cancelled permission returns the
> same proof after daemon, actor or host restart. Settlement deletes the scope's
> permissions with its run. An existing database migrates to v26 with an empty
> table, so boots it registered earlier stay quarantined. An unknown future
> schema version still refuses to open.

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
