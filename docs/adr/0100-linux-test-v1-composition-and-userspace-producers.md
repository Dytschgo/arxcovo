# 0100 Linux TEST v1 composition and stock-Arch userspace producers

Status: Accepted by the owner for v1 on 2026-12-09 (Option B plus seams
B1–B3). Amends [ADR 0096](0096-linux-test-storage-custody.md) and
[ADR 0099](0099-installing-owner-linux-test-custody.md). ADR 0099 stays
Proposed until Step 4. Implementation is pending Steps 3c-1, 3c-2, 3c-3, 3d
and 3e. Every Linux ioctl, quota, mount, timer, socket and KVM path named here
is **unverified on real hardware** until Sentinel exercises it.

Symbol and line references are to `main` at `19df9f2f1`. Every source path is
relative to `crates/arxd/src` unless it starts with `tools/` or `docs/`. Names marked *new* do not exist yet. The step that introduces them
owns their final spelling. They must keep the visibility, inputs and refusals
given here.

## Context

The Step 3c builder found four blockers. Nothing was committed.

1. `compose()` runs before the private `VmStore` opens and before the actor
   exists. `service/linux_test_installed/native/compose.rs:128` calls
   `storage.compose()`, and `service/linux_test_installed/native/compose.rs:130`
   then binds and accepts the actor route (`:187`, `:193`). The store opens
   later, in `service/linux_test_installed/runtime.rs:448`
   (`VmController::open_with_pre_recovery`). The effects first see it at
   `service/linux_test_installed/runtime.rs:470` (`bind_store`).
   Store-backed custody cannot exist at `compose()` time. The route's
   `writer_epoch` (`service/linux_test_installed/native/compose.rs:179`, from
   `service/linux_test_installed/native/deployment.rs:373`) comes from a
   producer lease rather than from `linux_test_writer_v1`.
2. The real `ServiceLedger` needs a `LedgerAuthority`
   (`vm/linux_test_admission/native.rs:116`), which holds an
   `InstalledOwnerScope`. Only the private `InstalledOwnerScope::attest`
   (`vm/linux_test_admission/owner_custody.rs:56`) can mint one. Its only
   production caller is the actor-side `InstalledIssuer::scope`
   (`vm/linux_test_admission/owner_custody/native.rs:102`).
   `ServiceLedger::new` is test-only (`vm/linux_installed/journal.rs:281-284`).
3. The private stage pins none of these: the backing images, the loop device,
   the state descriptor, the golden directory, `HardBound`, the outer
   enrollment details or the designated probe scope.
   `StorageWriter::acquire` (`vm/linux_storage/writer.rs:240`),
   `PinnedEnrollment` (`vm/linux_storage/native/provisioning.rs:52`),
   `KernelVolume` (`vm/linux_storage/native/installed.rs:318`) and `ProbePlan`
   (`vm/linux_storage/native/qualification.rs:39`) need all of them. No
   `VmStore` table holds `GrantFacts`
   (`vm/linux_storage/native/lease.rs:39-53`).
4. Without production callers, partial adapters are dead code under
   `clippy -D warnings`, and new files may not carry `#[allow]`.

ADR 0096 also requires a Btrfs metadata observation that is coherent under the
allocator locks (`vm/linux_storage/native/owner_authority/metadata.rs:39-50`,
`vm/linux_storage/native/provisioning/metadata.rs:24-38`). Stock Arch Linux
has no userspace interface for that, so `StorageFactory::open`
(`vm/linux_storage/native/installed.rs:130`) always refuses with
`Closed::AllocatorUnavailable` on Sentinel.

## Decision 1: Option B, stock-Arch userspace storage producers (amends ADR 0096)

### Honesty statement

On stock Arch Linux, v1 replaces ADR 0096's in-kernel locked-snapshot
guarantee with a conservative userspace estimate plus a headroom margin.

The reason: stock Linux has no userspace syscall that takes the Btrfs
allocator's in-kernel locks (the space-info lock and the chunk mutex) and
holds them from an observation until the commit. `BTRFS_IOC_SPACE_INFO`
returns only total and used bytes per block-group type. The reserved, pinned,
read-only, zone-unusable and may-use counters exist only as separate sysfs
attributes. Nothing can stop a privileged process from starting a balance
between two reads. Kernel background work (delayed refs, transaction commits,
chunk allocation, reclaim) keeps allocating during the estimate.

The admission formula and every refusal stay the same. Only the source of
`MetadataObservation` changes, and its unknowable part is booked as margin.
Every unknown, torn, active or paused maintenance state, ioctl error, identity
mismatch or failed read still fails closed with no fallback. A paused balance
is treated like an active one. Quota, mount, trim-timer, ioctl and sysfs
behavior are **unverified on real hardware** until Sentinel runs them.

### Btrfs `AllocatorIssuer`

Step 3e adds a *new* `StockAllocatorIssuer` and its permit. They implement the
existing `AllocatorIssuer` and `AllocatorPermit` traits
(`vm/linux_storage/native/owner_authority/metadata.rs:39-50`).
`StorageFactory::open` receives the issuer as its `allocator` argument, which
is `Some` only on supported Linux targets.

- `hold(pin)` checks `directory_identity(outer)` and
  `storage::btrfs_identity(outer).fsid` against the pinned `AllocatorPin`. It
  then opens the directory `/sys/fs/btrfs/<fsid>/allocation/` relative to a
  held sysfs root with `O_NOFOLLOW`, and requires `SYSFS_MAGIC`. Any mismatch
  is `UNKNOWN`.
- `status()` issues *new* `storage::btrfs_balance_progress(outer)`
  (`BTRFS_IOC_BALANCE_PROGRESS`) on the held outer descriptor:
  - `ENOTCONN` maps to `Balance::Idle`.
  - A successful reply maps to `Balance::Active`, or to `Balance::Paused`
    when `BTRFS_BALANCE_STATE_RUNNING` is clear.
  - Any other errno maps to `Balance::Unknown`, including `EPERM`.
  - `InstalledMetadataFence::check` already refuses anything except
    `(pin, Balance::Idle)`
    (`vm/linux_storage/native/owner_authority/metadata.rs:91`).
- `coherent_sample()` builds a bracketed estimate:
  1. Call `status()` and require `Idle`.
  2. Read the sysfs counters (pass A).
  3. Call the existing `storage::btrfs_spaces(outer)`
     (`BTRFS_IOC_SPACE_INFO`).
  4. Read the sysfs counters again (pass B).
  5. Call `status()` again and require `Idle`.

  The sysfs counters are read through the held `allocation/` descriptor:
  - Under `/sys/fs/btrfs/<fsid>/allocation/metadata/`: `total_bytes`,
    `bytes_used`, `bytes_reserved`, `bytes_pinned`, `bytes_readonly`,
    `bytes_zone_unusable` and `bytes_may_use`.
  - Directly under `/sys/fs/btrfs/<fsid>/allocation/`: `global_rsv_size` and
    `global_rsv_reserved`.

  The sample passes only when all of these hold:
  - One metadata `BtrfsSpaceInfo` entry carries exactly the pinned profile
    bits (`topology()`, `vm/linux_storage/native/provisioning/metadata.rs:69`).
  - Its `total_bytes` equals sysfs `metadata/total_bytes` in both passes.
  - Pass A and pass B report the same total.
  - The bracket is within `fresh_observation`.

  Each counter takes the larger value from the two passes. `used` takes the
  larger of the ioctl and sysfs values. `global_target` and `global_funded`
  come from `global_rsv_size` and `global_rsv_reserved`.
- `ungranted_demand` is the margin, because the kernel does not expose
  ungranted tickets. The margin is
  `max(staged metadata_margin_bytes, MIN_METADATA_MARGIN = 256 MiB, 2 × global_target)`,
  where `MIN_METADATA_MARGIN` is *new*.
  The existing `allocator_headroom`
  (`vm/linux_storage/native/installed.rs:231`) and
  `MetadataObservation::require_floor`
  (`vm/linux_storage/native/provisioning/metadata.rs:105`) then subtract used
  + reserved + pinned + read-only + zone-unusable + may-use + margin +
  unfunded reserve + `obligated_bytes` (or pending). They also require
  `metadata_floor`. The formula itself does not change.
- `maintenance` is `Maintenance::Excluded` only when both brackets saw `Idle`
  and every check passed. Otherwise it is `Unqualified`. Step 3e updates the
  doc comments on `Maintenance::Excluded`, `AllocatorPermit`,
  `MetadataObserver` and `StorageFactory::open`. On this producer, "Excluded"
  means "observed idle across the bracket", not "prevented by the kernel".

**Known risk R1.** Mainline Linux allows `BTRFS_IOC_BALANCE_PROGRESS` only with
`CAP_SYS_ADMIN`. An issuer running as the non-root installing owner gets
`EPERM`, which maps to `Balance::Unknown`, so TEST stays closed. This ADR does
not grant capabilities. It also does not substitute the unprivileged
`/sys/fs/btrfs/<fsid>/exclusive_operation` attribute. If Sentinel shows
`EPERM`, the owner decides between a reviewed capability-bearing helper (Path A)
and a further amendment that accepts `exclusive_operation` as the balance
source.

### Ext4 `EnforcedGroupQuota`

Step 3e adds a *new* `StockGroupQuota`. It implements `EnforcedGroupQuota`
(`vm/linux_storage/native/owner_authority/quota/linux.rs:32-34`) inside the
confined `GroupQuotaObserver`, which is served through `QuotaEndpoint::open`
(`vm/linux_storage/native/installed.rs:264`). Its descriptor is the enrolled
read-only ext4 view that `require_view`
(`vm/linux_storage/native/installed.rs:285`) has already accepted.
`read_limits(pin, ext4)` returns `QuotaLimits` only when every check below
passes:

1. **Mountinfo.** The `/proc/thread-self/mountinfo` row for the view's
   `statx` mount id passes these checks:
   - The per-mount options include `ro`.
   - The filesystem type is `ext4`.
   - `major:minor` is the enrolled workspace device.
   - The super options include `grpquota` and exclude `noquota`.
   - The mount is not the writer's mount (`separate_view`).
   - The incarnation is `pin.assignment.enrollment.workspace_incarnation`
     (already checked in `GroupQuotaObserver::check`).
2. **Enforcement.** *New* `storage::quota_state(ext4)`:
   - `quotactl_fd(Q_GETINFO, GRPQUOTA)` succeeds.
   - `quotactl_fd(Q_XGETQSTATV)` reports both `FS_QUOTA_GDQ_ACCT` and
     `FS_QUOTA_GDQ_ENFD`.
3. **Limits.** *New* `storage::read_group_quota_limits(ext4, gid)`:
   - `quotactl_fd(Q_GETQUOTA, GRPQUOTA)` returns `QIF_BLIMITS | QIF_ILIMITS`.
   - `dqb_bhardlimit × 1024 == limits.bytes` and
     `dqb_ihardlimit == limits.objects`.
   - Soft limits are zero or equal to the hard limits.
4. **Usage.** The existing `storage::read_group_quota` keeps reporting
   `dqb_curspace`. On ext4 that already includes reserved delayed-allocation
   space (`dquot_get_dqblk` adds `dqb_rsvspace`). This must be confirmed on
   Sentinel.

Missing, unknown, accounting-only or non-enforcing state is `UNCONFIRMED`, as
is any errno, a changed mount or device, a writable view or a limits mismatch.

Linux rule: unprivileged `Q_GETQUOTA` for a group requires that group in the
caller's effective or supplementary groups. Under ADR 0099, the observer runs
with the protected temporary claim-group grant. Without the grant, `EPERM`
fails closed. `Q_GETINFO` and `Q_XGETQSTATV` need no privilege.

### `TrimPolicy`

Step 3e adds a *new* `StockTrimPolicy` that implements `TrimPolicy`
(`vm/linux_storage/native/provisioning/trim.rs:9-11`). Its `TrimEvidence` must
pass the existing `require_exclusion`
(`vm/linux_storage/native/provisioning/trim.rs:28`):

- `workspace` is the held workspace identity, and `revision` is the staged
  `authority_revision`.
- `configured_nodiscard` is true only when the staged mount unit's file
  matches its pinned SHA-256 and its `Options=` contains `nodiscard` and not
  `discard`. The live mountinfo row (`mounts::ext4_mount`,
  `vm/linux_storage/native/provisioning/mounts.rs:104`) must also show no
  `discard`.
- `scheduled` is `TrimAccess::Excluded` only when a read-only systemd manager
  query (`LoadState`, `UnitFileState`, `ActiveState`) reports both
  `fstrim.timer` and `fstrim.service` as `masked`. A unit that is `not-found`
  also qualifies, as does one that is `disabled` and `inactive`.
- `explicit` is `TrimAccess::Excluded` only when both of these hold:
  - Every workload, actor, service and storage-worker thread has an empty
    capability set (`FITRIM` requires `CAP_SYS_ADMIN`), as ADR 0099 already
    verifies.
  - No enabled unit's `ExecStart` invokes `fstrim`.
- Any query failure or other state is `Unqualified`.

Root remains host administration outside the control plane, as in ADR 0099.

## Decision 2 (B1): composition order, store before route and ledger after accept

This replaces the single-phase `compose()`. The F-3 spec §2 invariant ("acquire
storage before any socket, record or grant exists") holds in its strict form.
Alignment §4.11 also holds: there is exactly one `VmStore` open, inside
`VmController::open_with_pre_recovery`. No path calls a second
`VmStore::open`. The store is shared afterwards only through the existing
`VmController::share_native_store` (`vm/controller/native.rs:84`).

### Visibility facades

P1 and P3 run in `crate::service::linux_test_installed`. The storage types are
`pub(in crate::vm::linux_storage)`, and the scope, authority and ledger
constructors are `pub(in crate::vm)`. Service code therefore reaches them only
through these `pub(crate)` facades. Nothing returned by a facade exposes an
`InstalledOwnerScope`, `LedgerAuthority`, `StorageWriterGrant`,
`StorageWriter`, `PinnedEnrollment` or `KernelVolume` outside `crate::vm`.

**Storage custody (Step 3c-1).** A *new* `vm/linux_storage/native/installed/custody.rs`
is re-exported from `vm/linux_storage/native/installed.rs` beside the existing
`pub(crate) use roles::{HeldRoles, ProfilePins}`
(`vm/linux_storage/native/installed.rs:453`). It provides three items:

- `pub(crate) struct StageCustodyPins`: plain owned values with `pub(crate)`
  fields, filled from the stage by
  `service/linux_test_installed/native/deployment.rs` the same way
  `profile_pins` fills `ProfilePins`.
- `pub(crate) struct HostStorageProducers`, with private fields. It holds the
  boxed `AllocatorIssuer`, `EnforcedGroupQuota` and `TrimPolicy` producers.
  Its only constructor is `pub(crate) fn stock() -> Option<Self>`, which
  returns `None` until Step 3e and on unsupported targets.
- `pub(crate) struct InstalledStorageCustody`, with private fields only. Its
  methods:

  | Method | Visibility | Use |
  |---|---|---|
  | `qualify(workspace: OwnedFd, roles: HeldRoles, pins: StageCustodyPins, producers: Option<HostStorageProducers>) -> Result<Self, Closed>` | `pub(crate)` | P0 |
  | `bind_store(&self, store: Arc<VmStore>) -> Result<()>` | `pub(crate)` | P1, at most once |
  | `writer_identity(&self) -> Option<[u8; 32]>`, `writer_epoch_id(&self) -> Option<Id>` | `pub(crate)` | `None` before P1 |
  | `endpoint_identity(&self) -> Result<[u8; 32]>` | `pub(crate)` | from P0 |
  | `settlement(&self) -> Arc<dyn StorageSettlement>`, `qualifier(&self) -> Arc<dyn QualifierCustody>` | `pub(crate)` | refuse before P1 |
  | `probe`, `prepare_clone`, `open_restart_media` | `pub(crate)` | refuse before P1 |
  | `writer_grant(&self) -> Result<StorageWriterGrant>` | `pub(in crate::vm)` | P3 only |

  `Closed` is the existing `pub(crate)` enum
  (`vm/linux_storage/native/installed.rs:58`). `producers = None` maps to
  `Closed::AllocatorUnavailable`.

**Session (Step 3c-2).** `service/linux_test_installed.rs` gains
`pub(crate) use session::ActorSession;` under the same Linux cfg as the private
`mod session` (`service/linux_test_installed.rs:55-61`). The fields stay
private. `ActorSession::assemble` stays `pub(super)`. The new accessors are
listed under Decision 3. A different `vm`-side type is also named
`ActorSession` (`vm/linux_test_admission/native/closure.rs:31`), so
`crate::vm` code names the service type by its full path.

**Ledger (Step 3c-2).** `vm/linux_installed/journal.rs` gains one *new*
`pub(crate)` associated function on the existing `pub(crate)` `ServiceLedger`:

```rust
pub(crate) fn attested(
    session: &crate::service::linux_test_installed::ActorSession,
    store: Arc<VmStore>,
    custody: &InstalledStorageCustody,
) -> anyhow::Result<ServiceLedger>
```

It does four things, in order:

1. Calls `InstalledOwnerScope::attest_accepted(session)` (`pub(in crate::vm)`,
   Decision 3).
2. Calls `custody.writer_grant()`.
3. Builds `LedgerAuthority { scope, storage_writer }`.
4. Returns `ServiceLedger::new(Arc::new(LocalGuestJournal::new(store)?),
   Box::new(auth))`.

`LocalGuestJournal::new` takes `Arc<dyn VmStoreHandle>`, which `VmStore`
implements (`vm/linux_test_admission/native/journal.rs:128`). `ServiceLedger::new`
stays `pub(in crate::vm)` and loses only its `#[cfg(test)]`. The service never
names `InstalledOwnerScope`, `LedgerAuthority` or `StorageWriterGrant`.

### Lifetimes: one custody thread, no self-referential structs

`StorageWriter<'a, G>`, `Enrollment<'a>`, `PinnedEnrollment<'a>`,
`KernelVolume<'a>` and `StorageFactory<'a>` all borrow. `StorageWriter::acquire`
also advances `linux_test_writer_v1.epoch`
(`vm/linux_storage/writer.rs:269`). That rules out acquiring a writer per
operation, because each acquire would invalidate the `LedgerAuthority` epoch
that `verify_current_authority` checks, and it would change `writer_identity`
under stored witnesses.

The rule:

- `InstalledStorageCustody` owns everything it needs: the
  `Arc<VmStore>` (after P1), every held descriptor as `OwnedFd` (workspace,
  `HeldRoles`, golden directory, state directory, both backing images, loop
  device, quota view, sysfs `allocation/`), the owned pin values (paths as
  `PathBuf`, flags as `Vec<u8>`) and `HostStorageProducers`.
- At P0, `qualify` builds `PinnedRoles<'_>`, `StorageFactory<'_>` and the
  `require_view` check on its own stack and drops them before returning.
- At P1, `bind_store` moves the owned state into one dedicated storage custody
  thread (*new*). On that thread's stack, it builds `Enrollment<'_>`,
  `PinnedEnrollment<'_>`, `KernelVolume<'_>`, the store-backed journals and
  exactly one `StorageWriter<'_>` through `StorageWriter::acquire`. It keeps
  them until shutdown.
- `settlement`, `qualifier`, `probe`, `prepare_clone`, `open_restart_media` and
  `writer_grant` are bounded synchronous requests to that thread, each with a
  deadline. If the thread exits or the writer is invalidated, every later
  request refuses, and TEST closes through the existing fence.
- No struct holds a borrow of a sibling field.

### Phases

**P0, compose (no store, no socket).** `compose()`
(`service/linux_test_installed/native/compose.rs:118`) does the following:

- It authenticates the stage (`current_stage`, with the digest pinned at
  `ACK`) and builds `profile_pins` and `StageCustodyPins`.
- It holds the workspace and checks `HeldRoles::hold` against the staged
  profile, as `InstalledStorage::open` does today.
- It calls `InstalledStorageCustody::qualify(.., HostStorageProducers::stock())`,
  which opens a transient `StorageFactory::open`, then runs
  `qualify_allocator()` and `require_view(view, enrollment)`.
- It opens the `PairedClock`.
- It acquires the first `Phase::Admission` witness. `witness::acquire` does not
  require a live actor in the Admission phase.
- It returns `NativeInstalledEffects` in a pre-route state, with no
  `ActorSession`, `ServiceLedger` or `QualifierInputs`.

**Placeholder actor in P0 and P1.** `NativeInstalledEffects` holds one *new*
late-bound actor slot that implements `ActorRpc`. Before P2, `alive()` returns
false and every RPC refuses. These all hold this slot:

- `WitnessSources.actor` (`service/linux_test_installed/witness.rs:172`);
- the `rpc` passed to `with_parts`
  (`service/linux_test_installed/native/compose.rs:216-217`);
- the `ActorBackendProxy` behind `live_backend()`.

P2 sets the slot exactly once, atomically, to the accepted `ActorSession`. It
is never reset. A failed session closes TEST rather than rebinding.

**Retiring `StorageProducers`.** `StorageProducers`, `InstalledStorage::compose`
and `InstalledStorage::open`'s `writer_lease` call are removed
(`service/linux_test_installed/native/deployment.rs:84-96`, `:113-150`). Each
of their outputs gets a named replacement:

| Old source | Replacement |
|---|---|
| `writer_lease().0`, which feeds `DeploymentRecord::writer_epoch` | `custody.writer_epoch_id()`: the first 16 bytes of `writer_identity`. |
| `writer_lease().1`, which feeds `DeploymentRecord::writer_identity` | `custody.writer_identity()`: the existing `GuestStorage::writer_epoch_digest` (`vm/linux_storage/native/guest.rs:198`) of `GuestStorage::from_writer` (`:189`) over the single P1 writer. It is fixed for the writer's lifetime. |
| `writer_lease().2`, which feeds `DeploymentRecord::endpoint_identity` | `custody.endpoint_identity()`: SHA-256 of `b"arxcovo/linux-test/storage-endpoint/v1\0"`, followed by the held quota view's `DirectoryIdentity` (mount, major, minor, inode, little-endian), the workspace incarnation and the ext4 UUID. It is computed after `require_view` passes at P0 and recomputed from the held view descriptor on every `DeploymentFacts::current()`. Drift refuses. |
| `ledger()` | `ServiceLedger::attested` in P3. |
| `settlement()` | `custody.settlement()` (below). |
| `qualifier()` | `custody.qualifier()` (below). |
| `probe(bytes, objects)` | `custody.probe`, which runs `qualification::run` with the B3 `ProbePlan`. |

Before P1, `DeploymentFacts::current()` reports
`writer_identity = [0; 32]`. `witness::acquire` already requires it to be
nonzero outside `Phase::Admission`
(`service/linux_test_installed/witness.rs:187-191`), so every Release or
Qualification witness refuses until P1. `release.rs:123-124` and
`qualification.rs:71-72, 86-87` in `service/linux_test_installed/` then see a
stable nonzero value. After P3, the runtime acquires a fresh Admission witness
to replace the P0 one in `last_good`. It does this before it writes any record,
so no stored witness ever carries the pre-P1 zero.

`custody.settlement()` implements `StorageSettlement`
(`vm/linux_installed/guest.rs:83`). `settled(offline)` builds the
`CleanupRequest` for the offline generation's disposal operation and the
enrollment journal. The custody thread runs `sweep::sweep(&request,
&store_cleanup_ledger, &mut writer, preparation_root, now)`
(`vm/linux_storage/native/sweep.rs:156`). The result maps as follows:

- `Outcome::Settled(_)` or `Outcome::AlreadySettled` returns `(true, true)`.
- `Outcome::Nothing`, `Halt::Refused` and `Halt::Retained` all return
  `(false, false)`. The charge stays held, and an unconfirmed result is never
  reported as settled.

`custody.qualifier()` implements `QualifierCustody`
(`vm/linux_installed/qualifier.rs:430`):

- `journal_permit(directory)` succeeds only when `directory` is the service's
  held `linux-test-qualifier` directory and the P1 writer still passes
  `StorageWriter::check` for its epoch.
- `plan()` serializes a `linux_kvm_worker::Plan`
  (`vm/linux_kvm_worker.rs:173`). Its `qemu` and `bios` come from
  `assets.qemu` and `assets.seabios`, held under `guest.asset_anchor` (B3), and
  its `charge` and `limits` come from `designated_probe` and the workload.
  `attempt`, `claim` and `challenge` are minted fresh on each call.

**P1, store and storage custody (still no socket).**
`InstalledTestRuntime::open` (`service/linux_test_installed/runtime.rs:416`)
opens the store once through `VmController::open_with_pre_recovery`.

- Pre-route recovery uses the ledger only. `StartupReconciler`
  (`service/linux_test_installed/runtime/recovery.rs:40`) settles unregistered
  pending Starts under ADR 0096. Any obligation that needs a live actor stays
  unresolved and is latched (`latch_unresolved`). It runs only after P3, from
  `start_background`.
- `installed_ensure_enrollment` runs next.
- The extended `bind_store` (`service/linux_test_installed/runtime.rs:470`;
  trait default at `service/linux_test_installed/runtime.rs:289`) binds the
  golden catalog as today. It then calls
  `custody.bind_store(controller.share_native_store())`, which starts the
  custody thread described above. That thread builds `PinnedEnrollment`,
  `Enrollment` and `KernelVolume` from the B3 pins and the held `state`,
  `backing` and `loop_device` descriptors. It runs `StorageWriter::acquire`
  once and binds the store-backed `SupervisorJournal`, `ProbeCustody` and
  `CleanupLedger` (Step 3c-3).
- `service/linux_test_installed/runtime.rs:432-445` currently reads
  `grant_registry()`, `live_backend()` and `witnesses()` before the store
  opens. During P1:
  - `live_backend()` refuses with `Refusal::GateClosed` through the placeholder
    slot.
  - `grant_registry()` returns `None`, and the runtime holds no registry.
  - `witnesses()` returns the P0 admission witness.

**P2, route.** A *new* `InstalledTestEffects::bind_route(&controller, &scope)`
runs right after `bind_store`, before the runtime is constructed or
registered. It builds `RouteConfig` with `writer_epoch =
custody.writer_epoch_id()`. It then calls `ActorRoute::bind` and
`route.accept()`, which verify `SO_PEERCRED`, the pidfd, the start ticks, the
cgroup and `INVOCATION_ID`, then publish `owner-enrollment.v1` and send
`Enrolled`. Next it sets the actor slot, then creates
`GrantRegistry::new(session.epoch())` and the heartbeat. The runtime takes its
grant registry and the clock-failure hook
(`service/linux_test_installed/runtime.rs:454-461`) only after `bind_route`
returns.

**P3, ledger (before any service).** Still inside `bind_route`, immediately
after `accept()`:

1. Call `ServiceLedger::attested(&session, controller.share_native_store(),
   &custody)`.
2. Pass the result to `open_server(session.invocation(), boot,
   Some(ledger), leaves)` (`vm/linux_installed/journal.rs:545`), which builds
   the `GuestJournalServer`.
3. Bind `custody.qualifier()` through `QualifierInputs::from_custody`.
4. Refresh the admission witness.

Until P3 completes, `qualify`, `vm_create`, guest birth, `prepare_clone` and
`open_restart_media` all refuse.

If any phase fails, `InstalledTestRuntime::open` fails and TEST stays closed.
A failure after P2 drops the session, retires its grants and closes the route.
Nothing that an earlier phase minted stays live.

## Decision 3 (B2): service-side `InstalledOwnerScope` witness (amends ADR 0099)

**Surface.** In `vm/linux_test_admission/owner_custody.rs`, add one associated
function inside the existing `impl InstalledOwnerScope`, compiled only on the
same Linux x86-64 LP64 GNU and musl cfg as `mod native`:

```rust
pub(in crate::vm) fn attest_accepted(
    session: &crate::service::linux_test_installed::ActorSession,
) -> Result<InstalledOwnerScope>
```

Its body is `Self::attest(&service::ServiceScopeProbe::new(session)?)`.
`ServiceScopeProbe` lives in a *new* private child module
`vm/linux_test_admission/owner_custody/service.rs`. It is the only new
`ScopeWitness` implementation, and it contains no `attest(` call and no
`impl InstalledOwnerScope`. `vm/linux_test_admission/owner_custody/native/*`
stays unchanged. The only caller of `attest_accepted` is `ServiceLedger::attested`.

`ActorSession` (`service/linux_test_installed/session.rs:52`) is the only
input. Only `ActorRoute::accept` builds one (`assemble` is `pub(super)`). The
session gains these *new* `pub(crate)` read-only borrow accessors:

- `peer_fd()`: a duplicate of the request-lane socket, made in `assemble`, so
  `SO_PEERCRED` can be read without taking the lane lock.
- `pidfd()`: the original accept-time pidfd
  (`service/linux_test_installed/session.rs:55`).
- `installed_root()`: an installed-root directory descriptor that
  `ActorRoute::bind` opens (*new*; today the route keeps only `root: PathBuf`).
- `enrollment_record()`: the exact `[u8; ENROLLMENT_LEN]` bytes that
  `publish_enrollment` wrote.
- `enrolled()`: the installation and principal sent in `Enrolled`.

No `ScopeIdentity`, field value or path crosses the call.

**Construction rule.** `InstalledOwnerScope` is built only from:

- (a) the service's own immutable `owner-enrollment.v1`;
- (b) a live kernel `SO_PEERCRED` check on the accepted actor socket.

The caller supplies no trust. `ServiceScopeProbe`'s `ScopeWitness` methods work
as follows.

`enrollment()` re-reads `owner-enrollment.v1` through `installed_root()`. The
file must be a regular, single-link, mode-0400 file of exactly 364 bytes,
owned by the service UID, and opened with `O_NOFOLLOW`. Its bytes must equal
`enrollment_record()`. It decodes with the same field mapping the actor issuer
uses in `observe_live_scope`
(`vm/linux_test_admission/owner_custody/native/scope.rs:175`):

- `Invocation.process = birth_id(pid, start_ticks)`.
- `image` is the live executable `FileIdentity`, compared with the record's
  `(dev, ino)`.
- The namespaces are the live actor's, compared with the record.

**Record-sourced fields (honesty boundary).** On the service side, these
fields come from the service's own record:

- `enrollment` and `issuer_epoch`;
- both invocation IDs;
- the owner `peer` and `session` tags;
- `policy_generation` and `workload_policy`;
- `writer_epoch`.

The actor side reads the same values from the `ARXAUTH1` grant, which
`grant_payload` derives from that same record
(`service/linux_test_installed/authority.rs`). Both sides therefore share one
origin, written by the service.

The witness also requires the record's `writer_epoch` to equal
`custody.writer_epoch_id()`, through the `InstalledStorageCustody` that
`ServiceLedger::attested` passes to the probe.

The service-side witness proves less than the actor side:

- It proves that the service's own record is intact.
- It proves that the record matches live kernel facts about the accepted peer
  and the service itself.
- It does not prove that the workload policy is in force on any child. That
  remains the actor-side `OwnerChildProof` and `ChildWitness` path under
  ADR 0099.

`observe_invocations()` samples the live processes:

- **Actor.** `rustix::net::sockopt::socket_peercred(peer_fd())` must give pid, uid and gid equal to
  the record's actor pid and owner. The original accept-time `pidfd()` must
  be live, and the actor's start ticks are read from `/proc/<pid>/stat` before
  and after that liveness check. `/proc/<pid>/status` must show all four UIDs
  equal and all four GIDs equal, through `check_actor_status`
  (`service/linux_test_installed/actor.rs:54`). The `INVOCATION_ID` must equal
  the record, and so must the executable identity.
- **Service.** The live service must match the record: its own pid, start
  ticks, `/proc/self/exe` identity and `witness::service_invocation()`, plus
  `getuid`/`getgid` equal to the record's `service_ids`.
- **Host.** `/proc/self/ns/{pid,user,cgroup,mnt}` and
  `witness::host_boot_id()` must equal the record.
- **Installation and principal.** `enrolled()` must equal the stage's `host()`
  installation and the enrollment's principal.

`ServiceLedger` and its journal server then refuse any `ReplayQuery` that names
another installation or principal.

After building the identity, the probe re-runs `socket_peercred(peer_fd())`
and the liveness check on the same original accept-time `pidfd()`. It never
opens a fresh pidfd, because a fresh one could name a recycled pid. Any change
between the two samples is `Refusal::Binding`.

`attest` already requires `expected == observed && expected.valid()`. That
rejects zero IDs, equal service and actor invocations or processes, a zero
policy generation and a zero workload policy. It also rejects an ineligible
`Owner` (uid below 1000), so a root actor fails.

**Fences.** All existing probes stay as they are. That includes
`call_attest_fabricated`, `scope_tuple_ctor`, `scope_tuple_field`,
`impl_scope_witness`, `open_installed_fabricated_scope`, the issuer and
receipt probes, and the probes from `linux_guest_fence_probes.py` and
`linux_f3_probes.py`
(`tools/ci/authority-fence/test_linux_owner_custody_compiler.py:48-98`).
Step 3c-2 adds compiler probes run from a VM sibling:

| Probe | Code | Expected error |
|---|---|---|
| `attest_accepted_fabricated` | `InstalledOwnerScope::attest_accepted(&id)` with `id: ScopeIdentity` | `E0308` |
| `service_mod_private` | `use {MOD}::service as _S;` | `E0603` |
| `service_probe_ctor` | names `{MOD}::service::ServiceScopeProbe` | `E0603` |
| `session_mod_private` | `use crate::service::linux_test_installed::session as _M;` | `E0603` |
| `session_assemble_private` | `crate::service::linux_test_installed::ActorSession::assemble` (through the `pub(crate)` re-export) | `E0624` (private associated function; the type itself is reachable) |
| `session_field_private` | `|s: &ActorSession| &s.pidfd` | `E0616` |

Step 3c-2 also adds a census test to
`tools/ci/authority-fence/test_linux_owner_custody.py`. It reads every tracked
`.rs` file under `crates/arxd/src` and masks comments and literal contents
before it matches anything, so only code is scanned:

- Line comments, block comments, doc comments, strings, raw strings and char
  or byte literals are blanked.
- Offsets and newlines stay in place, so a hit reports its real source line.
- The masking follows the existing authority and quarantine helper convention:
  `_LEXEME` and `_mask_comments` in `tools/ci/test_guest_ps_quarantine.py:31-57`,
  which has the same lexeme shape as `RUST_TOKEN` in
  `tools/ci/check-tracked-rustfmt.py:31-39` ("so comments and literals stay
  opaque").
- The census keeps its own copy of that regex rather than importing a test
  module.
- A unit test proves that `attest(` inside a line comment, a doc comment, a
  block comment, a string and a raw string produces no hit.

On the masked code, the census asserts every pattern below. The expected hits
are verified against `19df9f2f1`:

| Scope | Pattern | Hits at `19df9f2f1` | Allowed after Step 3c-2 |
|---|---|---|---|
| `vm/linux_test_admission/owner_custody.rs` and every file under `vm/linux_test_admission/owner_custody/` | `\battest\s*\(` | `vm/linux_test_admission/owner_custody.rs:56` (definition), `vm/linux_test_admission/owner_custody/native.rs:103` (`InstalledIssuer::scope`), `vm/linux_test_admission/owner_custody/fixtures.rs:24, 54, 186, 201` (`#[cfg(test)]`) | The same, plus the one `Self::attest(` call inside `attest_accepted` in `vm/linux_test_admission/owner_custody.rs` |
| crate | `\bInstalledOwnerScope\s*::\s*attest\s*\(` | `vm/linux_test_admission/owner_custody/native.rs:103`, `vm/linux_test_admission/owner_custody/fixtures.rs:24, 54, 186, 201` | Unchanged |
| crate | `\bimpl\b[^{;]*\bInstalledOwnerScope\b[^{;]*\{` | `vm/linux_test_admission/owner_custody.rs:55` | Unchanged: `vm/linux_test_admission/owner_custody.rs` only |
| crate | `\bInstalledOwnerScope\s*\(` | `vm/linux_test_admission/owner_custody.rs:53` (the tuple struct) | Unchanged: `vm/linux_test_admission/owner_custody.rs` only |
| crate | `\bScopeWitness\s+for\b` | `vm/linux_test_admission/owner_custody/native/scope.rs:237`, `vm/linux_test_admission/owner_custody/fixtures.rs:10` | The same, plus `vm/linux_test_admission/owner_custody/service.rs` |
| crate | `\battest_accepted\s*\(` | none | `vm/linux_test_admission/owner_custody.rs` (definition) and `vm/linux_installed/journal.rs` (`ServiceLedger::attested`) only |

The first pattern has zero hits under `vm/linux_test_admission/owner_custody/native/`. Without masking,
it would match the frozen doc comment at
`vm/linux_test_admission/owner_custody/native/installed.rs:48` ("may attest
(…"), which is why masking is required. `\battest\s*\(` and
`InstalledOwnerScope\s*::\s*attest\s*\(` cannot match `attest_accepted(`,
because `_` follows `attest`. Rows 1 and 2 together cover the
`Self::attest(`, `InstalledOwnerScope::attest(` and bare `attest(` forms.
Because `impl InstalledOwnerScope` is confined to `vm/linux_test_admission/owner_custody.rs`, no child
module can add a method that calls `Self::attest`.

Together with visibility, the census proves that no other construction path
exists outside `owner_custody`.

**Review.** B2 lands alone in Step 3c-2, as a one-concern PR. It needs both the
standard independent R1 review and a dedicated, security-focused independent
Claude `claude-opus-5-5` high review. The two reviews run in separate threads,
and neither reviewer may be the builder.

## Decision 4 (B3): stage pins, `GrantFacts` persistence and the Step 3d wire contract

### Private-stage pins (Step 3c-1)

The stage `VERSION` (`service/native/linux_test_selection/stage.rs:53`) rises
from 1 to 2 for the host, release and preparation records together. A
version-1 set refuses, and the installer stages again. All new objects use
`deny_unknown_fields` and have no defaults. Each file stays within the
existing 16,384-byte leaf bound. Identifiers are nonzero `Hex<N>`. Paths are
`canonical_absolute` or single `component`
(`service/native/linux_test_selection/stage/profile.rs:142-155`).

`HostRecord` (`service/native/linux_test_selection/stage.rs:161-163`) gains
`custody`:

- `authority_revision: Hex<16>`. It is `Enrollment.authority_revision` and the
  `TrimEvidence.revision`.
- `hard_bound: { revision: Hex<16>, filesystem: "ext4", bytes: u64 }`. The
  other fields come from the existing profile rather than a second pin:
  `workspace` and `outer` from `storage_profile`, `workspace_uuid =
  storage_profile.ext4_uuid` and `outer_metadata_floor =
  storage_profile.metadata_floor` (nonzero).
- `filesystem_scope: { filesystem_bytes: u64, workspace_inode_floor: u64 }`.
  Both are nonzero and feed `FilesystemScope`.
- `outer: { tree: u64, uuid: Hex<16>, incarnation: Hex<16>, mount_root: path,
  mountpoint: path, mount_flags: ascii≤256, super_flags: ascii≤256,
  pending_metadata: u64 }`. This is the rest of `OuterEnrollment`. `fsid` and
  `metadata_profile` come from `storage_profile`.
- `golden_dir: { path: canonical_absolute, directory: Directory }`. It gives
  `EnrollmentPaths.golden`, `Enrollment.golden` and the `PinnedDirectory`.
- `backing: { workspace: Backing, golden: Backing }`, where `Backing = { leaf:
  component, inode: u64, generation: Hex<4>, incarnation: Hex<16> }`. A backing
  is opened read-only under the held outer directory. These are the two
  `BackingImage` values. `incarnation` is the `GrantFacts.backing` identity.
- `loop_device: { path: "/dev/loop<N>", rdev_major: u32, rdev_minor: u32 }`. It
  is held as a block device whose `loop_backing` names `backing.workspace`.
- `state_dir: { path: canonical_absolute, directory: Directory }`. This is the
  `KernelVolume.state` descriptor.
- `quota_view: { path: canonical_absolute, directory: Directory }`. This is the
  read-only view, and it must satisfy `separate_view`.
- `designated_probe: { scope: ClaimScope, claim_bytes: u64, charge_bytes: u64,
  over_budget_bytes: u64 }`.
  - `ProbePlan.designated = scope.id`, `limits` comes from `storage`, and
    `owner = identities.owner_uid`.
  - `prior_epoch` is read from `linux_test_writer_v1`, never staged.
  - `claim: Allocation` is minted per run from the reserved preparation
    operation and its store activity, with fresh distinct nonzero
    `key`/`vars`.
  - `charge_bytes == storage.probe_bytes`. It is a multiple of 4096 and at
    most `MAX_PROBE_BYTES`.
  - The scope gid differs from both the owner gid and the VM claim gid.
- `metadata_margin_bytes: u64`. It is at least 64 MiB and is the staged term
  of the Option B margin.
- `trim: { mount_unit: component, unit_sha256: Hex<32> }`.

`Golden` (`service/native/linux_test_selection/stage.rs:150-152`) gains
`disk_length` and `vars_length` (both nonzero), so
`Enrollment.golden_pins: [ArtifactPin; 2]` is complete.

`HostRecord` also gains `guest`, which Step 3d and the P3 qualifier plan
consume:

- `asset_anchor: { path: canonical_absolute, directory: Directory }`. This is
  the held asset anchor of [ADR 0095](0095-held-qemu-assets-for-linux-qualification.md).
- `leaves: { qemu, seabios, ovmf_code, bootstrap }`, each a `component` under
  the anchor. Each is verified against the existing
  `assets.{qemu,seabios,ovmf_code,bootstrap}` `AssetPin` (length, full
  SHA-256 and verity digest).
- `launcher_argv`: at most 16 entries, each 1–256 bytes of printable ASCII with
  no NUL. This is the `launcher()` argument vector.
- `network_namespace: { path: "/run/netns/<component>", inode: u64,
  device_major: u32, device_minor: u32 }`. It is bound to the existing
  `policy.network` digest.

The distribution receipt is already pinned (`HostRecord.distribution`: the
exact length and SHA-256 of `linux-test-distribution.json`) and does not
change. `GuestMedia` (`vm/linux_test_admission/native/birth.rs:106`) has no
kernel or initrd role, because guests boot through UEFI, so no kernel or
initrd pin is added. The guest firmware is `ovmf_code`. SeaBIOS stays
qualifier-only. The seed, disk and VARS are per-clone storage objects
(`GuestMediaFiles`), not stage pins.

### `GrantFacts` tables (Step 3c-3)

Add one migration, `MIGRATE_V23`, to the existing private `VmStore`. Raise
`VM_SCHEMA_VERSION` (`store/vm.rs:82`) from 22 to 23 and add a
`version < 23` arm in `store/vm/connection.rs`. No other SQLite database is
created.

`SupervisorJournal` (`vm/linux_storage/native/lease.rs:274-281`) returns two
kinds of value, and the store backs each kind differently:

- **Lease values**, fixed once `bind` has run: `Grant { pin, facts, quota }`
  (`vm/linux_storage/native/lease.rs:265-269`) and `(LeasePin, GrantFacts)`.
  These are stored in the new `linux_test_grant_v1`.
- **Scope values**, which change over the life of a claim scope: `Released`,
  `DisposalIntent` and `PriorBoot`. No lease column stores them. Each
  readback is computed inside the caller's own `VmStore` transaction from rows
  that existing transactions already write. The journal therefore always
  agrees with the rows that the same transaction goes on to check or update.

A set-once lease snapshot cannot represent the scope values, for two reasons:

- `check_released` runs on every allocation observation, boot-file open and
  preparation step (`vm/linux_storage/native/effects.rs:399`,
  `vm/linux_storage/native/boot.rs:36`,
  `vm/linux_storage/preparation/boot.rs:128`). `Released` starts as
  `NeverLaunched`. It becomes unreadable while a worker may be live, becomes
  `Reaped` once that worker closes, and repeats this for each restart
  (`record_restart`, `store/vm/linux_test/boots.rs:62-71`).
- Production code verifies a release owner before the store records the
  release. `verify_release_owner` runs before `release_boot`
  (`vm/linux_storage/preparation/ledger.rs:459-475`) and before
  `pin_disposal_release` (`vm/linux_storage/preparation/ledger.rs:646-650`).

`LeasePin` is `{ assignment, lease, generation }`, and `Assignment` is
`{ enrollment: EnrollmentPin, allocation: Option<Allocation>, scope:
ClaimScope, limits: QuotaLimits }`
(`vm/linux_storage/native/owner_authority/contract.rs:92-97, 157-164`).

```sql
CREATE TABLE linux_test_grant_v1 (
    lease BLOB PRIMARY KEY CHECK (length(lease)=16 AND lease<>zeroblob(16)),
    generation INTEGER NOT NULL CHECK (generation>0),
    -- Assignment.enrollment: EnrollmentPin, one column per field.
    pin_binding BLOB NOT NULL CHECK (length(pin_binding)=32 AND pin_binding<>zeroblob(32)),
    journal BLOB NOT NULL CHECK (length(journal)=32 AND journal<>zeroblob(32)),
    pin_issuer BLOB NOT NULL CHECK (length(pin_issuer)=16 AND pin_issuer<>zeroblob(16)),
    pin_invocation BLOB NOT NULL CHECK (length(pin_invocation)=16 AND pin_invocation<>zeroblob(16)),
    pin_boot BLOB NOT NULL CHECK (length(pin_boot)=16 AND pin_boot<>zeroblob(16)),
    ws_mount INTEGER NOT NULL CHECK (ws_mount>0),
    ws_major INTEGER NOT NULL CHECK (ws_major>=0),
    ws_minor INTEGER NOT NULL CHECK (ws_minor>=0),
    ws_inode INTEGER NOT NULL CHECK (ws_inode>0),
    outer_mount INTEGER NOT NULL CHECK (outer_mount>0),
    outer_major INTEGER NOT NULL CHECK (outer_major>=0),
    outer_minor INTEGER NOT NULL CHECK (outer_minor>=0),
    outer_inode INTEGER NOT NULL CHECK (outer_inode>0),
    outer_fsid BLOB NOT NULL CHECK (length(outer_fsid)=16 AND outer_fsid<>zeroblob(16)),
    metadata_profile INTEGER NOT NULL CHECK (metadata_profile<>0),
    ext4_uuid BLOB NOT NULL CHECK (length(ext4_uuid)=16 AND ext4_uuid<>zeroblob(16)),
    ws_incarnation BLOB NOT NULL CHECK (length(ws_incarnation)=16 AND ws_incarnation<>zeroblob(16)),
    pin_owner INTEGER NOT NULL CHECK (pin_owner BETWEEN 1000 AND 4294967294),
    pin_primary_gid INTEGER NOT NULL CHECK (pin_primary_gid BETWEEN 1 AND 4294967294),
    -- Assignment.scope: exact join to the existing scope row.
    scope_id BLOB NOT NULL REFERENCES linux_test_scope_v1(id),
    -- Assignment.allocation: Option<Allocation>, all NULL or all set.
    alloc_operation BLOB CHECK (alloc_operation IS NULL OR (length(alloc_operation)=16 AND alloc_operation<>zeroblob(16))),
    alloc_generation BLOB CHECK (alloc_generation IS NULL OR (length(alloc_generation)=16 AND alloc_generation<>zeroblob(16))),
    alloc_activity INTEGER CHECK (alloc_activity IS NULL OR alloc_activity>0),
    alloc_vars BLOB CHECK (alloc_vars IS NULL OR (length(alloc_vars)=16 AND alloc_vars<>zeroblob(16))),
    alloc_key BLOB CHECK (alloc_key IS NULL OR (length(alloc_key)=16 AND alloc_key<>zeroblob(16) AND alloc_key<>alloc_vars)),
    -- The WriterEpoch.number that bind() checked; NULL for a lease granted
    -- with its allocation already set (it is never bound).
    bound_writer_epoch INTEGER CHECK (bound_writer_epoch IS NULL OR bound_writer_epoch>0),
    -- Assignment.limits: QuotaLimits.
    limit_objects INTEGER NOT NULL CHECK (limit_objects>0),
    limit_bytes INTEGER NOT NULL CHECK (limit_bytes>0),
    -- GrantFacts, matching GrantFacts::require (lease.rs:56-75).
    unlinked_bytes INTEGER NOT NULL CHECK (unlinked_bytes>=0),
    reserved_bytes INTEGER NOT NULL CHECK (reserved_bytes>=0),
    live_inodes INTEGER NOT NULL CHECK (live_inodes>0),
    peak_live_objects INTEGER NOT NULL CHECK (peak_live_objects>0),
    peak_charged_bytes INTEGER NOT NULL CHECK (peak_charged_bytes>0),
    legacy_mount_workspace INTEGER NOT NULL CHECK (legacy_mount_workspace>0),
    legacy_mount_outer INTEGER NOT NULL CHECK (legacy_mount_outer>0 AND legacy_mount_outer<>legacy_mount_workspace),
    backing BLOB NOT NULL CHECK (length(backing)=16 AND backing<>zeroblob(16)),
    CHECK ((alloc_operation IS NULL) = (alloc_generation IS NULL)
       AND (alloc_operation IS NULL) = (alloc_activity IS NULL)
       AND (alloc_operation IS NULL) = (alloc_vars IS NULL)
       AND (alloc_operation IS NULL) = (alloc_key IS NULL)),
    CHECK (bound_writer_epoch IS NULL OR alloc_operation IS NOT NULL),
    UNIQUE (journal, generation)
) STRICT, WITHOUT ROWID;
```

**Integer conversion.** Rust `u64` values go into SQLite `INTEGER` (`i64`)
through `i64::try_from(v)?`, and come back through `u64::try_from(i)?`. A
value above `i64::MAX` refuses the write, and a negative stored value refuses
the read. Both refusals are `Denied(Refusal::CleanupUnconfirmed)`. There are
no `as` casts. This follows the existing store convention
(`vm/linux_storage/clone.rs:419-420`, `store/vm/installed_linux.rs:352, 370`).
The same rule applies to `u32` columns, through `i64::from` on write and
`u32::try_from` on read.

**Lease values: sources and writers.**

- `LeasePin.lease` and `LeasePin.generation` come from `lease` and
  `generation`.
- `Assignment.enrollment` comes from the `pin_*`, `ws_*`, `outer_*`,
  `journal`, `metadata_profile`, `ext4_uuid` and `ws_incarnation` columns, one
  per `EnrollmentPin` field
  (`vm/linux_storage/native/owner_authority/contract.rs:31`).
- `Assignment.scope` comes from `LEFT JOIN linux_test_scope_v1 s ON s.id =
  scope_id`: `id`, `gid`, `anchor`, `baseline_objects` and `baseline_bytes`.
  It also requires `s.journal = journal`. A missing scope row refuses.
- `Assignment.allocation` comes from `alloc_*`. All NULL means `None`.
- `Assignment.limits` comes from `limit_objects` and `limit_bytes`.
- `GrantFacts` (`vm/linux_storage/native/lease.rs:39-53`) is
  `unlinked_bytes`, `reserved_bytes`, `live_inodes`, `peak =
  ClaimAllocation { live_objects: peak_live_objects, charged_bytes:
  peak_charged_bytes }`, `legacy_mounts = [legacy_mount_workspace,
  legacy_mount_outer]` and `backing`.

Each lease value has one writer:

- **`grant(expected)`** is called by `SupervisorIssuer::hold`
  (`vm/linux_storage/native/lease.rs:293-294`), which runs inside
  `InstalledOwnerAuthority::lock`
  (`vm/linux_storage/native/owner_authority.rs:197`) on every
  `PinnedEnrollment` `WriterCustody::acquire`
  (`vm/linux_storage/native/effects.rs:116-122`). That includes the acquire
  inside `StorageWriter::acquire` (`vm/linux_storage/writer.rs:250`). In
  one immediate transaction, `grant`:
  1. checks `expected` against the B3 pins and the custody thread's live
     measurement;
  2. mints a fresh random nonzero `lease`;
  3. sets `generation` to one more than the journal's current maximum
     generation, or 1 if there is none;
  4. inserts the row, with `alloc_*` copied from `expected.allocation` and
     `bound_writer_epoch` NULL.
- **`bind(lease, epoch, allocation)`** is called by `HeldGrant::bind`
  (`vm/linux_storage/native/lease.rs:383-411`), from
  `OwnerWriterFence::bind_reservation`
  (`vm/linux_storage/native/owner_authority.rs:370`). In one immediate
  transaction, `bind`:
  1. requires `epoch.binding = pin_binding`, and requires `(epoch.binding,
     epoch.number)` to equal `linux_test_writer_v1(binding, epoch)`;
  2. runs `UPDATE … SET alloc_* = allocation, bound_writer_epoch =
     epoch.number WHERE lease = ?1 AND alloc_operation IS NULL`, which must
     change exactly one row. `lease` and `generation` stay unchanged, as
     `HeldGrant::bind` requires.
- **`current(lease)`** is a pure readback. It also requires `pin_binding` and
  `journal` to equal the current `linux_test_writer_v1` row.

Apart from that single `bind` update, rows are never rewritten. This ADR never
deletes them.

**Scope values: readbacks and writers.** Each readback first loads the lease
row and rebuilds its `LeasePin`. That pin is the returned `pin`, which
`HeldGrant::readback` requires to equal the held pin
(`vm/linux_storage/native/lease.rs:357`). `Released` and `DisposalIntent`
also need `allocation = Some(a)` and refuse otherwise. With `scope =
scope_id` and `op = a.operation`:

`released(lease)` is computed in three steps:

1. **Run row.** `current_boot_with_release(db, scope)`
   (`store/vm/linux_test/boots.rs:132-158`) reads the run row through
   `LEFT JOIN linux_test_run_v1 r ON r.scope_id = scope_id`, because the row
   may not exist yet.
2. **`worker`.**
   - No run row: `WorkerRelease::NeverLaunched`.
   - A run row with a closed attempt: `WorkerRelease::Reaped(BootEpoch from
     r)`. The closed attempt is a `linux_test_guest_attempt_v1` row in phase
     12 `Closed` or 13 `SettledReleased` whose decoded record has
     `run_meta = (op, r.epoch, r.activity, r.worker, r.transport)`.

     Its writer is the existing `ServiceLedger` application of
     `AttemptTransition::MarkClosed`. The service seals that closure under
     its own held leaf and pidfd witness
     (`vm/linux_installed/journal.rs:388-410`) and applies it through
     `GuestLedger` (`vm/linux_test_admission/native/ledger.rs:167`, on the
     same `VmStore`, `:62`). At reservation, `ORIGIN_SQL`
     (`vm/linux_test_admission/native/ledger.rs:44-60`, checked at `:226`)
     bound that attempt to exactly this run row.
   - Any other state refuses with `Denied(Refusal::CleanupUnconfirmed)`. That
     includes a run row with no closed attempt, since the worker may be live,
     and a set `release_owner` with no closed attempt.
3. **`owner`.** The first matching rule applies:
   1. `disposal_owner(db, op, scope)`
      (`store/vm/linux_test/settlement.rs:129-161`). Its writer is
      `designate_disposal` (`store/vm/linux_test/settlement.rs:163-200`).
      Every caller runs `designate_disposal` before any check that passes
      this owner: `vm/linux_storage/writer.rs:700`,
      `vm/linux_storage/preparation/ledger.rs:624` and
      `vm/linux_storage/native/qualification.rs:330`.
   2. When `r.release_owner` is set: `ReleaseOwner { activity:
      r.release_owner, route, boot: Some(run boot) }`. `route` comes from
      that `activity` row's `action`: 4 is `Stop`, 10 is `Recovery`, 7 is
      `Expiry`, and anything else refuses. Its writer is `record_release`
      (`store/vm/linux_test/boots.rs:224-251`), called from `release_boot`
      (`store/vm/linux_test/settlement.rs:62-126`) or `pin_disposal_release`
      (`store/vm/linux_test/settlement.rs:229-253`). A `Staging` owner never
      reaches `record_release`, because `pin_flat_disposal` requires
      `boot = None`.
   3. When the worker is `Reaped` and no release is recorded, the live
      candidate that `release_boot` itself accepts. The VM is
      `linux_test_allocation_v1.vm` for `(op, scope)`, and `boot` is
      `Some(run boot)`.
      - `Stop`: exactly one row matches the Stop predicate
        (`store/vm/linux_test/settlement.rs:86-97`), and its `activity_id`
        is the activity.
      - `Recovery`: the row matches the Recovery predicate
        (`store/vm/linux_test/settlement.rs:106-111`), and `v.cleanup_id` is
        the activity.

      `release_boot` re-checks the same predicates in the next transaction,
      so a passing `verify_release_owner` is followed only by the matching
      `record_release`.
   4. Otherwise, `None`.

   The result must pass `Released::require`.

If a release is attempted before `MarkClosed` has committed, `released`
refuses and the caller retries later. A live worker is never reported as
reaped.

`disposal_intent(lease)` is built from three facts:

- **`owner`** is `disposal_owner(db, op, scope)`. It must be `Staging` with
  `boot = None`, and its activity must equal
  `linux_test_allocation_v1.flat_cleanup_owner`. Its writer is
  `pin_flat_disposal` (`store/vm/linux_test/settlement.rs:203-226`), in the
  first `dispose` transaction (`vm/linux_storage/writer.rs:686-703`).
- **`object`** is `ObjectIdentity(a.identity)` for the allocation row with
  `dispose_intent = 1`. Its writer is the second `dispose` transaction
  (`vm/linux_storage/writer.rs:717-731`), which sets `dispose_intent = 1` only
  after the live leaf identity equals the stored `identity`.
- **The only consumer**, `guard.remove` → `verify_disposal`, runs in the third
  transaction (`vm/linux_storage/writer.rs:744-748`).

Any NULL or mismatch refuses.

`prior_boot(lease)` reads `SELECT boot_id, journal FROM linux_test_writer_v1
WHERE singleton = 1 AND journal = ?journal AND boot_id <> ?pin_boot`:

- `boot` is `boot_id` and `journal` is `journal`.
- `ext4_uuid` is the lease's `ext4_uuid`, after the custody thread re-reads
  the held workspace's ext4 UUID and finds it equal.
- **Writer:** the existing `StorageWriter::acquire` upsert
  (`vm/linux_storage/writer.rs:266-285`) records each kernel boot's
  `boot_id`.
- **Readers:** the same `acquire` transaction, before that upsert
  (`vm/linux_storage/writer.rs:256-265`), and
  `StorageWriter::recover_previous_boot`
  (`vm/linux_storage/writer.rs:203-238`).

The honesty boundary: a different kernel boot ID shows that every process of
the earlier boot has exited, including its workers and any helper that held
write references. That is the only thing `PriorBoot` attests, and no further
record is invented.

**Production paths.** No readback is dead code:

- `released`, `disposal_intent` and `prior_boot` are reached in production
  from `HeldGrant` (`vm/linux_storage/native/lease.rs:413-429`), through the
  `OwnerWriterFence` `verify_*` methods
  (`vm/linux_storage/native/owner_authority.rs:457-499`).
- Those methods are called by `NativeWriter`
  (`vm/linux_storage/native/effects.rs:346, 379, 426, 517`).
- Every writer named above is existing production code reached from the
  installed composition: the store release and disposal transactions,
  `ServiceLedger` `MarkClosed` after P3, and `StorageWriter::acquire`.

Step 3c-3 adds only `linux_test_grant_v1`, `grant`/`bind`/`current`, and these
read-only queries. Its tests cover:

- every readback branch, including both refusals;
- lossless reopen of every lease field;
- the ordering cases where `verify_release_owner` precedes `record_release`.

**`Grant.quota`.** `QuotaChannel { key, socket }`
(`vm/linux_storage/native/lease.rs:259-263`) is never stored. On each
`grant()` and `bind()`, the custody thread:

1. Creates a fresh unnamed pair with `UnixDatagram::pair()`, the same
   primitive as `QuotaDatagram::pair`
   (`vm/linux_storage/native/owner_authority/quota/linux.rs:120`).
2. Draws a fresh 32-byte key from `getrandom`.
3. Puts one end and the key in `Grant.quota`.
4. Hands the other end and the same key to `QuotaEndpoint::open(&pin, &key,
   quota_view, &StockGroupQuota, observer_end)`
   (`vm/linux_storage/native/installed.rs:264`). That call runs the existing
   `require_view` check and `GroupQuotaObserver::new` over the held read-only
   ext4 view.

The observer end is served only by the confined observer role, which holds the
claim-group grant (Step 3e). Until Step 3e supplies `StockGroupQuota` and that
observer, `grant()` and `bind()` refuse before writing a row.

### Step 3d actor wire contract (`GuestMediaSource` and `GuestProducers`)

Step 3d replaces `NoMedia` (`vm/linux_installed/guest/actor.rs:43`) and the
`UnavailableGuestProducers` service producer
(`vm/linux_installed/guest/actor.rs:106`;
`vm/linux_test_admission/native/evidence.rs:113`). The replacements are
actor-side proxies (*new*) over the existing request lane. A service-side
server (*new*) answers them through the same reader that serves `Journal`
today. The actor-local facts (`clock`, `child`, `watchdog`, `cgroup_root`)
stay in `ActorGuestProducers`.

Protocol additions in `service/linux_test_installed/protocol.rs`:

- `Produce = 26 => Actor` and `ProduceReply = 27 => Service`.
- `Media = 28 => Actor` and `MediaReply = 29 => Service`.
- Both replies are added to `Verb::is_reply`.

Every frame keeps the 146-byte header: the session challenge, installation,
host boot, invocation, strict sequence, transaction, operation, attempt,
writer generation, expected journal revision and `CLOCK_MONOTONIC` deadline.
It also keeps `MAX_BODY = 4096` and `MAX_PENDING = 8`. The service refuses a
request whose `writer_generation` differs from the P1 epoch number, whose
`expected_revision` differs from its attempt record, or whose deadline has
passed. A value that does not fit in one body refuses. There is no
continuation verb.

**Binding digest.** The binding digest is SHA-256 over the canonical encoding
of `Binding` (`vm/linux_test_admission.rs:1125-1139`). In that encoding,
`owner_scope` is replaced by the plain `ScopeIdentity` bytes of
`owner_scope.identity()`. A `ScopeIdentity` is plain data, not a proof.

`Produce` body: a 1-byte kind followed by a fixed little-endian argument. A
binding-scoped kind sends the subject keys and the binding digest. The service
recomputes the binding from its own ledger record and refuses on any
difference.

The kind 3 reply encodes a `Binding` without `owner_scope`. The actor's proxy
inserts the scope from its own `InstalledIssuer::scope()`, then recomputes the
digest, which must match the reply. No `InstalledOwnerScope` crosses in either
direction.

| Kind | Argument | Reply |
|---|---|---|
| 1 `subject` | `BootIdentity` | `(Owner, BootSubject, VmPolicy)` |
| 2 `query` | `Owner`, `BootSubject` | `ReplayQuery` |
| 3 `binding` | `ReplayQuery` key | `Binding` without `owner_scope` |
| 4 `reservation` | binding digest | `ReserveAttempt` |
| 5 `writer` | none | `StorageWriterGrant` |
| 6 `host` | binding digest | `HostSample` |
| 7 `idle` | binding digest | `Idle` |
| 8 `storage` | binding digest | `StorageSample` |
| 9 `network` | binding digest | `NetworkReceipt` |
| 10 `distribution` | binding digest | `EnrolledLinuxDistribution` |

`ProduceReply` carries no descriptors.

`Media` body: a 1-byte role followed by the binding digest, or by the
`OfflineTestVm` identity for `dispose`. The role is set by the actor, and the
service has verified the binding digest, so both sides know the exact
`SCM_RIGHTS` count before any descriptor is interpreted. For `birth_media`,
the actor derives the role from its own binding: role 3 when
`binding.assets.golden` is `None`, role 6 when it is `Some`. The service
refuses a role that disagrees with its own binding.

The actor checks the received count against the role before it decodes the
reply body. A mismatch closes every received descriptor and refuses. The body
manifest gives every descriptor's `FileIdentity`, which the actor compares
with `fstat`.

| Role | Descriptors | Reply body |
|---|---|---|
| 1 `held_immutable(Executable)` | exactly 1 | `HeldImmutable` |
| 2 `held_immutable(UefiCode)` | exactly 1 | `HeldImmutable` |
| 3 `birth_media` | exactly 5 | qemu, code, seed, disk, vars |
| 6 `birth_media_golden` | exactly 6 | qemu, code, seed, disk, vars, golden |
| 4 `launcher` | exactly 1 | staged `launcher_argv` |
| 5 `dispose` | exactly 0 | settled `bool` after `GuestStorage::dispose_offline` |

`lane::MAX_FDS` (`vm/linux_installed/lane.rs:44`) rises from 2 to 6. Every
other verb keeps its exact count (`Journal` `Reserve` and `BirthRecorded` keep
1).

The boundary allows only these things to cross:

- Typed values.
- Read-only immutable asset descriptors.
- The launcher.
- The clone's writable disk and VARS.

No database handle, directory, socket, writer-mount descriptor, proof
constructor, `InstalledOwnerScope`, `LedgerAuthority` or private key crosses.

## Steps and acceptance

The order is locked: 3c-1, then 3c-2 and 3c-3, then 3d, then 3e, then 4, 5
and 6. 3c-2 and 3c-3 each depend only on 3c-1. Each step adds production
callers in the same PR, so no new `#[allow]` or `#[expect]` is needed. Each
step must keep TEST fail-closed at the first unavailable dependency.

| Step | Settled scope |
|---|---|
| 3c-1 | Stage v2 pins. `StageCustodyPins`, `HostStorageProducers` and `InstalledStorageCustody` with its custody thread. Retirement of `StorageProducers`, with the writer and endpoint identity sources. The placeholder actor slot. P0/P1/P2 sequencing with `bind_route`. Without 3e producers, P0 refuses with `AllocatorUnavailable`. |
| 3c-2 | The `pub(crate)` `ActorSession` re-export and its accessors. `attest_accepted` and `vm/linux_test_admission/owner_custody/service.rs`. `ServiceLedger::attested` and the non-test `ServiceLedger::new` in P3. `custody.qualifier()`. The new probes and census. Needs R1 plus a security review. |
| 3c-3 | `MIGRATE_V23`: `linux_test_grant_v1`. Store-backed `SupervisorJournal` (lease rows plus read-only `released`, `disposal_intent` and `prior_boot` over existing rows), `ProbeCustody` and `CleanupLedger` on the custody thread. `custody.settlement()` over `sweep::sweep`. Tests for lossless lease reopen and every readback branch. |
| 3d | `Produce`/`Media` verbs, `MAX_FDS = 6`, actor proxies replacing `NoMedia` and `UnavailableGuestProducers`, the service producer server. |
| 3e | `StockAllocatorIssuer`, `StockGroupQuota` and `StockTrimPolicy` with the new `unix_ffi_storage` calls (`btrfs_balance_progress`, `quota_state`, `read_group_quota_limits`), plus the confined observer that serves the quota channel. Fixture tests for every refusal. |

Hosted CI can verify parsing, ordering, refusal mapping, the schema, framing
and fences only. Every Linux ioctl, quota, mount, trim-timer, socket and KVM
path, and the first VM boot, stay **unverified on real hardware** until
Sentinel runs them under the owner's authorization. Risk R1 must be settled
before Sentinel can open TEST.
