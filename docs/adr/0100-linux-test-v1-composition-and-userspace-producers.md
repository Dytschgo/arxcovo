# 0100 Linux TEST v1 composition and stock-Arch userspace producers

Status: Accepted by the owner for v1 on 2026-12-09 (Option B plus seams
B1–B3). Amends [ADR 0096](0096-linux-test-storage-custody.md) and
[ADR 0099](0099-installing-owner-linux-test-custody.md). ADR 0099 stays
Proposed until Step 4. Implementation is pending Steps 3c-1, 3c-2, 3c-3, 3d
and 3e. Every Linux ioctl, quota, mount, timer, socket and KVM path named here
is **unverified on real hardware** until Sentinel exercises it.

Symbol and line references are to `main` at `19df9f2f1`. Paths are relative to
`crates/arxd/src` unless they start with `tools/` or `docs/`. Names marked
*new* do not exist yet. The step that introduces them owns their final
spelling. They must keep the visibility, inputs and refusals given here.

## Context

The Step 3c builder found four blockers. Nothing was committed.

1. `compose()` runs before the private `VmStore` opens and before the actor
   exists. `service/linux_test_installed/native/compose.rs:128` calls
   `storage.compose()`, and `:130` then binds and accepts the actor route
   (`:187`, `:193`). The store opens later, in
   `service/linux_test_installed/runtime.rs:448`
   (`VmController::open_with_pre_recovery`). The effects first see it at
   `:470` (`bind_store`). Store-backed custody cannot exist at `compose()`
   time. The route's `writer_epoch` (`compose.rs:179`, from
   `native/deployment.rs:373`) comes from a producer lease rather than from
   `linux_test_writer_v1`.
2. The real `ServiceLedger` needs a `LedgerAuthority`
   (`vm/linux_test_admission/native.rs:116`), which holds an
   `InstalledOwnerScope`. Only the private
   `InstalledOwnerScope::attest` (`vm/linux_test_admission/owner_custody.rs:56`)
   can mint one. Its only production caller is the actor-side
   `InstalledIssuer::scope` (`owner_custody/native.rs:102`).
   `ServiceLedger::new` is test-only (`vm/linux_installed/journal.rs:281-284`).
3. The private stage pins none of these: the backing images, the loop device,
   the state descriptor, the golden directory, `HardBound`, the outer
   enrollment details or the designated probe scope. `StorageWriter::acquire`
   (`vm/linux_storage/writer.rs:240`), `PinnedEnrollment`
   (`native/provisioning.rs:52`), `KernelVolume` (`native/installed.rs:318`)
   and `ProbePlan` (`native/qualification.rs:39`) need all of them. No
   `VmStore` table holds `GrantFacts` (`native/lease.rs:39-53`).
4. Without production callers, partial adapters are dead code under
   `clippy -D warnings`, and new files may not carry `#[allow]`.

ADR 0096 also requires a Btrfs metadata observation that is coherent under the
allocator locks (`owner_authority/metadata.rs:39-50`,
`provisioning/metadata.rs:24-38`). Stock Arch Linux has no userspace interface
for that, so `StorageFactory::open` (`native/installed.rs:130`) always refuses
with `Closed::AllocatorUnavailable` on Sentinel.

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
(`owner_authority/metadata.rs:39-50`). `StorageFactory::open` receives the
issuer as its `allocator` argument, which is `Some` only on supported Linux
targets.

- `hold(pin)` checks `directory_identity(outer)` and
  `storage::btrfs_identity(outer).fsid` against the pinned `AllocatorPin`. It
  then opens `/sys/fs/btrfs/<fsid>/allocation/` relative to a held sysfs root
  with `O_NOFOLLOW` and requires `SYSFS_MAGIC`. Any mismatch is `UNKNOWN`.
- `status()` issues *new* `storage::btrfs_balance_progress(outer)`
  (`BTRFS_IOC_BALANCE_PROGRESS`) on the held outer descriptor:
  - `ENOTCONN` maps to `Balance::Idle`.
  - A successful reply maps to `Balance::Active`, or to `Balance::Paused`
    when `BTRFS_BALANCE_STATE_RUNNING` is clear.
  - Any other errno maps to `Balance::Unknown`, including `EPERM`.
  - `InstalledMetadataFence::check` already refuses anything except
    `(pin, Balance::Idle)` (`metadata.rs:91`).
- `coherent_sample()` builds a bracketed estimate:
  1. Call `status()` and require `Idle`.
  2. Read the sysfs counters (pass A).
  3. Call the existing `storage::btrfs_spaces(outer)`
     (`BTRFS_IOC_SPACE_INFO`).
  4. Read the sysfs counters again (pass B).
  5. Call `status()` again and require `Idle`.

  The sysfs counters are `metadata/total_bytes`, `metadata/bytes_used`,
  `bytes_reserved`, `bytes_pinned`, `bytes_readonly`, `bytes_zone_unusable`,
  `bytes_may_use`, `global_rsv_size` and `global_rsv_reserved`. The sample
  passes only when all of these hold:
  - One metadata `BtrfsSpaceInfo` entry carries exactly the pinned profile
    bits (`topology()`, `provisioning/metadata.rs:69`).
  - Its `total_bytes` equals sysfs `total_bytes` in both passes.
  - Pass A and pass B report the same total.
  - The bracket is within `fresh_observation`.

  Each counter takes the larger value from the two passes. `used` takes the
  larger of the ioctl and sysfs values. `global_target` and `global_funded`
  come from `global_rsv_size` and `global_rsv_reserved`.
- `ungranted_demand` is the margin, because the kernel does not expose
  ungranted tickets. The margin is
  `max(staged metadata_margin_bytes, MIN_METADATA_MARGIN = 256 MiB, 2 × global_target)`.
  The existing `allocator_headroom` (`native/installed.rs:231`) and
  `MetadataObservation::require_floor` (`provisioning/metadata.rs:105`) then
  subtract used + reserved + pinned + read-only + zone-unusable + may-use +
  margin + unfunded reserve + `obligated_bytes` (or pending). They also
  require `metadata_floor`. The formula itself does not change.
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
(`owner_authority/quota/linux.rs:32-34`) inside the confined
`GroupQuotaObserver` (served through `QuotaEndpoint::open`,
`native/installed.rs:264`). Its descriptor is the enrolled read-only ext4 view
that `require_view` (`native/installed.rs:285`) has already accepted.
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
(`provisioning/trim.rs:9-11`). Its `TrimEvidence` must pass the existing
`require_exclusion` (`trim.rs:28`):

- `workspace` is the held workspace identity, and `revision` is the staged
  `authority_revision`.
- `configured_nodiscard` is true only when the staged mount unit's file
  matches its pinned SHA-256 and its `Options=` contains `nodiscard` and not
  `discard`. The live mountinfo row (`mounts::ext4_mount`) must also show no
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
`VmStore::open`.

**P0, compose (no store, no socket).** `compose()`
(`native/compose.rs:118`) does the following:

- It authenticates the stage (`current_stage`, with the digest pinned at
  `ACK`) and builds `profile_pins`.
- It runs `InstalledStorage::open` with `HostStorageProducers` (*new*, Step
  3c-1, which retires `StorageProducers` and its `writer_lease`, `ledger` and
  `probe`). That call holds the workspace and checks `HeldRoles::hold` against
  the staged profile.
- It opens a transient `StorageFactory::open(profile, roles, issuer,
  allocator)`, then runs `qualify_allocator()` and `require_view(view,
  enrollment)`. `allocator = None` maps to `StorageClosed::AllocatorUnavailable`.
- It opens the `PairedClock`.
- It acquires the first `Phase::Admission` witness. `witness::acquire` does not
  require a live actor in the Admission phase.
- It returns `NativeInstalledEffects` in a pre-route state, with no
  `ActorSession`, `ServiceLedger` or `QualifierInputs`.

`InstalledStorage::compose` is removed, along with the
`StorageProducers::writer_lease` source of `DeploymentRecord::writer_epoch`.

**P1, store and storage custody (still no socket).**
`InstalledTestRuntime::open` (`runtime.rs:416`) opens the store once through
`VmController::open_with_pre_recovery`.

- Pre-route recovery uses the ledger only. `StartupReconciler` settles
  unregistered pending Starts under ADR 0096. Any obligation that needs a live
  actor stays unresolved and is latched (`latch_unresolved`). It runs only
  after P3, from `start_background`.
- `installed_ensure_enrollment` runs next.
- The extended `bind_store` (`runtime.rs:470`, trait default `:289`) binds the
  golden catalog as today. It then binds storage custody:
  - `PinnedEnrollment` and `Enrollment`, built from the B3 pins and the held
    descriptors.
  - `StorageWriter::acquire(store, &enrollment, &pinned, &pinned)`, which
    takes the next `linux_test_writer_v1` epoch.
  - The store-backed `SupervisorJournal`, `ProbeCustody` and `CleanupLedger`
    (Step 3c-3).
  - `KernelVolume` (`native/installed.rs:318`) over the held `state`,
    `backing` and `loop_device` descriptors.
- The route's `writer_epoch: Id` is the first 16 bytes of the existing
  `epoch_digest` (`native/guest.rs:450`, raised to `pub(in crate::vm)`) of the
  acquired `WriterEpoch`. It is read from the store, never from the stage or a
  producer.
- `runtime.rs:432-445` currently reads `grant_registry()`, `live_backend()`
  and `witnesses()` before the store opens. During P1:
  - `live_backend()` returns a late-bound proxy that refuses with
    `Refusal::GateClosed`.
  - `grant_registry()` returns `None`, and the runtime holds no registry.
  - `witnesses()` returns the P0 admission witness.

**P2, route.** A *new* `InstalledTestEffects::bind_route(&controller, &scope)`
runs right after `bind_store`, before the runtime is constructed or
registered. It builds `RouteConfig` with the P1 `writer_epoch`. It then calls
`ActorRoute::bind` and `route.accept()`, which verify `SO_PEERCRED`, the
pidfd, the start ticks, the cgroup and `INVOCATION_ID`, then publish
`owner-enrollment.v1` and send `Enrolled`. Only after that does it create
`GrantRegistry::new(session.epoch())` and the heartbeat. The runtime takes its
grant registry and the clock-failure hook (`runtime.rs:454-461`) only after
`bind_route` returns.

**P3, ledger (before any service).** Still inside `bind_route`, immediately
after `accept()`:

1. Mint `InstalledOwnerScope::attest_accepted(&session)` (Decision 3).
2. Build `LedgerAuthority { scope, storage_writer }` from the P1
   `StorageWriterGrant`.
3. Build `ServiceLedger::new(LocalGuestJournal::new(store), auth)`, now a
   non-test constructor.
4. Pass it to `guest_journal_server(session.invocation(), boot, Some(ledger),
   leaves)` (`vm/linux_installed/journal.rs:545`).
5. Bind `QualifierCustody` (`vm/linux_installed/qualifier.rs:430`) through
   `QualifierInputs::from_custody`.

Until P3 completes, `qualify`, `vm_create`, guest birth, `prepare_clone` and
`open_restart_media` all refuse.

If any phase fails, `InstalledTestRuntime::open` fails and TEST stays closed.
A failure after P2 drops the session, retires its grants and closes the route.
Nothing that an earlier phase minted stays live.

## Decision 3 (B2): service-side `InstalledOwnerScope` witness (amends ADR 0099)

**Surface.** In `vm/linux_test_admission/owner_custody.rs`, add one associated
function, compiled only on the same Linux x86-64 LP64 GNU and musl cfg as
`mod native`:

```rust
pub(in crate::vm) fn attest_accepted(session: &ActorSession) -> Result<InstalledOwnerScope>
```

Its body is `Self::attest(&service::ServiceScopeProbe::new(session)?)`.
`ServiceScopeProbe` lives in a *new* private child module
`owner_custody/service.rs`. It is the only new `ScopeWitness` implementation.
`owner_custody/native/*` stays unchanged.

`ActorSession` (`service/linux_test_installed/session.rs:52`) is the only
input. Only `ActorRoute::accept` builds one (`assemble` is `pub(super)`). The
session gains read-only borrow accessors for:

- the request-lane stream;
- the original pidfd;
- an installed-root directory descriptor that `ActorRoute::bind` opens
  (*new*; today the route keeps only `root: PathBuf`);
- the exact `[u8; ENROLLMENT_LEN]` bytes that `publish_enrollment` wrote;
- the installation and principal it sent in `Enrolled`.

No `ScopeIdentity`, field value or path crosses the call.

**Construction rule.** `InstalledOwnerScope` is built only from:

- (a) the service's own immutable `owner-enrollment.v1`;
- (b) a live kernel `SO_PEERCRED` check on the accepted actor socket.

The caller supplies no trust. `ServiceScopeProbe`'s `ScopeWitness` methods work
as follows.

`enrollment()` re-reads `owner-enrollment.v1` through the held installed-root
descriptor. The file must be a regular, single-link, mode-0400 file of exactly
364 bytes, owned by the service UID, and opened with `O_NOFOLLOW`. Its bytes
must equal the retained encoding. It decodes into the same field mapping the
actor issuer builds in `observe_live_scope`
(`owner_custody/native/scope.rs:175`) from the `ARXAUTH1` grant that
`grant_payload` derives from this record:

- `enrollment`, `issuer_epoch`, both invocation IDs and the owner
  `peer`/`session` tags come from the record.
- `Invocation.process = birth_id(pid, start_ticks)`.
- `image` is the live executable `FileIdentity`, compared with the record's
  `(dev, ino)`.
- The namespaces are the live actor's, compared with the record.

`observe_invocations()` samples the live processes:

- **Actor.** `socket_peercred(stream)` must give pid, uid and gid equal to the
  record's actor pid and owner. A fresh pidfd for that pid must be live. Its
  start ticks are read before and after the pidfd open. `/proc/<pid>/status`
  must show all four UIDs equal and all four GIDs equal, through
  `check_actor_status` (`service/linux_test_installed/actor.rs:54`). The
  `INVOCATION_ID` must equal the record. Its executable identity must equal
  the record.
- **Service.** The live service must match the record: its own pid, start
  ticks, `/proc/self/exe` identity and `witness::service_invocation()`, plus
  `getuid`/`getgid` equal to the record's `service_ids`.
- **Host.** `/proc/self/ns/{pid,user,cgroup,mnt}` and
  `witness::host_boot_id()` must equal the record.
- **Installation and principal.** The installation and principal sent in
  `Enrolled` must equal the stage's `host()` installation and the enrollment's
  principal.

`ServiceLedger` and its journal server then refuse any `ReplayQuery` that names
another installation or principal. The probe re-runs the `SO_PEERCRED` and
pidfd-liveness checks after it builds the identity. Any change between the two
samples is `Refusal::Binding`.

`attest` already requires `expected == observed && expected.valid()`. That
rejects zero IDs, equal service and actor invocations or processes, a zero
policy generation and a zero workload policy. It also rejects an ineligible
`Owner`, so a root actor fails.

**Fences.** All existing probes stay as they are. That includes
`call_attest_fabricated`, `scope_tuple_ctor`, `scope_tuple_field`,
`impl_scope_witness`, `open_installed_fabricated_scope`, the issuer and
receipt probes, and the probes from `linux_guest_fence_probes.py` and
`linux_f3_probes.py`
(`tools/ci/authority-fence/test_linux_owner_custody_compiler.py:48-98`).
Step 3c-2 adds compiler probes run from a VM sibling:

- `attest_accepted_fabricated`: passes a `ScopeIdentity` where an
  `&ActorSession` is expected. Expected error `E0308`.
- `service_mod_private`: `use {MOD}::service`. Expected error `E0603`.
- `service_probe_ctor`: names `ServiceScopeProbe`. Expected error `E0603`.
- `session_assemble_private`: calls `ActorSession::assemble` from `vm`.
  Expected error `E0624`.

Step 3c-2 also adds a census test to
`tools/ci/authority-fence/test_linux_owner_custody.py`. It reads every tracked
`.rs` file under `crates/arxd/src` and asserts all of the following:

- `InstalledOwnerScope::attest(` appears only in `owner_custody.rs`
  (`attest_accepted`), in `owner_custody/native.rs` (`InstalledIssuer::scope`)
  and in the `#[cfg(test)]` `owner_custody/fixtures.rs`.
- `InstalledOwnerScope(` tuple construction appears only in
  `owner_custody.rs`.
- `ScopeWitness for` appears only in `owner_custody/native/scope.rs`,
  `owner_custody/service.rs` and `fixtures.rs`.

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
(`stage/profile.rs:142-155`).

`HostRecord` (`stage.rs:163`) gains `custody`:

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

`Golden` (`stage.rs:152`) gains `disk_length` and `vars_length` (both nonzero),
so `Enrollment.golden_pins: [ArtifactPin; 2]` is complete.

`HostRecord` also gains `guest`, which Step 3d consumes:

- `asset_anchor: { path: canonical_absolute, directory: Directory }`. This is
  the held asset anchor of [ADR 0095](0095-held-qemu-assets-for-linux-qualification.md).
- `leaves: { qemu, ovmf_code, bootstrap }`, each a `component` under the anchor.
  Each is verified against the existing `assets.{qemu,ovmf_code,bootstrap}`
  `AssetPin` (length, full SHA-256 and verity digest).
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

### `GrantFacts` table (Step 3c-3)

Add one migration, `MIGRATE_V23`, to the existing private `VmStore`. Raise
`VM_SCHEMA_VERSION` (`store/vm.rs:82`) from 22 to 23 and add a
`version < 23` arm in `store/vm/connection.rs`. No other SQLite database is
created.

```sql
CREATE TABLE linux_test_grant_v1 (
    lease BLOB PRIMARY KEY CHECK (length(lease)=16 AND lease<>zeroblob(16)),
    journal BLOB NOT NULL CHECK (length(journal)=32),
    scope_id BLOB NOT NULL REFERENCES linux_test_scope_v1(id),
    generation INTEGER NOT NULL CHECK (generation>0),
    writer_epoch INTEGER NOT NULL CHECK (writer_epoch>0),
    writer_binding BLOB NOT NULL CHECK (length(writer_binding)=32),
    assignment BLOB NOT NULL CHECK (length(assignment)=32),
    unlinked_bytes INTEGER NOT NULL CHECK (unlinked_bytes>=0),
    reserved_bytes INTEGER NOT NULL CHECK (reserved_bytes>=0),
    live_inodes INTEGER NOT NULL CHECK (live_inodes>0),
    peak_objects INTEGER NOT NULL CHECK (peak_objects>=0),
    peak_bytes INTEGER NOT NULL CHECK (peak_bytes>=0),
    legacy_mount_workspace INTEGER NOT NULL CHECK (legacy_mount_workspace>0),
    legacy_mount_outer INTEGER NOT NULL CHECK (legacy_mount_outer>0),
    backing BLOB NOT NULL CHECK (length(backing)=16 AND backing<>zeroblob(16)),
    boot_id BLOB NOT NULL CHECK (length(boot_id)=16 AND boot_id<>zeroblob(16)),
    ext4_uuid BLOB NOT NULL CHECK (length(ext4_uuid)=16 AND ext4_uuid<>zeroblob(16)),
    disposal_activity INTEGER CHECK (disposal_activity IS NULL OR disposal_activity>0),
    disposal_object BLOB CHECK (disposal_object IS NULL OR length(disposal_object)=16),
    released INTEGER NOT NULL DEFAULT 0 CHECK (released IN (0,1)),
    released_activity INTEGER CHECK (released_activity IS NULL OR released_activity>0),
    released_worker INTEGER CHECK (released_worker IS NULL OR released_worker IN (1,2)),
    released_boot BLOB CHECK (released_boot IS NULL OR length(released_boot)=16),
    prior_boot BLOB CHECK (prior_boot IS NULL OR length(prior_boot)=16),
    prior_journal BLOB CHECK (prior_journal IS NULL OR length(prior_journal)=32),
    CHECK ((disposal_activity IS NULL) = (disposal_object IS NULL)),
    CHECK (released=0 OR released_worker IS NOT NULL),
    CHECK ((released_worker=2) = (released_boot IS NOT NULL)),
    CHECK ((prior_boot IS NULL) = (prior_journal IS NULL)),
    UNIQUE (journal, writer_epoch, generation)
) STRICT, WITHOUT ROWID;
```

The columns map to the existing types as follows:

- `assignment` is the SHA-256 of the canonical `Assignment` encoding.
- `peak_objects` and `peak_bytes` are `GrantFacts.peak` (`ClaimAllocation`).
- `released_worker` encodes `WorkerRelease`: 1 is `NeverLaunched`, 2 is
  `Reaped`.

`ReleaseOwner` route and boot are resolved by joining the existing activity
and release rows on `released_activity` or `disposal_activity`. They are never
duplicated. The `SupervisorJournal`, `ProbeCustody` and `CleanupLedger`
implementations are store-backed, inside `crate::vm::linux_storage`.

- `SupervisorJournal::grant` and `bind` insert or advance a row in the same
  immediate transaction that checks `linux_test_writer_v1`.
- `current`, `released`, `disposal_intent` and `prior_boot` are pure readbacks
  by `lease`, and each verifies `writer_binding` and `journal`. A missing or
  incoherent row refuses with `Denied(Refusal::CleanupUnconfirmed)`.
- `released` and the disposal columns may move only from NULL to set. They
  are never cleared or rewritten.

All values written survive reopening the store.

### Step 3d actor wire contract (`GuestMediaSource` and `GuestProducers`)

Step 3d replaces `NoMedia` (`vm/linux_installed/guest/actor.rs:43`) and the
`UnavailableGuestProducers` service producer (`actor.rs:106`;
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

`Produce` body: a 1-byte kind followed by a fixed little-endian argument. A
binding-scoped kind sends the subject keys and the SHA-256 of the actor's
canonical `Binding`. The service recomputes the binding from its own ledger
record and refuses on any difference. No `Binding` crosses toward the
service.

| Kind | Argument | Reply |
|---|---|---|
| 1 `subject` | `BootIdentity` | `(Owner, BootSubject, VmPolicy)` |
| 2 `query` | `Owner`, `BootSubject` | `ReplayQuery` |
| 3 `binding` | `ReplayQuery` key | `Binding` |
| 4 `reservation` | binding digest | `ReserveAttempt` |
| 5 `writer` | none | `StorageWriterGrant` |
| 6 `host` | binding digest | `HostSample` |
| 7 `idle` | binding digest | `Idle` |
| 8 `storage` | binding digest | `StorageSample` |
| 9 `network` | binding digest | `NetworkReceipt` |
| 10 `distribution` | binding digest | `EnrolledLinuxDistribution` |

`ProduceReply` carries no descriptors.

`Media` body: a 1-byte role followed by the binding digest, or by the
`OfflineTestVm` identity for `dispose`. Each `MediaReply` carries an exact
`SCM_RIGHTS` count, which the actor checks before it decodes. The body
manifest gives every descriptor's `FileIdentity`, which the actor compares
with `fstat`.

| Role | Descriptors | Reply body |
|---|---|---|
| 1 `held_immutable(Executable)` | 1 | `HeldImmutable` |
| 2 `held_immutable(UefiCode)` | 1 | `HeldImmutable` |
| 3 `birth_media` | 5 or 6 | role order qemu, code, seed, disk, vars[, golden] |
| 4 `launcher` | 1 | staged `launcher_argv` |
| 5 `dispose` | 0 | settled `bool` after `GuestStorage::dispose_offline` |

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
| 3c-1 | Stage v2 pins. `HostStorageProducers`. P0/P1/P2 sequencing with `bind_route`. The P1 writer epoch from `linux_test_writer_v1`. `PinnedEnrollment` and `KernelVolume` from pins. Without 3e producers, P0 refuses with `AllocatorUnavailable`. |
| 3c-2 | `attest_accepted`, `owner_custody/service.rs`, the non-test `ServiceLedger::new` in P3, `QualifierCustody`, the new probes and census. Needs R1 plus a security review. |
| 3c-3 | `MIGRATE_V23` `linux_test_grant_v1`. Store-backed `SupervisorJournal`, `ProbeCustody` and `CleanupLedger`, bound in P1. Reopen readback tests. |
| 3d | `Produce`/`Media` verbs, `MAX_FDS = 6`, actor proxies replacing `NoMedia` and `UnavailableGuestProducers`, the service producer server. |
| 3e | `StockAllocatorIssuer`, `StockGroupQuota` and `StockTrimPolicy` with the new `unix_ffi_storage` calls (`btrfs_balance_progress`, `quota_state`, `read_group_quota_limits`). Fixture tests for every refusal. |

Hosted CI can verify parsing, ordering, refusal mapping, the schema, framing
and fences only. Every Linux ioctl, quota, mount, trim-timer, socket and KVM
path, and the first VM boot, stay **unverified on real hardware** until
Sentinel runs them under the owner's authorization. Risk R1 must be settled
before Sentinel can open TEST.
