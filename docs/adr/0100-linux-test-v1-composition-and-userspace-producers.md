# 0100 Linux TEST v1 composition and stock-Arch userspace producers

Status: Accepted by the owner for v1 on 2026-12-09 (Option B plus seams
B1–B3). The owner's 2026-12-10 amendment selects the manager-confined
per-scope writer helper (Decision 2) and role-specific trim evidence (Decision 1).
Amends [ADR 0096](0096-linux-test-storage-custody.md) and
[ADR 0099](0099-installing-owner-linux-test-custody.md). ADR 0099 stays
Proposed until Step 4. Implementation is pending Steps 3c-1, 3c-2, 3c-3, 3d
and 3e. Every Linux ioctl, quota, mount, timer, socket and KVM path named here
is **unverified on real hardware** until Sentinel exercises it.

Source locations refer to `b9ad859d0`. Historical census counts below retain
their original revision. Rust paths are relative to `crates/arxd/src`.
Names marked *new* are introduced by the step that owns their final spelling. They must keep the visibility, inputs and refusals
given here.

## Amendment (2026-12-11): private LH-03 reservation

> **Owner decision.** The owner approved Option A for Step 3c-3. Before
> activation, the qualifying service job may reserve one template Clone for
> the sole purpose of LH-03. Decision 4 defines its authority and V24
> mapping. Decision 2 defines who may clean it up. A used designated scope
> that cannot meet the original baseline refuses before charging. Successful
> [same-scope requalification](../ROADMAP.md#known-issues--later-release) is deferred.
> This amendment requires no changes to `vm/linux_storage/native/owner_authority.rs`,
> `vm/linux_storage/native/provisioning.rs` or any `**/owner_custody/native/**` file.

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
  then opens the directory `/sys/fs/btrfs/<fsid>/` relative to a held sysfs
  root, with `<fsid>` formatted as the lowercase hyphenated UUID that the
  kernel uses for that directory name. It opens `allocation/` beneath it. Both
  opens use `O_DIRECTORY | O_NOFOLLOW`, both must report `SYSFS_MAGIC`, and
  the permit holds both descriptors. Use `openat2` with `RESOLVE_NO_XDEV`
  for every relative open from the held sysfs root through `<fsid>/` and
  from there through each directory and leaf used by the permit. A mount
  crossing (including a bind mount) or a failed open refuses the observation.
  Any mismatch is `UNKNOWN`.
- `status()` calls *new* `storage::btrfs_exclusive_operation(fsid_dir)` (owner
  decision R1-B, 2026-12-10). It reads the unprivileged, read-only
  `exclusive_operation` attribute through the held `<fsid>` descriptor. It
  needs no capability, no privileged helper and no
  `BTRFS_IOC_BALANCE_PROGRESS` call:
  - Open `exclusive_operation` relative to `fsid_dir` with `openat2`,
    `RESOLVE_NO_XDEV` and `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`. A mount
    crossing returns `Balance::Unknown`. `fstat` must report a regular file and
    `fstatfs` must report `SYSFS_MAGIC`.
  - One bounded read takes at most 64 bytes. A read that fills the bound is
    oversized. Exactly one trailing `\n` is stripped, and nothing else is
    trimmed.
  - Exact `none` maps to `Balance::Idle`. Exact `balance` maps to
    `Balance::Active`, and exact `balance paused` maps to `Balance::Paused`.
  - Every other value maps to `Balance::Unknown`. That includes
    `device add`, `device remove`, `device replace`, `resize`,
    `swap activate`, `unknown`, empty or non-UTF-8 text. A missing,
    unreadable, oversized or symlink-swapped file, or any errno, is also
    `Balance::Unknown`.
  - On kernels without the `balance paused` value, a paused balance reads
    `none`. Step 3e therefore pins *new* `MIN_EXCLOP_KERNEL` to the first
    mainline release that reports `balance paused`. `status()` returns
    `Balance::Unknown` when `uname` reports an older or unparsable release.
  - `InstalledMetadataFence::check` already refuses anything except
    `(pin, Balance::Idle)`
    (`vm/linux_storage/native/owner_authority/metadata.rs:91`).
- `coherent_sample()` builds a bracketed estimate:
  1. Call `status()` and require `Idle`: `exclusive_operation` reads `none`.
  2. Read the sysfs counters (pass A).
  3. Call the existing `storage::btrfs_spaces(outer)`
     (`BTRFS_IOC_SPACE_INFO`).
  4. Read the sysfs counters again (pass B).
  5. Call `status()` again and require `Idle`: `exclusive_operation` still
     reads `none`.

  Each sysfs pass reads only `bytes_reserved`, `bytes_pinned`,
  `bytes_readonly`, `bytes_zone_unusable` and `bytes_may_use`. Open
  `metadata/` relative to the held `allocation/` descriptor and each counter
  relative to `metadata/`, enforcing `RESOLVE_NO_XDEV` throughout.

  The sample passes only when all of these hold:
  - One metadata `BtrfsSpaceInfo` entry carries exactly the pinned profile
    bits (`topology()`, `vm/linux_storage/native/provisioning/metadata.rs:69`).
  - The bracket is within `fresh_observation`.

  Field sources for `MetadataObservation`
  (`vm/linux_storage/native/provisioning/metadata.rs:52-67`):
  - `total` is the metadata entry's `BTRFS_IOC_SPACE_INFO` `total_bytes`.
  - `global_target` is the global-reserve entry's `BTRFS_IOC_SPACE_INFO`
    `total_bytes`. `global_funded` is that entry's `total_bytes - used_bytes`,
    because the kernel reports the reserve's unfunded part as `used_bytes`.
    `topology()` reads the same entry, so `require_floor`'s equality checks
    compare like with like.
  - `used` is the metadata entry's `BTRFS_IOC_SPACE_INFO` `used_bytes`.
  - `reserved`, `pinned`, `read_only`, `zone_unusable` and `may_use` are the
    larger of the two passes of `bytes_reserved`, `bytes_pinned`,
    `bytes_readonly`, `bytes_zone_unusable` and `bytes_may_use`.
    `BTRFS_IOC_SPACE_INFO` does not report these counters.

  Space accounting stays on `BTRFS_IOC_SPACE_INFO` plus the bounded safety
  margin below. The sysfs counters are only conservative upper-bound inputs
  for values that ioctl lacks. They can raise a booked amount but never lower
  or replace a `BTRFS_IOC_SPACE_INFO` value, and nothing treats them as a
  coherent snapshot. The `exclusive_operation` read is scoped to
  exclusive-operation state only and supplies no space value. ADR 0096
  rejected sysfs for space reads only ("Independent sysfs reads lack the
  required coherence."). That rejection does not cover exclusive-operation
  state. A balance that starts and finishes wholly inside the bracket can go
  unseen. The freshness bound and the margin account for that residual risk.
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

**Risk R1: resolved by owner decision R1-B (2026-12-10).** Mainline Linux
allows `BTRFS_IOC_BALANCE_PROGRESS` only with `CAP_SYS_ADMIN`, so an issuer
running as the non-root installing owner would get `EPERM` and TEST would
never open. Under R1-B the issuer reads the unprivileged, read-only
`/sys/fs/btrfs/<fsid>/exclusive_operation` attribute instead, as specified in
`status()` above. It must read exactly `none` both before and after the
`BTRFS_IOC_SPACE_INFO` and sysfs counter reads. No `CAP_SYS_ADMIN`, no
privileged root helper, no Path A operation and no `BTRFS_IOC_BALANCE_PROGRESS`
call is added. The attribute's value set, `MIN_EXCLOP_KERNEL` and every other
Linux kernel, sysfs, ioctl and quota path in this ADR stay **unverified on
real hardware** until Sentinel executes them.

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
   - The row matches the pinned read-only directory and mountpoint, with
     `grpquota` in the super options, effective `nodiscard`, and neither
     `noquota` nor `discard` in either option list.
   - Its mount ID differs from the writer's (`separate_view`).
   - The incarnation is `pin.assignment.enrollment.workspace_incarnation`
     (already checked in `GroupQuotaObserver::check`).

   When both views are visible in the same mount namespace, Step 3e changes
   `mounts::ext4_mount` (`vm/linux_storage/native/provisioning/mounts.rs:104-131`)
   to accept exactly that enrolled quota view alongside the qualified writer
   mount. Match each held descriptor to its stage-pinned unique mount identity,
   then use its legacy mount ID for the mountinfo join. Require the same
   major:minor and workspace inode, distinct pinned mounts, and the enrolled
   flags and path for each. Every unexpected alias, duplicate row, conflicting
   ID or unqualified view refuses. Apply this rule in provisioning and trim.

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
- `configured_nodiscard` requires a SHA-256 match on the pinned mount unit,
  literal `nodiscard` in its `Options=` and effective `nodiscard` on the
  enrolled live mount. Reject `discard` in the unit or either mountinfo
  option list. Ext4 may omit the default `nodiscard` from mountinfo, so
  absence of `discard` qualifies only together with the pinned configuration.
- For `scheduled = TrimAccess::Excluded`, read the system manager's
  `LoadState`, `UnitFileState` and `ActiveState` for both
  `fstrim.timer` and `fstrim.service`. Each must be masked, not-found, or
  disabled **and** inactive. **The owner-approved amendment of 2026-12-17**
  also accepts loaded, static and inactive for `fstrim.service` only. The stock
  util-linux service has no `[Install]` section. The checks for `fstrim.timer`
  and all other timers still apply. Reject an active trim job even if it was
  masked after starting. Take the union of enabled timer files (including runtime
  enablement), active or activating timer units, and timers with pending
  activation or trigger jobs. Join the manager's unit-file, loaded-unit and
  job inventories, including disabled-but-started and transient timers.
  Recheck the inventory and job state across the observation. A changed or
  incomplete inventory refuses. For every timer in the union resolve the
  actual trigger (including its default service), aliases, effective
  `ExecStart` commands and drop-ins. Refuse any activation of or command
  referencing `fstrim`, or trim/discard targeting the TEST mount. An opaque
  timer-activated wrapper, unresolved target or ambiguous command refuses.
- For `explicit = TrimAccess::Excluded`, check enabled units for explicit
  invocations of `fstrim` or trim/discard directed at the enrolled mount.
  Ordinary non-timer services such as `sshd.service` and
  `systemd-networkd.service` pass this check when their configuration shows
  neither. Arbitrary internal behavior of root-administered non-timer
  services is outside the control plane under ADR 0099.
- Explicit exclusion also requires the following live thread profiles.
  Enumerate every process in the enrolled role units and workload cgroups,
  then every thread in each process. Bind roles to authenticated process
  and unit identities. Recheck identities, profiles and the complete roster
  across the observation, including writer helpers and quota observers.

  | Verified role | Required live status on every thread |
  |---|---|
  | Root `arxd` supervisor | `NoNewPrivs = 1`, `CapBnd == 0x1c1` (CHOWN, SETGID, SETUID, SETPCAP), `CapInh == CapAmb == 0`. At observation, `CapEff` is a subset of `0xc1` on every thread. Only the original main TID in a verified stable **eligible** activation may retain bit 8 in `CapPrm` (subset of `0x1c1`). After permanent closure **all** threads require `CapPrm` within `0xc1`, including main. Bracket the census with the same authenticated slot revision. Closing, changing or missing evidence refuses. [Amended by ADR 0101](0101-limited-root-service-handshake.md#strict-mask-predicates). |
  | Actor, guest, writer helper, quota observer | `NoNewPrivs = 1` and `CapEff == CapPrm == CapInh == CapAmb == CapBnd == 0`, plus each role's identity and group checks |

`StockTrimPolicy` never performs `FITRIM`. Ext4 requires `CAP_SYS_ADMIN`
for that ioctl, which both profiles exclude. Mount options establish the
automatic-discard condition, systemd establishes the scheduling condition,
and verified credentials exclude an explicit ioctl by any Arxcovo role.
Any query failure, missing or unknown subject, changing roster, or mismatch
makes the evidence `Unqualified`. [Ext4 ioctl check](https://github.com/torvalds/linux/blob/v6.18/fs/ext4/ioctl.c#L1661-L1667).

## Decision 2 (B1): composition order, store before route and ledger after accept

P0 qualifies storage before any custody channel exists. P1 binds the store
and authenticates the private writer helper before P2 opens the **actor**
socket, publishes its enrollment or issues an actor grant.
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
  | `writer_identity(&self) -> Option<[u8; 32]>`, `writer_epoch_id(&self) -> Option<Id>` | `pub(crate)` | `None` before P1, then fixed for the custody incarnation |
  | `endpoint_identity(&self) -> Result<[u8; 32]>` | `pub(crate)` | from P0 |
  | `settlement(&self) -> Arc<dyn StorageSettlement>`, `qualifier(&self) -> Arc<dyn QualifierCustody>` | `pub(crate)` | refuse before P1 |
  | `probe`, `prepare_clone`, `open_restart_media` | `pub(crate)` | refuse before P1 |
  | `writer_grants(&self) -> Result<Arc<WriterGrantCell>>` | `pub(in crate::vm)` | P3 only. The cell always holds the current writer session's `StorageWriterGrant` |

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
   Decision 3). Before constructing a ledger, require
   `custody.writer_epoch_id() == Some(scope.identity().writer_epoch)` for the
   returned scope. Missing or mismatched P1 identity refuses.
2. Calls `custody.writer_grants()`.
3. Calls a *new* `pub(in crate::vm)` constructor,
   `ServiceLedger::with_grants(journal, scope, grants)`, with `journal =
   Arc::new(LocalGuestJournal::new(store)?)`.
4. Returns that ledger.

`ServiceLedger` changes as follows:

- Its `auth: Box<LedgerAuthority>` field
  (`vm/linux_installed/journal.rs:273-276`) is replaced by `scope:
  InstalledOwnerScope` and `grants: Arc<WriterGrantCell>`.
- A private `auth(&self) -> LedgerAuthority` builds `LedgerAuthority { scope,
  storage_writer: grants.current() }` on every call. It replaces the six
  `self.ledger.auth` uses (`vm/linux_installed/journal.rs:358, 394, 406, 417,
  442, 475`).
- The ledger's writer epoch therefore follows a writer turnover (described
  below) without the ledger being rebuilt.
- `ServiceLedger::new` (`vm/linux_installed/journal.rs:281-284`) stays
  `#[cfg(test)]` and wraps a fixed cell.

`WriterGrantCell` (*new*, `pub(in crate::vm)`) is a `Mutex<StorageWriterGrant>`
that only the custody thread writes.

`LocalGuestJournal::new` takes `Arc<dyn VmStoreHandle>`, which `VmStore`
implements (`vm/linux_test_admission/native/journal.rs:128`). The service
never names `InstalledOwnerScope`, `LedgerAuthority`, `StorageWriterGrant` or
`WriterGrantCell`.

### Option B: service-owned writer session and manager-confined per-scope helper

These facts at `19df9f2f1` constrain the design:

- **One writer serves one assignment.** `StorageWriter<'a, G>` holds exactly
  one guard (`vm/linux_storage/writer.rs:191-198`). `NativeWriter` holds one
  fence, which `InstalledOwnerAuthority::lock` builds for that authority's
  single `Assignment` (`vm/linux_storage/native/owner_authority.rs:194-222`).
- **One allocation exists at a time.** `linux_test_allocation_v1` is a
  singleton (`store/vm/linux_test.rs:47-49`), so at most one TEST allocation,
  and therefore at most one VM assignment, exists at once. The store
  serializes TEST VMs; this ADR does not add concurrency.
- **Every acquire advances the epoch.** Each `StorageWriter::acquire` advances
  `linux_test_writer_v1.epoch` (`vm/linux_storage/writer.rs:266-272`), and
  `check_epoch` (`vm/linux_storage/writer.rs:566-574`) then refuses every
  older writer.
- **The ledger needs the current epoch.** Every ledger operation requires the
  `LedgerAuthority` writer epoch to equal the stored epoch
  (`verify_current_authority`,
  `vm/linux_test_admission/native/ledger.rs:185-205`). Ordinary
  (non-reconciling) attempt transitions also require the attempt's stored
  `storage_writer_epoch` to equal it
  (`vm/linux_test_admission/native/ledger.rs:306-307`). Reconciling ones
  accept a newer epoch (`:300-303`).
- **Receipts need a stable identity.** `writer_epoch_digest` hashes the whole
  `WriterEpoch`, including its number
  (`vm/linux_storage/native/guest.rs:198-205`). Qualification receipts compare
  `writer_identity` for equality
  (`service/linux_test_installed/release.rs:107-129`).

Unrestricted per-operation acquires would therefore break live attempts and
receipts. The writer rule is gated per-assignment sessions on one custody
thread.

**Owned state and sessions.**

- `InstalledStorageCustody` owns `Arc<VmStore>` (after P1), `HeldRoles`,
  `StageCustodyPins`, `HostStorageProducers`, every held descriptor as
  `OwnedFd`, and the owned pin values. At P1, `bind_store` moves them into
  one dedicated custody thread (*new*), where they live in the thread's outer
  stack frame until shutdown.
- At P0, `HeldRoles` imports manager-pinned descriptors without resolving
  children. `qualify` borrows them for descriptor-only checks. The P1 helper
  does the held-versus-named checks before activation and at each recheck.
- A *writer session* belongs to the custody thread in the root supervisor.
  Only `arxd` owns the SQLite connection and `VmStore` mutex. Custody selects
  the assignment, controls the session gate, and owns the writer epoch, active
  lease and writes to `linux_test_writer_v1` and `linux_test_grant_v1`.
  The service's `StorageWriter` dispatches credential-sensitive filesystem
  operations to one manager-confined installing-owner writer helper for that
  scope. The helper runs the native writer fence at the point of effect.
  The separate quota observer serves the active lease on its read-only view.
- At most one session exists at a time. Every request names the assignment it
  needs:
  - An allocation is *held* when its `linux_test_allocation_v1` row matches
    `state <> 'settled' OR held_generation IS NOT NULL`. That is the
    predicate `bind_storage_allocation` already uses to refuse a new
    allocation as `Busy` (`store/vm/installed_linux.rs:1265-1266, 1273`).
  - If a held row exists, the assignment is that row's scope and allocation.
  - With no held allocation, P1 bootstrap selects `designated_probe.scope`
    with `allocation = None`. Installed create starts on its VM claim scope
    with `allocation = None`. LH-03's own gated acquire selects the validated
    plan's designated scope with `assignment.allocation = Some(plan.claim)`.
  - A row with `state = 'settled' AND held_generation IS NULL`, left after a
    VM's disposal, is not held and never selects an assignment. VM 2's create
    gets its own claim scope with `allocation = None`. `bind_storage_allocation`
    deletes the settled row in the same admission transaction that binds the
    new allocation (`store/vm/installed_linux.rs:1275-1278`).
- A request reuses the current session when it is still valid and has the
  same assignment. Installed create commits the exact allocation on the
  existing lease in the admission transaction. Only after unlocking does
  custody provision the bound ARXQ pair, wait for both peers and let the
  helper bind and stage. Publication uses a second guarded transaction
  (Decision 4). Lease ID and generation stay fixed across that bind.
- A different assignment or an invalid session requires the gated turnover below.
- `settlement`, `qualifier`, `probe`, `prepare_clone` and `open_restart_media`
  use bounded custody requests with deadlines outside store transactions.
  Ledger callers read the published grant cell locally. If the custody thread
  exits, every request refuses and TEST closes through the existing fence.

**P1 helper channel (Step 3c-1).** The system manager provisions a private
rendezvous for the selected scope. The attested helper itself connects to
the supervisor's listening Unix `SOCK_SEQPACKET` endpoint after assuming its
final credentials. The P2 actor socket and the lease-bound ARXQ quota
datagram pair have separate endpoints and protocols.

1. Authenticate both ends against protected manager enrollment. Match
   `SO_PEERCRED` PID, UID and primary GID to the enrolled peer. Pin the
   original live pidfd, bracket the check with matching process start ticks,
   and verify the exact cgroup unit, manager `INVOCATION_ID` and executable
   device/inode against the held enrolled executable. The writer must have
   the installing owner's non-root UID and primary GID in all four slots,
   exactly one supplementary group `[active_scope_gid]`, NNP set and all
   five capability fields zero. In that final context the helper opens the
   staged single-component anchor relative to its held workspace fd. It
   compares the result with the separately manager-held anchor and scope's
   mount, device, inode, incarnation, root ownership, GID and mode 02770.
   The helper likewise checks the optional runtime directory and repeats
   the held-versus-named checks at each native fence recheck. Custody
   requires the matching attested result and live peer before dispatch.
   The unchanged F-3e checks run inside the helper
   (`vm/linux_storage/native/owner_authority.rs:537-565`,
   `vm/linux_storage/native/provisioning.rs:334-365`).
2. Read-only qualification may precede activation. Mutation requires the
   committed normal epoch and lease, the narrow prior-boot recovery activation,
   or the authenticated same-boot cleanup lease in the P1 crash table below.
   For same-boot cleanup, the manager requires confirmed predecessor fencing
   and descriptor drainage before activation. Bind each dispatch and
   confirmation to the private reservation, full held allocation, scope,
   anchor, journal, fenced writer-helper invocation (defined below), boot,
   writer binding and epoch, current cleanup lease and epoch, and pinned
   release owner. While normal dispatch stays closed, the helper permits only read-only
   `InspectFlat` to resolve the leaf state and, under the crash table's
   predicates, `SyncFlatAbsence` or `RemoveFlat(object)`.
   Use one packet per request or reply, a fixed-size
   versioned header, at most 4096 body bytes, one outstanding request and a
   monotonic deadline. Require kernel sender credentials on each packet to
   match the attested peer and recheck the original pidfd. Bind
   both directions of each effect exchange to the service and helper
   invocations, scope ID/GID, anchor identity, writer epoch, lease/generation,
   operation and strictly increasing sequence. The supervisor alone initiates
   effects. Each request names one allowlisted native storage operation. The
   helper returns exactly one matching result or refusal before the deadline.
   Reject replay, unknown verbs, truncation, trailing bytes, extra descriptors
   and late or mismatched replies. Close all unexpected descriptors.
3. Send only typed, bounded inputs for the selected operation. Manager
   enrollment supplies the held role directories. For a write, one sealed,
   length- and identity-checked read-only input fd may supply immutable data.
   Every other request carries zero fds. A media-open reply carries one fd
   per leaf in the service-selected media manifest (at most six).
   Only the active clone's disk and VARS may be writable. Check the exact fd
   count, role, access mode and identity against the service's manifest.
   Other operations return zero fds. Neither peer accepts caller paths,
   arbitrary opens, directories, sockets, DB handles, `VmStore`, its mutex,
   `InstalledOwnerScope`, `LedgerAuthority` or private keys on this channel.
   For each effect the service sends the committed `LeasePin`, `GrantFacts`
   and the readbacks required by that verb (release, flat removal intent,
   sync-only evidence, preparation checkpoint or prior boot). The helper's local lease adapter consumes them
   only for that frame's sequence, invocation, scope, epoch and deadline.
   It rechecks the live volume, names and credentials and queries the pinned
   quota observer directly. Both ends receive ARXQ material over separate
   provisioning channels (Decision 4).
4. **No IPC under the store mutex.** Keep the session pinned across a
   short service-side authorization transaction, the unlocked helper exchange
   and a short conditional completion transaction. Commit the applicable
   reservation or effect intent before dispatch. Bind the intent and result
   to the same assignment, lease, epoch and object. Recheck current authority,
   durable preconditions and live fence evidence before committing completion.
   Keep the existing write exclusion through commit. A transaction or commit
   guard may only use already-held, locally checkable evidence and the
   caller's borrowed connection. It must never send, wait for a helper, or
   synchronously call custody to reopen `VmStore`. Helpers cannot call back
   into the store. A missing reply or failed recheck retains the charge.

**Turnover gate.**

- **Condition.** A turnover, apart from the P1 bootstrap below, is allowed
  only when no guest attempt is open: no `linux_test_guest_attempt_v1` row has
  `active_slot IS NOT NULL`. That covers phases 0–12 and 15, per the `CHECK`
  at `vm/linux_test_admission/native/ledger.rs:38-39`.
- **Atomicity.** The gate runs in the same immediate transaction as the epoch
  upsert, through a *new* `StorageWriter::acquire_gated(store, enrollment,
  held, custody, gate)`. The existing `acquire` delegates to it with a no-op
  gate, so its callers and tests are unchanged.
- **Table setup.** The custody thread creates the guest ledger table first
  with `GuestLedger::open_private`
  (`vm/linux_test_admission/native/ledger.rs:63-72`), whose `CREATE TABLE IF
  NOT EXISTS` is idempotent.
- **Closed gate.** The request refuses with
  `Denied(Refusal::CleanupUnconfirmed)` and may be retried.
- **Racing reserves.** A reserve that races a turnover cannot create an
  attempt under the old epoch. `reserve` runs `verify_current_authority`,
  which fails once the epoch has moved.
- **Drain before replacement.** A service-side admission gate serializes
  turnover with effect dispatch and guest reservation. Acquire this gate
  before any store lock. Check the open-attempt predicate before disturbing
  a healthy session. With new admission barred and the store lock released,
  finish or fence the outstanding request, close the outgoing endpoints and
  fence the lease. Verify the original helper has exited by pidfd, its unit
  has drained, and every writable descriptor (including transferred media
  duplicates) has a confirmed release. Retire the outgoing observer. Only
  then admit the successor helper, recheck the gate atomically with the epoch
  advance, then bind and publish the new session. For LH-03, commit the
  selected helper's invocation with the epoch as specified below. On restart
  apply the same exclusion to survivors before bootstrap. A stale invocation,
  epoch, lease, scope or anchor refuses. If death, FD drainage or effect completion is ambiguous,
  retain the charge for reconciliation and keep the successor closed.
- **Publishing.** After a turnover, and before it serves any request on the
  new session, the custody thread writes the new `StorageWriterGrant {
  binding, epoch }` into the `WriterGrantCell`.
- **LH-03 probe.** Build the plan from the committed private reservation
  in Decision 4. Recheck that exact reservation at gated acquire and plan.
  After `plan.check()`, supply the already-minted
  `ProbePlan.claim` to `ProbeStorage::acquire` and use `acquire_gated`
  (`vm/linux_storage/native/qualification.rs:105-108, 188-199`). Even on the
  bootstrap scope this requires turnover. The new lease, helper and quota observer
  pin `(plan.scope, Some(plan.claim))` before `qualification::admissible`
  calls `check_scope(plan.claim, plan.scope)`. The native fence requires
  that exact allocation and scope (`vm/linux_storage/native/effects.rs:372-375`,
  `vm/linux_storage/native/owner_authority/contract.rs:148-152`).
  Persist the new grant's `alloc_*` fields at acquisition. Neither acquire
  nor the over-budget refusal inserts a scope or allocation row. The first
  successful in-budget `writer.plan` records the scope and allocation
  (`vm/linux_storage/writer.rs:290-344` at `1f1289745`) and marks the reservation as having
  entered storage in that transaction. Only the original live probe may
  reacquire after its deliberate interruption, on the same held claim and scope.

**LH-03 recovery (2026-12-11 amendment).** After migration, identify private
reservations before VmStore pre-recovery or generic recovery can quarantine
planned artifacts, interrupt activities or change VM state. Exclude them
from those transitions on every open. A spent preparation cannot reopen the
run. Fence the job and lease and drain outstanding work before cleanup.

- **Before the first plan commits**, cancel in one VmStore transaction only
  on proof of the pre-plan phase, the exact outstanding rows and charge, and
  absence of a matching held allocation, committed storage intent or physical
  effect authorization. Terminalize the operation and activity, retire only
  their planned metadata, discharge that liability once and record a
  never-materialized cancellation. This authorizes no unlink or receipt.
- **From the first plan commit until settlement**, verify the matching held allocation and
  use the designated Staging owner for flat writer recovery of that claim,
  scope and journal. Use the same-boot flat recovery table below and the P1
  prior-boot branch below across boots. Fence surviving descriptors, verify
  identity and pin removal intent where required, or use the permitted absence branch. Require
  parent sync, fresh absence, independent zero bytes and zero live objects
  above baseline, the canonical disposal receipt and a successful cleanup activity.
- **After settlement**, verify the canonical receipt through its original
  operation and scope joins, and verify the designated cleanup activity
  succeeded. The private reservation pins that evidence against audit and
  operation pruning before settlement clears the hold or finishes the activity.
  The pin applies even to pruning inside `finish` and after the operation retry
  window expires. Keep it until the private terminal record commits the
  verified receipt tuple and cleanup outcome. If that write was interrupted,
  verify the pinned rows on reopen and finish it with zero further storage effects.

P1 may use a fresh authenticated compatible stage for cleanup after it
rechecks the old journal and anchor. Until required custody and evidence are
available, retain the charge and keep TEST closed. A restart only reconciles
old work. It never reruns either producer or fabricates an LH receipt.

**P1 same-boot crash table (Step 3c-3).** Source references in this table
and its dispatch rules are at `1f1289745`. `writer.rs` is under
`vm/linux_storage/`, `qualification.rs` under `vm/linux_storage/native/`,
and `settlement.rs` under `store/vm/linux_test/`. The flat plan selects
`pending`. The `preparing` and `prepared` layouts belong to checkpointed
clone preparation and cannot result from LH-03 (`writer.rs:272-313,600-613`).

**Fenced predecessor invocation.** For a held LH-03 reservation, the predecessor
is the installing-owner writer helper selected for its latest **committed normal
writer epoch**. The writer row identifies the journal, boot, binding and epoch.
V23's `pin_invocation` identifies the service, which may span multiple helpers
(`store/vm/linux_test.rs:38-44,140-148`, `service/linux_test_installed/native/deployment.rs:47-57`
at `14f37634a`). At each claim-pinned normal acquire, record the authenticated
helper's systemd invocation, boot, writer binding and epoch in V24. In that
same epoch-and-grant transaction, copy the exact normal grant's lease ID and
generation from the inserted grant. Bind delivery and acknowledgment come
later. Cleanup preserves the entire normal-writer pin across retries.
See `journal.rs:97-120`, `turnover.rs:40-60`,
`session.rs:405-452`, `helper/responder.rs:377-394` and `helper.rs:118-137`
under `vm/linux_storage/native/installed/custody/` at `14f37634a`.

On same-boot reopen, under admission exclusion, custody checks the committed
writer row and held claim, looks up the grant by its pinned lease ID, and
requires its journal, generation and assignment to match. V23 makes both
`lease` and `(journal, generation)` unique. A claim-pinned grant can have a
NULL `bound_writer_epoch` (`store/vm/linux_test.rs:140-148,169-177,195`).
Custody sends the checked tuple in the bounded cleanup activation request.

Fence the submitter before inspecting PID 1's jobs. Today the responder opens
the manifest with `CLOEXEC` and spawns the verified `systemctl start`
(`helper/responder.rs:376-378,528-550`, `service/owner_unix.rs:844-881,930-940`
at `14f37634a`). For every enrolled writer start, give that child a duplicate
of the **already locked open file description** as its standard input at spawn.
Keep the responder's fd close-on-exec. The fixed noninteractive start must
retain its duplicate across exec until exit and submit synchronously. Release
by close only. A surviving submitter thus holds the same exclusive lock even
if the responder dies before PID 1 sees the request. A replacement must acquire
the lock on the same protected manifest inode before observing any unit.
[Linux flock lifetime across fork, dup and exec](https://man7.org/linux/man-pages/man2/flock.2.html)

**Start evidence after responder loss.** From private reservation admission
through retirement, custody serializes every writer launch for the reservation,
including cleanup. Before sending the one allowed `Activate`, commit a V24
`pending` start keyed by reservation, actual host boot, enrolled scope/unit,
service invocation and fresh launch challenge. Release the store lock for IPC.
Only the issuing live call may send it once. Reopen never resends it. Before
any bind, storage effect or successor launch, conditionally finish that exact
pending record using one of the following authenticated outcomes.

- `started(helper invocation)` requires the matching successful `Launch` and
  attested link. The responder waited for the exact synchronous start command
  to exit successfully and authenticated the resulting helper before replying
  (`service/owner_unix.rs:913-940`, `helper/responder.rs:376-391,428-434`,
  `helper/manager.rs:337-370`, `helper.rs:118-137`, at `14f37634a`).
- `not submitted` requires a definitive, challenge-bound refusal from the
  authenticated responder **before spawn**, ending that request. Failure after
  spawn, timeout or disconnect leaves `pending` unless a matching outcome
  actually committed. Resolve a lost commit acknowledgment by reading V24.

Only the next serialized launch may replace a finished record. Keep the
normal grant pin separately. On reopen, read both under admission exclusion.
The initial V24 state means no start was issued for this reservation because
the pending commit precedes every send. A malformed or missing required record
refuses. An unresolved start on the **current** boot bars another launch,
including recovery, even if a later observation shows a new invocation or no
job. If the issuing call has ended without a durable outcome, retain the
charge and report that the owner can reboot the host and reopen with
compatible custody. Verify a new kernel boot ID against the pending start
before retiring that submission. For a held claim apply the prior-boot proof
in bootstrap step 2. Before first plan or after settlement apply the
corresponding durable disposition below.
A service restart or manual change to the unit state cannot clear the record.

**Same-boot writer start and unit sweep.** Apply these gates in order. A
refusal yields no proof, activation or storage effect. Keep TEST closed and
the charge held. With a resolved submission, retry transient observations
within the existing deadlines. Persistent uncertainty takes the owner route
above. Sweep every enrolled unit under the same manifest lock. For a failed
writer with a committed authenticated V24 start outcome, count the unit as
drained-inactive only when one fresh fixed `show` readback contains exactly
one of each required field and reports `ActiveState=failed`, `MainPID=0`,
empty `ControlGroup=`, explicitly empty `Job=` and `Restart=no`. Verify
the enrolled identity and InvocationID as usual.

| State at sweep | Required evidence and action | Outcome |
|---|---|---|
| Submitter alive, before send or awaiting PID 1 | Its inherited lock bars the replacement, regardless of unit or job state. | Refuse and retry after the submitter exits. |
| Submitter gone, V24 still pending after success, nonzero exit, kill, timeout or unknown status | Read the pending challenge. Even an empty job and an inactive or failed unit cannot attribute an outcome to it. | Refuse on this boot, including after a queued job finishes or is cancelled. Use owner recovery once the issuing call has ended. |
| No submission, recorded pre-spawn refusal, or exited successfully with recorded `started` | Verify the V24 state for this exact attempt and acquire the lock. | Continue to job and unit checks. |
| Job queued or running, any unit state | Add `Job` to the existing fixed `show` fields. Require exactly one explicitly empty `Job=` before admitting drainage. | Refuse while pending. Re-read after completion or cancellation. A missing, duplicate or ambiguous field refuses. |
| No job, unit active, failed or inactive with a cgroup | Pin the validated enrolled cgroup and any reported MainPID by pidfd. Use the allowlisted `stop`, wait for any pinned process to exit, prove the held cgroup empty or removed, and re-read. | For a failed unit, require the exact drained-inactive readback above. For an active or inactive unit, require the final inactive observation below. A lookup race requires a fresh observation. |
| No job, unit failed, no PID, cgroup already removed | Issue the enrolled unit's bounded `stop` without opening an absent cgroup, then re-read. | Decide drainage solely from the fresh drained-inactive readback above. Any other readback on either failed-unit path keeps cleanup closed. Persistent refusal takes the owner route. |
| No job, unit inactive, no PID or cgroup | Verify `inactive`, zero MainPID, empty ControlGroup and empty Job together. | Once every unit passes, require fresh authenticated resource reconciliation of leases, observers and writable references before issuing proof. |
| Active without a cgroup, a PID without a validated cgroup, transitional, unknown or inconsistent state | No drain proof. Re-observe within the deadline. | Refuse unless a complete supported observation and drain follow. |

The allowlist is `show`, `start` and `stop` (`service/owner_unix.rs:101-124`).
The installed sweep, stop readback and bootstrap failure path are at
`helper/responder.rs:178-196`, `helper/responder/systemd.rs:75-84,121-150,174-181`
and `helper/worker.rs:62-88`. See `helper.rs:353-369` for the held cgroup
proof. A failed unit can already have lost its cgroup.
[systemd unit job state](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html#The%20Unit%20Interface) · [systemd cgroup pruning](https://github.com/systemd/systemd/blob/v257/src/core/unit.c#L2418-L2424)

On the existing authenticated activation reply, return the fenced tuple for the requested
enrolled scope, bound to this launch challenge and current service and cleanup
helper invocations. This attests that the sweep covered the recorded helper's
unit, even if the helper had already exited or never received its bind. It
requires continuous exclusion from sweep through cleanup launch, with no
intervening launch. Custody checks the reply against the durable tuple and
the newly attested link. A bare `predecessor_fenced` flag, a missing durable join
or incomplete reconciliation cannot activate cleanup. The existing mechanisms
are `helper/responder.rs:165-196,207-209,549,572`, `helper/resource.rs:170-191`
and `helper/manager.rs:105-109,134-139,234-236,246-272,349-370` at the same
custody path and revision. The resource peer must confirm actual closure of
transferred writable references. That producer path is **unverified on real hardware**.

For each held row, P1 confirms predecessor fencing and descriptor drainage,
then verifies release and designates or recovers the exact Staging owner. It
pins that activity with `recovering=1` before inspecting the leaf. Owner
designation and pinning can commit separately. On interruption, complete the
missing step or verify the existing pin, without replacing the owner
(`qualification.rs:333-350`, `settlement.rs:129-226,255-277`).

The authenticated same-boot cleanup lease authorizes only the verbs below.
Pin the manager's launch proof, the preparation's private reservation, full
held allocation, scope, anchor, journal, predecessor helper invocation, boot,
writer binding and epoch, normal grant lease ID and generation, cleanup lease
ID and epoch, and pinned release owner
in the cleanup lease. Bind each dispatch and confirmation to that lease.
Recheck the tuple and durable state under admission exclusion
before dispatch, release the store lock for helper work, and recheck before
committing the result. The installed helper matches each frame to that lease.
Its ordinary same-boot refusal of `SyncFlatAbsence` and the existing prior-boot
proof remain in force (`vm/linux_storage/native/installed/custody/helper/effect_wire.rs:129-145,523-531`).

- `InspectFlat` reads the held leaf's presence, identity and named allocation
  and the independent usage above baseline. It authorizes no mutation.
- `SyncFlatAbsence` requires a permitted absent row below, zero named bytes,
  zero charged bytes and zero live objects. Under its fence the helper checks
  exact absence and zero usage, fsyncs only the parent, and checks both again.
- `RemoveFlat(object)` requires `linking` or `active`, the matching recorded
  nonzero identity, one live object, and independent charged bytes equal to
  the named object's allocated bytes. Commit or revalidate this owner's
  `dispose_intent=1` before dispatch. The helper rechecks owner, identity and
  usage, unlinks only that object, fsyncs the parent and verifies absence and
  zero usage. The predicates and effects are at `writer.rs:620-670`,
  `vm/linux_storage/native/installed/custody/recovery.rs:237-265,312-330`
  and its sibling `helper/operations.rs:225-262,302-312`.

In the table, **settle** requires matching helper confirmation, fresh absence
and independent zero usage, then the canonical receipt, successful cleanup
activity and durable private terminal record. For every successful row, TEST
may reopen only after that row's terminal disposition is durable, any cleanup
lease is drained and retired, and the remaining TEST gates pass. A refusal
keeps TEST closed. All usage below is above the staged baseline.

| Durable state and crash cut | Possible leaf and usage | Authorized helper verbs and evidence | Settlement and TEST |
|---|---|---|---|
| V24 reservation only, including lost acknowledgment, probe acquire or over-budget refusal before the first plan (Decision 4 and `qualification.rs:253-283`) | No authorized storage effect. Only planned metadata and the VM charge exist. | None. Fence and drain, then prove the pre-plan cancellation predicates above. | Commit never-materialized cancellation once. Reopen under the terminal rule. |
| `pending` after plan, before or after anonymous staging (`writer.rs:290-344,347-357`, `qualification.rs:294-309`) | Leaf absent. An anonymous inode can account for one object until its last descriptor closes. | `InspectFlat` → `SyncFlatAbsence` only after drainage and zero usage, with NULL identity and no intent. | Settle, then reopen. |
| `identified` after identity commit, before publication intent (`writer.rs:359-376`, `qualification.rs:307-313`) | Recorded identity, leaf absent. Anonymous usage falls to zero after drainage. | `InspectFlat` → `SyncFlatAbsence` on proven absence and zero usage. The recorded identity survives this cut. | Settle, then reopen. |
| `linking` after publication intent, before the `active` commit (`writer.rs:378-410`) | Absent before link, or one matching named object if link succeeded before acknowledgment or DB commit. | `InspectFlat` → `SyncFlatAbsence` if absent and zero. If present and matched, commit removal intent, then `RemoveFlat(object)`. | Settle, then reopen. |
| `active` before, during or after write (`writer.rs:394-423`, `qualification.rs:204-228,313-321`) | One matching named object, empty, partially written or fully charged. An absent leaf without removal intent is unexplained. | `InspectFlat` → `RemoveFlat(object)` only on matching identity and accounting with committed intent. Absent without intent refuses even at zero usage. | Settle the verified removal, then reopen. Otherwise retain charge and keep TEST closed. |
| `active` at A/E. Crash at B's pending commit, spawn, submission, job completion or launch-outcome commit. | The held leaf is unchanged. The submitter, job and unit can be in any state in the start and unit sweep table above. | Apply every gate in that table. A pending B with its issuer gone requires owner recovery even if B exited. If B exits nonzero after its authenticated start outcome commits, apply the failed-unit sweep. With a finished outcome and confirmed drainage, apply the A/E turnover row. | Retain the charge on refusal. Across a verified boot change use prior-boot recovery. |
| `active` during deliberate turnover from helper A at E to B at E+1 | Same leaf and usage as the `active` row. B may survive or have exited. | Before E+1 commits, require the sweep proof for A/E, including drainage of any uncommitted B. From commit onward require B/E+1, even before bind delivery or after a lost acknowledgment. Then apply the `active` row. | Same settlement and refusal rules as `active`. |
| Any held flat state during owner designation, after `recovering=1`, or after inspection but before effect authorization (`writer.rs:597-630`, `settlement.rs:163-226`) | The underlying allocation state and leaf still determine eligibility. Inspection alone changes neither. | Complete or recheck the owner pin and repeat `InspectFlat`. Apply only the branch for the observed state above. | Keep the charge and TEST closed until that branch settles. |
| `linking` or `active`, removal intent committed, before unlink or between unlink, parent fsync, confirmation and receipt commit (`writer.rs:631-671`) | Matching leaf still present with one accounted object, or absent after unlink with zero usage. | Reinspect with `InspectFlat`. Present and matched → `RemoveFlat(object)` under the existing exact intent. Absent and zero → `SyncFlatAbsence`, including for `active`. | Settle once, then reopen. An absent leaf never authorizes another unlink. |
| Eligible absence branch interrupted before or after parent fsync, without a committed receipt (`writer.rs:644-671`) | Leaf absent and usage zero. The hold and underlying state persist. | `InspectFlat` → `SyncFlatAbsence` under that state's predicates, even if only the previous sync acknowledgment was lost. | Settle once, then reopen. |
| `settled`, hold cleared, terminal write pending (`settlement.rs:315-399`, `qualification.rs:351-367`) | Absence and zero usage have been confirmed. Receipt and successful activity are pinned. | None. Read the pinned receipt, joins and successful activity. | Complete the private record without another discharge, then reopen. |
| Private terminal record durable, including a lost final reply (Decision 4) | No outstanding private storage work. Cancellation has no disposal receipt. | None. Read the existing disposition and release publication state. | Reopen under the terminal rule. Never synthesize an LH receipt. |
| Any held state with a mismatched identity or owner, foreign leaf, ineligible presence, unexplained usage or uncertain drainage | Attribution or completion is unproven. | Refuse before dispatch if drainage, lease or owner pin is unproven. Otherwise `InspectFlat` may establish the mismatch. No removal or sync on that evidence. | Retain the charge and keep TEST closed. |

**P1 bootstrap session.** After the store binds, the custody thread:

1. Open the guest ledger table and bind the service-side custody journal.
   On reopen, read the private reservation before selecting a normal writer.
   An incomplete Qualification reservation blocks normal grant publication
   and TEST admission. Apply the pre-plan or already-settled rule above when
   applicable. For a held claim, match its full tuple to the reservation
   under admission exclusion and recheck the authenticated stage, journal
   and anchor. On the same boot, require the manager's sweep proof for the
   recorded writer-helper tuple. Use a cleanup-only session pinned to that
   claim and apply the same-boot crash table above. Across boots use the
   flat branch in step 2. In either
   case drain the cleanup session, retire its lease and verify the durable
   terminal record before step 3. At that point this reservation ceases to
   block TEST. Normal bootstrap and the remaining TEST gates still apply.

2. If the stored boot differs and an allocation is held, keep normal dispatch
   closed. Pin its journal, predecessor writer binding/epoch and boot ID,
   exact allocation (including generation), scope and held anchor. Authenticate
   the current-boot helper and observer for that scope and persist a fresh
   recovery lease. Keep the predecessor writer row intact. Read the held row's
   state under the service gate and select the same layout as
   `sweep::admit` (`vm/linux_storage/native/sweep.rs:214-230`). Unknown state
   or mismatched layout refuses. Recovery authorizes only the applicable case:

   - **Flat allocation** (`pending`, `identified`, `linking`, `active`).
     Use `StorageWriter::recover_previous_boot`, which calls flat `dispose`
     (`vm/linux_storage/writer.rs:203-238, 686-703`). Verify release and pin
     the designated cleanup owner. For a present object, only the existing
     `linking`/`active` identity and quota predicates can commit
     `dispose_intent = 1`. With the release, owner and removal intent
     committed and the mutex released, authorize removal of that exact
     object and parent sync. For an absent object, apply the
     base absence predicate and require zero live objects and charged bytes
     above baseline (`vm/linux_storage/writer.rs:717-765`).
   - **Sync-only flat recovery.** For a prior-boot `pending` row, custody
     supplies its committed journal, scope, prior boot ID, allocation
     generation, `state = pending`, NULL object identity and
     `dispose_intent = 0`, with the pinned release owner and fresh independent
     evidence of `charge == 0` (bytes and live objects above baseline).
     The usage evidence comes from the observer. The ledger still holds the
     reservation. After validating that tuple and unlocking, send a sync-only
     request. Under its fence the helper requires `ENOENT` for the exact
     allocation leaf relative to the held anchor, performs **only parent
     directory fsync**, and returns a matching sync-only confirmation.
     No unlink, creation or other mutation is authorized. Other qualifying
     flat absence cases also authorize only sync. A different lookup error,
     a present leaf or nonzero usage refuses.
   - **Checkpointed clone** (`preparing` or `prepared`). Installed create
     enters `preparing` at `store/vm/installed_linux.rs:1292-1311`.
     Follow the prepared arm of `sweep::release`
     (`vm/linux_storage/native/sweep.rs:242-253`): open a recovery-only
     `PreparationSession` for that allocation and call `recover_interrupted`.
     Its `claim_released` fence verifies release, pins the designated owner
     and loads recorded members and progress for the in-progress or complete
     phase (`vm/linux_storage/preparation/ledger.rs:605-681`). At every
     service-side claim check validate the pinned predecessor row and recovery
     lease in place of a normal current-boot writer grant
     (`vm/linux_storage/preparation/ledger.rs:319-349`). Preserve the
     scope, owner, worker-release and member checks. Authorize each
     `dispose_checkpointed` effect only after the corresponding progress
     is durable and the store is unlocked. The helper verifies the target
     and survivors, removes only the checkpointed leaf or empty slot and
     syncs the containing directory. Revalidate the exact slot, then sync
     the preparation root after slot removal
     (`vm/template/linux_prepare/recovery.rs:81-104, 113-146`).
     A slot already absent or never recorded follows the session's verified
     absence and quota path. Unattributed members or uncertain progress keep
     the charge held.

   Every recovery frame names the predecessor tuple, current invocations,
   lease and exact branch evidence. No branch grants normal writer authority.
   After confirmation of the final authorized effect, require fresh absence
   and independent zero residual usage. In a short transaction recheck the
   held row, owner, epoch, and the applicable intent, sync-only evidence or
   final checkpoint before committing the canonical settlement receipt.
   Drain the helper and revoke the recovery lease before bootstrap. On an
   ambiguous outcome keep the charge and block bootstrap for reconciliation.
3. Re-read the held row after any recovery settlement. Open the normal bootstrap
   session with the same rule: the held row's scope and
   allocation if a held row exists, otherwise `designated_probe.scope` with
   `allocation = None`. A settled row with `held_generation IS NULL` counts as
   no held allocation, so a restart after a VM's disposal bootstraps on the
   probe scope. This works even when no VM scope exists yet, because the
   designated probe scope is always staged. Its first grant persists that
   scope in the lease alone. The LH-03 baseline still sees zero held
   allocations and zero scope rows before the first successful plan
   (`vm/linux_storage/native/qualification.rs:249-255, 362-374`).
4. Record `writer_identity`, `writer_epoch_id` and the P1 epoch, then publish
   the normal writer grant to the cell.

The bootstrap session then stays the current session until the rule above
replaces it.

The bootstrap alone may advance the epoch with a prior attempt still open,
after predecessor writers are fenced. A new service invocation has no live actor
session, so any attempt left open can continue only by reconciliation, and
reconciliation accepts the newer epoch
(`vm/linux_test_admission/native/ledger.rs:300-303`). Cold recovery
(`vm/linux_test_admission/native/recovery.rs:216-255`) settles such attempts
`Dirty`.

**Sentinel packaging and live acceptance.** Retain
`packaging/linux/arxd.service` and
`packaging/linux/50-arxcovo-standard-rights.conf` for the root supervisor
under [ADR 0091](0091-linux-owner-account-service-profile.md). Dylan alone
installs the private generated units, applies any group or unit changes, and
performs Sentinel setup and acceptance through Path A. The supervisor keeps
its standard-rights ceiling.

For each storage unit and the in-service actor launch, the protected generator
renders the numeric enrolled UID/GID, one fixed role entry and, for the two
storage roles, the selected numeric scope GID. Plain `SupplementaryGroups=`
extends NSS memberships. systemd's group lookup can include the primary GID
as well as the claim GID even when the login has no extra memberships.
Resetting the directive alone cannot enforce a singleton.
[systemd group setup](https://github.com/systemd/systemd/blob/v258/src/core/exec-invoke.c#L849-L901)
and [getgrouplist(3)](https://man7.org/linux/man-pages/man3/getgrouplist.3.html).

**Actor launch and placement (M1, owner 2026-12-11).** The private profile runs the
fixed B1 attestor as a child of the supervisor inside `arxd.service`. It inherits the
service sandbox and all four namespaces, with a pinned actor sub-cgroup separate from
the supervisor. Authenticate the actor by the child pidfd, protected launch registration
and subgroup under the common manager invocation. Use its distinct registered launch
ID for the actor role. Retire the separate actor unit from the private template.
[Amended by ADR 0101](0101-limited-root-service-handshake.md#m1-placement-and-role-identities).

**Launcher ceiling (S1, owner 2026-12-11).** The standard service drop-in adds SETPCAP
to give the M1 child the exact inherited bound `0x1c1`. Only B1 exercises the new bit,
solely for the actor credential drop. B1 removes CHOWN first, leaving the transition
ceiling `0x1c0`. It clears supplementary groups, sets owner GIDs, empties the bounding
set while SETPCAP is effective, sets owner UIDs and clears all remaining sets.
Require NNP, exact owner credentials and all five sets empty before executing the
held arxd fd and again at final entry. Keep the supervisor sandbox. S2 and S3 were
rejected. [Amended by ADR 0101](0101-limited-root-service-handshake.md#s1-capability-custody-for-the-b1-launch).

Use this credential stanza in the private writer and quota-observer units. The placeholders
stand for protected generator substitutions. No shell or request supplies
arguments. Generate a fresh unit with this exact capability ceiling.

```ini
[Service]
User=@OWNER_UID@
Group=@OWNER_GID@
NoNewPrivileges=yes
AmbientCapabilities=
CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_SETPCAP
ExecStart=!/usr/bin/setpriv --reuid=@OWNER_UID@ --regid=@OWNER_GID@ @GROUP_OPTION@ --inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs -- /usr/local/libexec/arxcovo/arxd @ROLE_ENTRY@
```

For writer and observer, render `@GROUP_OPTION@` as one
`--groups=<active_scope_gid>` argument. Their new private entries are
`linux-test-writer-helper` and `linux-test-quota-observer`, respectively. In the packaged
observer unit (`arxcovo-linux-test-quota-observer.service`, `StandardInput=null`), `setpriv`
execs `linux-test-observer-activation`, which then receives one end of a P0-created socketpair
over the verified activation connection, duplicates it onto stdin and execs
`linux-test-quota-observer` on the same PID. The observer gets only the
enrolled read-only view, fenced from other writable views. Only the writer
gets the writable anchor.

The single `!` leaves credential switching to the trusted, manager-started
`setpriv` while keeping the unit's capability ceiling and confinement. The
launcher needs SETUID and SETGID for the transition and SETPCAP to drop the
bounding set. It sets the real, effective and saved IDs, replaces the kernel
supplementary group list with `setgroups`, clears the specified capability
sets and execs the pinned non-set-ID, file-capability-free ELF. The non-root
role starts with zero effective and permitted capabilities too. These
transition rights belong only to the launcher. During that transition the
unit is unqualified for admission and trim evidence. Any launch error or
missing post-exec attestation closes TEST.
[systemd command prefix](https://man7.org/linux/man-pages/man5/systemd.service.5.html),
[Arch setpriv(1)](https://man.archlinux.org/man/setpriv.1.en)
and [util-linux credential transition](https://github.com/util-linux/util-linux/blob/v2.41.2/sys-utils/setpriv.c#L1037-L1107).

At role entry check `/proc/self/status` before using any endpoint. At setup,
admission and live acceptance independently verify every thread's `Uid:` and
`Gid:` (all four slots), `Groups:`, `NoNewPrivs:` and all five `Cap*` fields
against Decision 1. Writer and observer each require exactly
`[active_scope_gid]`, actor and guest an empty list, and the verified root
supervisor its protected roster. Any extra primary or NSS group in the
supplementary list of an owner role refuses. Verify the actor's delegated
placement rights after exec. These Sentinel paths remain **unverified on real
hardware**.

**Stable identities across turnovers.**

- **`writer_identity`.** It is
  `GuestStorage::from_writer(&w).writer_epoch_digest()` of the bootstrap
  session's writer, fixed at P1 for the custody incarnation (the service
  process lifetime). A turnover never recomputes it.
- **`writer_epoch_id`.** It is the first 16 bytes of `writer_identity`. It is
  carried by `RouteConfig`, by the enrollment record, and therefore by every
  `ScopeIdentity.writer_epoch` in the session, unchanged across turnovers. The
  ledger compares `rec.scope == cur` for ordinary transitions
  (`vm/linux_test_admission/native/ledger.rs:306`).
- **Drift check.** On every call, `DeploymentFacts::current()` re-checks
  (using the caller's connection if the store is already locked) that the
  `linux_test_writer_v1` row still has the P1 `journal`, `binding` and
  `boot_id`, and an `epoch` of at least the P1 epoch. Any drift refuses. A
  same-boot re-acquire keeps the binding, because the upsert requires
  `binding = excluded.binding` on the same boot
  (`vm/linux_storage/writer.rs:270-271`).
- **Honesty boundary.** `writer_identity` names the writer binding that this
  service invocation established at P1 on this kernel boot. It does not name
  an epoch number. `check_epoch` and `verify_current_authority` enforce that
  only one writer is live at a time; `writer_identity` does not.

**Invalidation and retry.**

- Failures latch: `HeldGrant::guarded` marks a lease failed on any error
  (`vm/linux_storage/native/lease.rs:335-345`), and `OwnerWriterFence` and
  `StorageWriter` latch `invalidated` the same way
  (`vm/linux_storage/writer.rs:314-326`). Such a failure now ends only the
  current session. The next request finds the session invalid and runs a
  turnover, subject to the gate.
- Example: `released()` refuses because `MarkClosed` has not committed.
  1. Only that request fails closed, and the session is invalidated.
  2. The attempt is still open, so the gate stays closed.
  3. `MarkClosed` and `SettleRuntime` need only the ledger, whose authority
     still matches the unchanged stored epoch.
  4. Once the attempt reaches phase 13 or 14, its `active_slot` is NULL and
     the gate opens.
  5. A retried request gets a fresh session and lease.

  This ordering lets a confirmed release retry after the gate opens. An
  ambiguous effect remains held for reconciliation under the drainage rule.
- To avoid that churn, the service starts a storage release only after it has
  read the attempt in phase 12, 13 or 14.

### Phases

**P0, compose (no store, no socket).** `compose()`
(`service/linux_test_installed/native/compose.rs:118`) does the following:

- It authenticates the stage (`current_stage`, with the digest pinned at
  `ACK`) and builds `profile_pins` and `StageCustodyPins`.
- Import manager-opened role descriptors from the protected service activation
  FD manifest. Match exact count, roles, types, access modes and held mount,
  device and inode identities to the stage, including the workspace, outer
  Btrfs directory and separate read-only quota view. Reject missing,
  substituted or unexpected descriptors. The root supervisor's S1 `0x1c1`
  profile lacks `CAP_DAC_READ_SEARCH` and `CAP_DAC_OVERRIDE`. Even a held
  workspace fd cannot authorize a name lookup in the owner's mode-0700
  directory.
- `InstalledStorageCustody::qualify(.., HostStorageProducers::stock())`
  qualifies the outer mount and Btrfs FSID, allocator headroom, both enrolled
  ext4 mount views and Decision 1's live trim evidence using those descriptors.
  P0 uses the descriptor-only portions of `StorageFactory::open`,
  `qualify_allocator()` and `require_view`. It never calls the base
  `HeldRoles::hold` or its name-resolving `recheck`
  (`vm/linux_storage/native/installed/roles.rs:109-156`). P1 grants no write
  authority until the installing-owner helper completes those named checks.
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
| `writer_lease().1`, which feeds `DeploymentRecord::writer_identity` | `custody.writer_identity()`: the existing `GuestStorage::writer_epoch_digest` (`vm/linux_storage/native/guest.rs:198`) of `GuestStorage::from_writer` (`:189`) over the P1 bootstrap session's writer. It is fixed for the custody incarnation and survives writer turnovers. |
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
enrollment journal. The custody thread reuses or opens the writer session for
that disposal's assignment, then runs `sweep::sweep(&request,
&store_cleanup_ledger, &mut writer, preparation_root, now)`
(`vm/linux_storage/native/sweep.rs:156`). The result maps as follows:

- `Outcome::Settled(_)` or `Outcome::AlreadySettled` returns `(true, true)`.
- `Outcome::Nothing`, `Halt::Refused` and `Halt::Retained` all return
  `(false, false)`. The charge stays held, and an unconfirmed result is never
  reported as settled.

Under the 2026-12-11 amendment, `CleanupLedger` derives resource purpose
from durable provenance. The ordinary sweep accepts only an offline TEST
clone, with a bounded exact candidate, layout, owner and durable terminal
state. Commit its tombstone, activity and trigger only against the matching
receipt. A Qualification-purpose Clone is excluded even on replay. Its
private terminal record links the preparation, exact tuple, scope and
journal to the disposition, cleanup activity, route and trigger. Materialized
storage requires the canonical receipt reference. A never-materialized
cancellation cannot satisfy a receipt lookup. Neither disposition certifies LH-03.

`custody.qualifier()` implements `QualifierCustody`
(`vm/linux_installed/qualifier.rs:430`):

- `journal_permit(directory)` succeeds only when `directory` is the service's
  held `linux-test-qualifier` directory and the service's current-writer
  snapshot holds for that epoch. The
  [X05 addendum](#x05-addendum-2026-12-17-qualifier-plan-inputs) defines the
  snapshot and the helper-side checks behind it.
- `plan()` serializes a `linux_kvm_worker::Plan`
  (`vm/linux_kvm_worker.rs:173`). Its `qemu` and `bios` come from
  `assets.qemu` and `assets.seabios`, held under `guest.asset_anchor` (B3).
  Its `charge` and `limits` come from the staged `qualifier` record, defined in the
  [2026-12-17 X05 addendum](#x05-addendum-2026-12-17-qualifier-plan-inputs).
  `designated_probe` funds only the storage probe, never `Plan.charge`.
  `attempt`, `claim` and `challenge` are minted fresh on each call.

**P1, store and storage custody (private helper channel, no actor socket).**
`InstalledTestRuntime::open` (`service/linux_test_installed/runtime.rs:416`)
opens the store once through `VmController::open_with_pre_recovery`.

- The pre-route `StartupReconciler` uses the ledger to settle unregistered
  pending Starts under ADR 0096
  (`service/linux_test_installed/runtime/recovery.rs:40`). It latches
  unresolved actor obligations for `start_background` after P3. Prior-boot
  **storage** disposal runs separately during P1 custody bootstrap.
- `installed_ensure_enrollment` runs next.
- The extended `bind_store` (`service/linux_test_installed/runtime.rs:470`;
  trait default at `service/linux_test_installed/runtime.rs:289`) binds the
  golden catalog as today. It then calls
  `custody.bind_store(controller.share_native_store())`, which starts the
  custody thread described above. That thread builds `PinnedEnrollment`,
  `Enrollment` and `KernelVolume` from the B3 pins and the held `state`,
  `backing` and `loop_device` descriptors. It binds the store-backed
  `SupervisorJournal`, `ProbeCustody` and `CleanupLedger` (Step 3c-3)
  before any prior-boot storage recovery. It runs the P1 bootstrap sequence
  above, including recovery-only activation when needed, and records the
  stable identity only from the normal bootstrap writer.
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
exact pinned M1 cgroup leaf and authenticated post-exec actor launch ID, then
publish `owner-enrollment.v1` and send provisional `Enrolled`. TEST publication
also requires the actor's issuer-ready acknowledgment and service P3.
[Amended by ADR 0101](0101-limited-root-service-handshake.md#ordering-service-readiness-and-test-admission).
The service sets the actor slot, then creates
`GrantRegistry::new(session.epoch())` and the heartbeat. The runtime takes its
grant registry and the clock-failure hook
(`service/linux_test_installed/runtime.rs:454-461`) only after `bind_route`
returns. [Amended by ADR 0101](0101-limited-root-service-handshake.md).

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
stays unchanged. The only caller of `attest_accepted` is `ServiceLedger::attested`. [Amended by ADR 0101](0101-limited-root-service-handshake.md).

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
  `publish_enrollment` wrote. [Amended by ADR 0101](0101-limited-root-service-handshake.md).
- `enrolled()`: the installation and principal sent in `Enrolled`.

No `ScopeIdentity`, field value or path crosses the call.

**Construction rule.** `InstalledOwnerScope` is built only from:

- (a) the service's own immutable `owner-enrollment.v1`;
- (b) a live kernel `SO_PEERCRED` check on the accepted actor socket. [Amended by ADR 0101](0101-limited-root-service-handshake.md).

The caller supplies no trust. `ServiceScopeProbe`'s `ScopeWitness` methods work
as follows.

`enrollment()` re-reads `owner-enrollment.v1` through `installed_root()`. The
file must be a regular, single-link, mode-0400 file of exactly 364 bytes,
owned by the service UID, and opened with `O_NOFOLLOW`. [Amended by ADR 0101 (record mode and ACL)](0101-limited-root-service-handshake.md#a-enrollment-publication-and-b2). Its bytes must equal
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

The witness authenticates the record's `writer_epoch` as part of the scope.
Its sole caller, `ServiceLedger::attested`, compares that value to the stable
P1 custody identity under Decision 2 before exposing a ledger. The probe
takes only the accepted session.

The service-side witness proves less than the actor side:

- It proves that the service's own record is intact.
- It proves that the record matches live kernel facts about the accepted peer
  and the service itself.
- It does not prove that the workload policy is in force on any child. That
  remains the actor-side `OwnerChildProof` and `ChildWitness` path under
  ADR 0099.

`observe_invocations()` samples the live processes:

- **Actor.** Require socket credentials matching the recorded actor pid and owner.
  Match the original accept-time pidfd to the live B1 spawn pidfd. Use authenticated
  post-exec registration and live role observations for start ticks, the four UID/GID
  slots, actor launch ID, exact leaf and held image. Recheck the original handles and
  compare the role ID and image to the record. The manager invocation names the service.
  [Amended by ADR 0101](0101-limited-root-service-handshake.md#private-stage-and-verified-actor-role).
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
between the two samples is `Refusal::Binding`. [Amended by ADR 0101](0101-limited-root-service-handshake.md).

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
- The masker is a dedicated Rust comment and literal scanner. It does not
  reuse the `_LEXEME` regex in `tools/ci/test_guest_ps_quarantine.py:31-38`.
  The census needs Rust token boundaries to distinguish a call in executable
  code from identical text inside a comment or literal.
- The masker follows the scanning loop of `rust_tokens` in
  `tools/ci/check-tracked-rustfmt.py:251-294`, with `RUST_TOKEN` and
  `BLOCK_DELIMITER` at `:32-40`. It blanks text instead of emitting tokens:
  - Block comments, including doc block comments, nest. Each `/*` adds one
    level and each `*/` removes one. The comment ends only at depth zero.
  - Raw strings take the prefixes `r`, `br` and `cr` with any number of `#`.
    A raw string ends only at `"` followed by the same number of `#`, and
    backslashes inside it are literal.
  - Quoted strings take the prefixes none, `b` and `c`, and honor backslash
    escapes.
  - Char and byte literals are blanked. Lifetimes and raw identifiers
    (`r#name`) stay code.
- The masker fails closed: the census fails instead of scanning a file that
  contains an unterminated block comment, quoted string or raw string, a
  string prefix outside that set, or text the scanner cannot classify.
  `RUST_TOKEN` alone would read an unclosed `"` as punctuation, so the
  masker adds that refusal. A real `attest(` call is therefore either visible
  as code or the census fails.
- The census keeps its own copy of the scanner rather than importing
  `check-tracked-rustfmt.py` or a test module.
- Unit tests prove that `attest(` inside a line comment, a doc comment, a
  nested block comment, a string, a raw string, a `c` string and a `cr` raw
  string produces no hit. In each fixture below, the census must find exactly
  one call, `attest(x);` on line 2. Each unterminated or unsupported form
  must fail the census.

  ```rust
  /* a /* b */ " */
  attest(x);
  let _ = "";
  ```

  ```rust
  let _ = cr"a\";
  attest(x);
  let _ = "";
  ```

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
Codex `gpt-6.2-astra` high review at normal speed. The same double-review
gate applies to Step 3c-1's helper and IPC code, a new authority surface.
For each step the standard R1 uses Codex `gpt-6.2-sol` high. Both reviewers
work independently in separate threads from each other and the builder.

## Decision 4 (B3): stage pins, `GrantFacts` persistence and the Step 3d wire contract

### Private-stage pins (Step 3c-1)

The stage `VERSION` (`service/native/linux_test_selection/stage.rs:53`) rises
from 1 to 2 for the host, release and preparation records together. A
version-1 set refuses, and the installer stages again. M1 subsequently requires all
three records at version 3, with the shared unit, exact actor leaf and launch assets.
The installer must restage a v2 set. [Amended by ADR 0101](0101-limited-root-service-handshake.md#private-stage-and-verified-actor-role).
All new objects use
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
  enrolled read-only view. Join this pinned directory and the writer mount
  as specified in Decision 1 and require `separate_view`.
- `designated_probe: { scope: ClaimScope, claim_bytes: u64, charge_bytes: u64,
  over_budget_bytes: u64 }`.
  - `ProbePlan.designated = scope.id`, `limits` comes from `storage`, and
    `owner = identities.owner_uid`.
  - `prior_epoch` is read from `linux_test_writer_v1`, never staged.
  - `claim: Allocation` comes from this run's private reservation below.
    Use that same tuple through readback, planning and reacquisition.
  - `charge_bytes == storage.probe_bytes`. It is a multiple of 4096 and at
    most `MAX_PROBE_BYTES`.
  - The scope gid differs from both the owner gid and the VM claim gid.
- `metadata_margin_bytes: u64`. It is at least 64 MiB and is the staged term
  of the Option B margin.
- `trim: { mount_unit: component, unit_sha256: Hex<32> }`.

**LH-03 admission (2026-12-11 amendment).** The two stores commit separately:

1. The serialized qualify job spends the preparation in the release DB before
   either producer. Only its confirmed commit yields a service-private,
   single-run capability bound to the authenticated stage and pins, preparation
   transaction ID, live invocation and boot, selection incarnation and both
   deadlines. Neither the ID, stage nor a spent-row readback confers it. A
   lost spend acknowledgment leaves any committed spend final. A fresh run
   needs a fresh preparation. An LH-02 failure incurs no VM charge.
2. After LH-02 succeeds and before probe acquire, custody takes session and
   admission exclusion before any store lock. Refuse before charging if the
   staged scope cannot meet this run's baseline, including an existing scope
   ID or a conflicting GID or anchor in the same journal. Preserve
   historical scope and receipt evidence. Recheck the capability and local
   witnesses through commit. An active release, owed inverse, closed fence,
   competing reservation, held allocation or blocking guest attempt refuses.
   Apply ordinary sealed-golden, accounting, capacity and owner-reserve checks
   to the staged scope, fixed claim bytes and bounded object count. In one
   immediate VmStore transaction commit the V24 mapping and its backing
   Clone rows. It creates zero scope rows and zero allocation rows and leaves the
   bootstrap grant unbound. The private charge counts toward ordinary capacity.
   Never wait for VmStore with the release DB locked or call a helper or
   observer inside a store transaction.

Only the same still-authorized live job may resolve a lost VM commit
acknowledgment by reading its one exact tuple. Extra rows or conflicting
pins refuse. Only that job, after observing both producers and rechecking
current witnesses, may publish the LH receipt pair. Resolve a lost final
reply from the release DB publication record.

Private manager enrollment binds each allowed (role, scope) to the unit,
executable identity, owner IDs, scope GID and held anchor or quota-view
identity. At launch the manager binds the actual invocation and process
identity to that enrollment. Resolve only the assignment selected by
custody. Neither the stage nor an actor request can nominate a live peer by
PID alone or supply a helper endpoint.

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
  Clarified on 2026-12-24 for the smaller first session (ADR 0093): the network
  namespace is measured and pinned through this host record; this build does not join it.

The distribution receipt is already pinned (`HostRecord.distribution`: the
exact length and SHA-256 of `linux-test-distribution.json`) and does not
change. `GuestMedia` (`vm/linux_test_admission/native/birth.rs:106`) has no
kernel or initrd role, because guests boot through UEFI, so no kernel or
initrd pin is added. The guest firmware is `ovmf_code`. SeaBIOS stays
qualifier-only. The seed, disk and VARS are per-clone storage objects
(`GuestMediaFiles`), not stage pins.

### `GrantFacts` tables (Step 3c-3)

For the grant table alone, apply `MIGRATE_V23` to the private `VmStore`. Raise
`VM_SCHEMA_VERSION` (`store/vm.rs:82`) from 22 to 23 and add a
`version < 23` arm in `store/vm/connection.rs`. No other SQLite database is
created.

**V24 private reservation mapping (2026-12-11 amendment).** The next migration,
`MIGRATE_V24`, advances the VM schema from 23 to 24 and preserves grants
and existing VM data. Key the durable Qualification purpose and phase by
unique preparation transaction ID. Bind
the verified preparation pins, enrollment journal and designated scope to
one pending VM, template Clone operation, store-assigned activity, exact
unsnapshotted `claim_bytes` charge, inactive non-static generation and two
planned artifacts with fresh, distinct, nonzero disk and VARS keys. The
mapping joins the preparation ID to the operation ID. Each claim-pinned
normal acquire atomically sets the predecessor pin defined in Decision 2,
including the V23 normal grant's `lease` and `generation`. Keep these
values when a later cleanup grant is issued. Initialize the separate start
record to no submission. Its conditional pending and outcome commits follow
Decision 2 for every launch while the reservation is outstanding. From the first commit,
exclude these rows from public create, start, list and replay, generic worker
dispatch, Enroll, outbox, clone publication, expiry, ordinary sweep and
generic recovery. Public installed create still requires an active release.
Retain the private disposition and settlement evidence specified in Decision 2.

`SupervisorJournal` (`vm/linux_storage/native/lease.rs:274-281`) returns two
kinds of value, and the store backs each kind differently:

- **Lease values.** The grant table persists `LeasePin` and `GrantFacts`,
  including the complete assigned scope. The `Grant.quota` transport is
  ephemeral (`vm/linux_storage/native/lease.rs:259-269`).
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
    -- Assignment.scope is an immutable snapshot, including before the first claim.
    scope_id BLOB NOT NULL CHECK (length(scope_id)=16 AND scope_id<>zeroblob(16)),
    scope_gid INTEGER NOT NULL CHECK (scope_gid BETWEEN 1 AND 4294967294 AND scope_gid<>pin_primary_gid),
    scope_anchor BLOB NOT NULL CHECK (length(scope_anchor)=16 AND scope_anchor<>zeroblob(16)),
    scope_baseline_objects INTEGER NOT NULL CHECK (scope_baseline_objects>0),
    scope_baseline_bytes INTEGER NOT NULL CHECK (scope_baseline_bytes>=0),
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

**Transaction passing (Step 3c-3).** `VmStore` has one connection mutex.
`transact`, `read_only` and the commit guard of `transact_guarded` run
while it is held (`store/vm/connection.rs:338-379`). Only the service-side
journal and its SQL callers take `StorageTx<'c>(Option<&'c Connection>)`.
Use `StorageTx::within(db)` inside a store closure to see its uncommitted
rows. Use `StorageTx::open()` outside to open a short service transaction.
Neither path opens a second connection.

| Interface | Process | Transaction and effect boundary |
|---|---|---|
| Store-backed `SupervisorJournal` (`vm/linux_storage/native/lease.rs:274-281`) | `arxd` | `grant`, `current`, `bind`, `released`, `disposal_intent` and `prior_boot` take `StorageTx` and read or write SQL on that connection. Return owned pin, facts and readbacks. Quota transport is provisioned separately. |
| Service-side `StorageWriter`, reservation, preparation and settlement orchestration | `arxd` | In a store closure pass `within(db)` only to the journal/SQL checks. Materialize typed authorization from the committed state. Dispatch the authorized effect after the closure returns. Revalidate and conditionally commit with the same session exclusion. |
| `InstalledWriterIssuer`, `InstalledWriterLease`, `NativeAuthority`, `NativeFence` and native storage, preparation and boot effects | writer helper | No method receives a `StorageTx`, connection or store handle. `owner_authority.rs` and its local lease adapter check the operation-bound evidence from Decision 2, held descriptors and live credentials. `observer()` uses the helper's ARXQ client. Missing, expired or mismatched evidence refuses without a journal callback. |

Acquire session exclusion before the store mutex. Split base call sites that
mix the two processes, including `reserve_in`
(`vm/linux_storage/clone.rs:368-378`) and `dispose`
(`vm/linux_storage/writer.rs:686-748`). No store closure or commit guard
dispatches or waits for helper IPC, quota setup or observer reads. Its final
check uses only the borrowed connection and locally held evidence, with the
guard held through commit. The helper consumes its authorization once and
retains the native exclusion through service completion or fencing. A stale
or uncertain outcome leaves the charge held. No unsafe or thread-local
connection is needed.

**Lease values: sources and writers.**

- `LeasePin.lease` and `LeasePin.generation` come from `lease` and
  `generation`.
- `Assignment.enrollment` comes from the `pin_*`, `ws_*`, `outer_*`,
  `journal`, `metadata_profile`, `ext4_uuid` and `ws_incarnation` columns, one
  per `EnrollmentPin` field
  (`vm/linux_storage/native/owner_authority/contract.rs:31`).
- Rebuild `Assignment.scope` directly from the grant's `scope_id`,
  `scope_gid`, `scope_anchor`, `scope_baseline_objects` and
  `scope_baseline_bytes`. The lease primary key distinguishes successive
  grants for the same (journal, scope ID). An admission grant records the
  authenticated staged scope before any claim exists. It never inserts an
  allocation or a row in `linux_test_scope_v1`. At reservation the normal
  allocation path writes the scope row and checks its journal and all five
  fields against the grant. A bound or recovered **held** allocation must
  have that matching row. Historical grant readback requires only the lease.
- `Assignment.allocation` comes from `alloc_*`. All NULL means `None`.
- `Assignment.limits` comes from `limit_objects` and `limit_bytes`.
- `GrantFacts` (`vm/linux_storage/native/lease.rs:39-53`) is
  `unlinked_bytes`, `reserved_bytes`, `live_inodes`, `peak =
  ClaimAllocation { live_objects: peak_live_objects, charged_bytes:
  peak_charged_bytes }`, `legacy_mounts = [legacy_mount_workspace,
  legacy_mount_outer]` and `backing`.

Each lease value has one writer:

- **`grant(expected)`.** The base call chain is
  `StorageWriter::acquire` → `WriterCustody::acquire` →
  `InstalledOwnerAuthority::lock` → `SupervisorIssuer::hold` →
  `grant` (`vm/linux_storage/writer.rs:250`,
  `vm/linux_storage/native/effects.rs:116-122`,
  `vm/linux_storage/native/owner_authority.rs:196-198`,
  `vm/linux_storage/native/lease.rs:293-294`). On the split path the custody
  thread owns the journal end of this chain. Before taking the write lock
  it mints a fresh nonzero random lease ID and prepares the candidate
  generation and observer channel. Obtain the required read-only enrollment
  measurements and observer checks outside the transaction.
  In one immediate transaction, `grant`:
  1. checks `expected` against the stage pins and fresh measurements;
  2. requires the prepared pin to match the selected assignment and lease;
  3. requires the candidate generation to equal one more than the current
     journal maximum (1 for an empty journal);
  4. inserts the row, with `alloc_*` copied from `expected.allocation` and
     `bound_writer_epoch` NULL.
- **`bind(lease, epoch, allocation)`.** On the base,
  `OwnerWriterFence::bind_reservation` calls `HeldGrant::bind`
  (`vm/linux_storage/native/owner_authority.rs:370`,
  `vm/linux_storage/native/lease.rs:383-411`). On the installed path the
  service binds the grant row atomically with the allocation in create Tx 1.
  The concrete allocation is available to the helper and observer only after
  commit. ARXQ provisioning and helper-local bind then run outside the mutex. The SQL:
  1. requires `epoch.binding = pin_binding`, and requires `(epoch.binding,
     epoch.number)` to equal `linux_test_writer_v1(binding, epoch)`;
  2. runs `UPDATE … SET alloc_* = allocation, bound_writer_epoch =
     epoch.number WHERE lease = ?1 AND alloc_operation IS NULL`, which must
     change exactly one row. `lease` and `generation` stay unchanged, as
     `HeldGrant::bind` requires.
- **`current(lease)`** is a pure readback. Normal dispatch requires the grant
  binding and journal to match the active writer row and epoch. Before normal
  bootstrap, recovery instead verifies the exact unchanged predecessor row,
  the fresh current-boot lease pin and the held allocation in the same
  journal. The new enrollment binding can differ across boots. P1 restricts
  each recovery authorization to the committed flat removal intent, the
  evidenced sync-only branch, or the fenced preparation checkpoint.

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
     r)`. The closed attempt is a `linux_test_guest_attempt_v1` row with
     `operation_id = r.operation`, `boot_id = r.boot` and phase 12 `Closed`,
     13 `SettledReleased` or 14 `SettledDirty`. Its decoded record must have
     `run_meta = (op, r.epoch, r.activity, r.worker, r.transport)` and a
     closure.

     The two column equalities are exact, because reservation already
     requires `run_epoch.request.operation = query.subject.operation`, which
     is stored as `operation_id`, and `run_epoch.request.boot =
     query.boot.boot_id`, which is stored as `boot_id`
     (`vm/linux_test_admission/native.rs:187-188`;
     `vm/linux_test_admission/native/ledger.rs:263-274`).

     All three phases carry the closure:
     - `MarkClosed` sets it on entering phase 12
       (`vm/linux_test_admission/native/ledger.rs:451-455`).
     - Phases 13 and 14 are reachable only from `Closed` with
       `closure.is_some()` (`settle_runtime`,
       `vm/linux_test_admission/native/ledger.rs:463-481`).
     - Phase 14 is how cold recovery ends
       (`vm/linux_test_admission/native/recovery.rs:216-255`), and how
       `abort()` can end (`vm/linux_test_admission.rs:1627-1631`).

     Phase 15 `Quarantined` and every phase before 12 refuse.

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
      reaches `record_release`, for two reasons. `pin_disposal_release`
      records a release only when `owner.boot` is set
      (`store/vm/linux_test/settlement.rs:239-243`). A run row, and so a
      boot, exists only once the allocation is `'prepared'`
      (`store/vm/linux_test/boots.rs:96`), and a prepared allocation's
      disposal owner is `Expiry`, never `Staging`
      (`store/vm/linux_test/settlement.rs:154-158`).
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
refuses. That fails only the current writer session, and a later retry gets a
fresh session (see "Invalidation and retry"). A live worker is never reported
as reaped.

For removal of a present **flat** object, `disposal_intent(lease)` is built from three facts:

- **`owner`** is `disposal_owner(db, op, scope)`. It must be `Staging` with
  `boot = None`, and its activity must equal
  `linux_test_allocation_v1.flat_cleanup_owner`. Its writer is
  `pin_flat_disposal` (`store/vm/linux_test/settlement.rs:203-226`), in the
  first `dispose` transaction (`vm/linux_storage/writer.rs:686-703`).
- **`object`** is `ObjectIdentity(a.identity)` for the allocation row with
  `dispose_intent = 1`. Its writer is the second `dispose` transaction
  (`vm/linux_storage/writer.rs:717-731`), which sets `dispose_intent = 1` only
  after the live leaf identity equals the stored `identity`.
- At the base, `guard.remove` → `verify_disposal` runs inside the third
  transaction (`vm/linux_storage/writer.rs:744-748`). For the helper path,
  custody verifies the committed intent, release owner and exact object
  in that transaction, then releases the mutex before dispatching removal
  and parent sync. With the session still fenced, obtain fresh absence and
  independent quota evidence outside the mutex. Recheck the same intent,
  owner, object, lease and epoch in the settlement transaction. Only confirmed
  absence and zero residual charge allow settlement. A lost reply retains
  the charge until reconciliation verifies the durable outcome.

Any required NULL or mismatch refuses flat removal. P1 sync-only recovery
creates no removal intent. For an absent `active` leaf it verifies the
existing intent, as specified in Decision 2. Clone cleanup uses preparation
checkpoints.

`prior_boot(lease)` reads `SELECT boot_id, journal FROM linux_test_writer_v1
WHERE singleton = 1 AND journal = ?journal AND boot_id <> ?pin_boot`:

- `boot` is `boot_id` and `journal` is `journal`.
- `ext4_uuid` is the lease's `ext4_uuid`, after the custody thread re-reads
  the held workspace's ext4 UUID and finds it equal.
- **Writer:** the existing `StorageWriter::acquire` upsert
  (`vm/linux_storage/writer.rs:266-285`) records each kernel boot's
  `boot_id`.
- The base readers are `acquire` before its upsert
  (`vm/linux_storage/writer.rs:256-265`) and
  `StorageWriter::recover_previous_boot` (`vm/linux_storage/writer.rs:203-238`).
  On the installed path both branches of P1 recovery recheck the predecessor
  tuple until the canonical receipt commits.

The honesty boundary: a different kernel boot ID shows that every process of
the earlier boot has exited, including its workers and any helper that held
write references. That is the only thing `PriorBoot` attests, and no further
record is invented.

**Production paths.** The base native writer reaches `released`,
`disposal_intent` and `prior_boot` via the local lease and native fence
(`vm/linux_storage/native/lease.rs:413-429`,
`vm/linux_storage/native/owner_authority.rs:457-499`). In the installed
composition the service computes these readbacks on the journal side of the
signature map. The helper checks the typed result against its own lease
and object inside the applicable native fence. The service remains the
only writer of grant, release, disposal and settlement rows.

Step 3c-3 adds `linux_test_grant_v1`, `grant`/`bind`/`current` and these
read-only queries under the transaction rule above. Its tests cover:

- every readback branch, including both refusals;
- an empty-store P1 bootstrap with an unbound grant, followed by LH-03's
  own gated grant for `Some(plan.claim)`. Verify lossless reopen of both
  grants. Run `admissible` through the production native writer fence.
  Require that the exact claim passes `check_scope`, usage above baseline is zero,
  the leaf is absent and the in-budget headroom check passes. Both the
  over-budget headroom check and the oversized `writer.plan` must refuse.
  Assert zero rows in both `linux_test_scope_v1` and
  `linux_test_allocation_v1` after probe acquisition and again after those
  refusals (`vm/linux_storage/native/qualification.rs:249-271`);
- the ordering cases where `verify_release_owner` precedes `record_release`.

**ARXQ setup and installed create.** Each pin gets a fresh unnamed
`UnixDatagram::pair()` and 32-byte ARXQ MAC key. Over separate private setup
endpoints, authenticate the writer and observer for their enrolled roles,
invocations, scope and anchor or quota view (P1 peer checks). Deliver the
exact pin, one socket fd and the ephemeral key to each. The helper gets the
client, the observer serves `QuotaEndpoint::open` on its held read-only view
(`vm/linux_storage/native/installed.rs:264`). Close custody's duplicates.
Refuse a wrong role, pin, fd count or acknowledgment. No endpoint, key or
round-trip enters a store transaction.

For the **unbound bootstrap or VM admission grant**, custody already knows
the staged scope and `allocation = None`. It may prepare the pair and obtain
both acknowledgments outside the lock before committing the grant. Discard
the candidate on rollback. On the probe's own acquire, provision a fresh pair for the
claim-pinned lease under Decision 2. This grant starts with its allocation
set and needs no later `bind` update. Neither grant creates a scope row.

For **installed create**, keep the session gate across these two guarded
state transitions and the intervening work. The bound allocation does not
exist before the first transaction.

1. **Tx 1 — reserve `preparing`.** Under the `VmStore` mutex apply the
   existing replay, release, capacity and fresh-admission checks. On a fresh
   create, record the operation/activity and allocate the generation and the
   distinct disk and VARS keys in this transaction. Build the exact
   `StorageAllocation` (VM, operation, generation, activity ID and both keys)
   from those results (`vm/controller/installed_linux.rs:1243-1257`).
   Validate the active writer binding/epoch, lease and scope. Bind the grant's
   `alloc_*` and `bound_writer_epoch` and write the allocation, scope,
   initial preparation row and existing create records atomically.
   `bind_storage_allocation` writes `state = 'preparing'` with
   `held_generation = generation` (`store/vm/installed_linux.rs:1246-1313`).
   Use only local evidence under the mutex and hold the release guard through
   commit. A refusal rolls back all of Tx 1. An exact replay returns the
   existing operation without a second reservation or staging dispatch.
2. **Unlocked bind and staging.** After Tx 1 commits and releases the
   mutex, build the allocation-specific pin from the committed tuple, same
   lease ID and generation. Deliver the new ARXQ pair for that exact pin
   and require matching readiness acknowledgments from **both** the helper
   and observer. Run helper-local `bind_reservation` for the committed
   old-to-new pin and epoch, switch to the bound client, retire the
   admission pair and accept only the bound observer. Stage that allocation
   under the helper fence. Preserve the existing durable member checkpoints
   as staging progresses. Custody records each checkpoint in a short SQL-only
   transaction between effects. No helper or observer call holds the mutex.
3. **Tx 2 — publish `prepared`.** With the mutex reacquired, recheck the same
   active writer epoch, bound lease, allocation, generation, keys, scope and
   release authorization. Require the charged `preparing` row, unchanged
   checkpoints, matching sealed preparation evidence and no recovery in
   progress. Write the final member custody, advance `preparing` to
   `prepared` and publish the clone origin and outbox transition atomically
   under the release guard through commit
   (`vm/controller/installed_linux.rs:554-588`,
   `store/vm/installed_linux.rs:1368-1405`). Tx 2 performs no IPC.

A setup, acknowledgment, bind or staging failure after Tx 1, or a failed
Tx 2 recheck, leaves the `preparing` charge and exact allocation held for
checkpointed preparation recovery. Fence the session and preserve any
confirmed member evidence. On lost commit confirmation, read the durable
publication result before recovery. Never stage again or mint another
allocation on the strength of a timeout.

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
It also keeps `MAX_BODY = 4096` and `MAX_PENDING = 8`. `Produce` and `Media`
frames always carry `writer_generation = 1` and `expected_revision = 1`, like
every existing actor frame (`vm/linux_installed/guest.rs:159-160`,
`vm/linux_installed/journal.rs:86-87`). Neither header field is a concurrency
guard. Writer exclusivity is enforced on the service side by `check_epoch` and
`verify_current_authority`, and record freshness by the service ledger's own
revision checks on the attempt record
(`vm/linux_test_admission/native/ledger.rs:294, 325`). A `Produce` frame sent
before reserve or after `AttemptTransition::LeafConfigured` therefore carries
the same header values as any other. The service refuses a request whose `writer_generation` or
`expected_revision` is not 1, or whose deadline has passed. A value that does
not fit in one body refuses. There is no continuation verb.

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
| 3c-1 | Stage v2 pins, `StageCustodyPins`, `HostStorageProducers` and `InstalledStorageCustody`. Retire `StorageProducers`. Exercise descriptor-only P0 on the owner-0700 workspace (missing 3e producers → `AllocatorUnavailable`), P1 probe → VM, same-boot held-VM restart, all prior-boot recovery fixtures below, same-scope reuse, stable identities, placeholder actor and P2 `bind_route` ordering. Refuse wrong peer/anchor/GID and stale frames. Test `acquire_gated` (including phase 15), confirmed FD drainage and charge retention on lost replies. Exercise a guarded commit concurrently with helper work and verify no store re-entry. Requires independent Sol R1 **and separate Astra security review** of the helper/IPC surface. |
| 3c-2 | The `pub(crate)` `ActorSession` re-export and its accessors. `attest_accepted` and `vm/linux_test_admission/owner_custody/service.rs`. `ServiceLedger::attested`, `ServiceLedger::with_grants` and `WriterGrantCell` in P3. `custody.qualifier()`. The new probes and census. Reject a missing or mismatched P1 epoch before ledger construction. Needs R1 plus a security review. |
| 3c-3 | `MIGRATE_V23`: `linux_test_grant_v1`. `StorageTx` and the signature map. Store-backed `SupervisorJournal` (lease rows plus read-only `released`, `disposal_intent` and `prior_boot` over existing rows), `ProbeCustody` and `CleanupLedger` on the custody thread. `custody.settlement()` over `sweep::sweep`. Test unbound bootstrap → claim-pinned LH-03 acquisition, native `admissible` readback and both over-budget refusals with empty scope and allocation tables, every readback branch, Tx 1 rollback, post-reservation bind/ack failure and guarded Tx 2 refusal retaining the preparation charge. |
| 3c-3 (LH-03 reservation) | Apply V24 after V23. Run the normal-entry, crash, isolation and scope-reuse checks below. |
| 3d | `Produce`/`Media` verbs, `MAX_FDS = 6`, actor proxies replacing `NoMedia` and `UnavailableGuestProducers`, the service producer server. |
| 3e | Wire `StockAllocatorIssuer`, `StockGroupQuota`, `StockTrimPolicy`, the confined serving observer and `unix_ffi_storage` calls (`btrfs_exclusive_operation`, `quota_state`, `read_group_quota_limits`). Through production entry points, accept both pinned mount views and ordinary non-timer services. Refuse a third alias, wrong peer/group/capability field, changed thread roster, active trim, opaque targets of enabled, disabled-but-started or pending transient timers, and failed queries. A bind-mounted `exclusive_operation` leaf on another sysfs mount that reads `none` must yield `Balance::Unknown`. |

Step 3c-3 also requires these checks for the 2026-12-11 amendment:

- **Normal entry.** Qualify through the authenticated installed entry with no
  active release or seeded VM rows. Assert one reservation and charge, zero
  scope/allocation rows through both over-budget refusals, same-claim
  reacquisition after the first plan, restored usage baseline, successful
  Staging cleanup activity, canonical disposal receipt and both LH receipts.
- **Crash cuts.** Interrupt immediately before and after the release spend,
  VM reservation commit, first plan commit, helper dispatch, canonical receipt
  commit and final publication. Exercise lost acknowledgments and a real
  store close/open on fresh and migrated stores. Verify the spent-only,
  never-materialized, flat cleanup and terminal replay outcomes above,
  including missing compatible custody. Each charge is discharged at most
  once. Reopen neither repeats qualification nor supplies missing receipts.
- **Terminal write interrupted.** Fill the audit window with cleanup-linked
  activities before settling. Interrupt after the receipt and cleanup success
  commit but before the private terminal write. Run audit pruning and trigger
  operation pruning past the retry window, then reopen. Verify the receipt
  still joins to its operation and scope, the successful activity survives,
  and the exact terminal record commits without another effect or discharge.
- **P1 cleanup on reopen.** Reopen at every cut in the same-boot crash table.
  For each physical alternative exercise the real installed helper wire gate
  and assert the exact sequence of verbs. Pre-plan cancellation and terminal
  replay dispatch zero storage effects. Include the cuts after anonymous stage,
  after durable identification but before publication intent, on both sides of
  the link and during partial write. At turnover reopen after B's attested
  launch outcome commits but before E+1 commits (require A/E), after the
  epoch commit before bind (require B/E+1
  with B alive and separately with B gone), and after bind with its reply
  lost (require B/E+1). Interrupt cleanup itself and require a fresh sweep
  covering the interrupted cleanup helper with the same normal-writer tuple.
  Interrupt owner designation, owner pinning, inspection, intent commit,
  unlink, parent fsync and terminal confirmation. For both `linking` and `active` with intent,
  exercise the still-present and already-unlinked branches. Confirm the
  latter only syncs the parent. Require fresh absence and independent zero
  usage before settlement and exactly one discharge across repeated reopen.
- **Start submission across reopen.** Exercise every row of the start and unit
  sweep table for normal and interrupted cleanup launches. Interrupt before
  the pending commit (zero sends), after it but before send, and on each side
  of the outcome commit. A matching durable pre-spawn refusal permits a new
  attempt. A wrong challenge or helper, a stale reply or a replay does not.
  Pause the child after exec before submission and kill its responder. Assert
  lock refusal even with no job, PID or cgroup. Resume it with B's bootstrap
  listener gone and exercise the real worker failure. With no recorded
  `Launch`, require the pending row and owner recovery even if the submitter
  exited zero and B is now failed with no cgroup.
- **Sent but unanswered.** Lose both issuer and submitter after send. On a
  real store close/open supply an initially empty job readback, then a queued
  or running job that completes or is cancelled. Repeat with nonzero exit,
  timeout and lost success. Require zero proofs, activations, resubmissions
  and effects throughout this boot. A service restart retains the charge.
  Exercise a changed host boot through bootstrap step 2 and require its flat
  proof, reconciliation and exactly one discharge.
- **Resolved start, unit drainage.** With a recorded successful launch, cover
  queued, running and completed jobs, and reject missing or duplicate `Job`.
  Exercise active, failed and inactive units with and without a cgroup, a
  stray PID, a disappearing cgroup and a transitional readback. Commit the
  authenticated V24 start outcome, then make the writer exit nonzero and let
  its cgroup be pruned. Under the manifest lock, issue the enrolled `stop`.
  Return `ActiveState=failed`, `MainPID=0`, empty `ControlGroup=`, explicitly
  empty `Job=` and `Restart=no` together on the fresh `show`. Require cleanup
  on this boot once every unit passes, the resource peer confirms drainage,
  and custody verifies the proof and cleanup-lease binding. Repeat with the
  failed writer's cgroup still present at sweep entry and require proof that
  the held cgroup emptied or was removed before the same readback. Vary one
  final field at a time: a non-empty Job, nonzero MainPID, non-empty ControlGroup,
  Restart other than `no`, another ActiveState, or a missing or duplicate
  required field must each keep cleanup closed. On persistent refusal verify
  the owner route, intact charge and zero same-boot storage effects.
- **P1 refusals and reopening.** Test every refusal in the table, including
  absent `active` without intent. A missing V24 writer pin, a bare fence
  flag or an incomplete resource reconciliation must refuse activation before
  any cleanup dispatch. At the wire gate an ordinary same-boot
  activation, substituted claim or missing held claim refuses the sync with
  zero effects. Also reopen after first plan on a different boot and require
  the prior-boot proof. Withhold a compatible authenticated stage, then supply
  it. Assert TEST stays closed during refusal, cleanup and any incomplete
  terminal write. With all other gates satisfied, normal grant publication
  and TEST admission proceed only after durable terminal disposition and
  retirement of any drained cleanup lease. Count zero producer calls and
  zero newly supplied LH receipts throughout restart.
- **Ordinary verbs under a cleanup lease.** Activate a valid claim-pinned
  same-boot cleanup lease through the installed manager. Send otherwise valid
  `StageFlat`, `PublishFlat`, `WriteFlat` and each preparation verb through
  the real helper wire gate. Require refusal of each request with zero
  filesystem effects, zero settlements and no normal grant publication.
- **Stale cleanup authority.** Keep the held allocation and eligible crash
  row and committed writer fixed. At activation, substitute the lease ID of
  a second V23 grant for the same claim in the stored pin, leaving its pinned
  generation fixed. Separately, on the authenticated manager channel, return
  a valid reply for the current launch challenge, service and cleanup helper
  invocations. Change only the fenced predecessor invocation. The durable pin
  comparison must reject it. Both cases refuse before cleanup activation or dispatch.
  At dispatch, try a superseded lease, an expired lease, a wrong
  writer or cleanup epoch, and a request from the fenced predecessor. Holding
  both epochs fixed, substitute only the predecessor invocation (A for B in
  the same service lifetime, then the V23 service invocation), or replay an
  earlier launch's proof. The real helper wire gate must refuse each case
  with zero filesystem effects. Repeat each case at confirmation after a
  valid dispatch. Refuse settlement, retain the charge and keep TEST closed.
- **Admission authority.** Try to reserve with only a transaction ID, stage
  contents or a spent-nonce readback. With a genuine capability, vary the
  stage pins, preparation pins, invocation, boot and selection incarnation
  one at a time, then expire each deadline independently. Each case refuses
  with zero VM reservations and zero charge. Fail LH-02 after a confirmed
  spend and assert the preparation stays spent with zero VM reservations or charge.
- **Admission lock order.** While the new reservation path waits for VmStore,
  acquire the release DB lock independently. Verify every helper and observer
  call on that path runs outside a store transaction.
- **Isolation.** Exercise duplicates and collisions, wrong scope or keys,
  concurrent revocation or activation, and timeout with a delayed worker.
  Check every excluded consumer in the V24 clause, including generic
  recovery on reopen, against the private rows. Ambiguity retains the charge.
- **Scope reuse.** After successful cleanup, try a fresh preparation on the
  historical scope. Also try two fresh scope IDs in the same journal, one
  reusing only the historical GID and one reusing only the historical anchor.
  Each refuses before VM admission. Assert no new reservation or charge and
  verify the original scope, disposition and receipt still match.

Step 3c-1 requires prior-boot fixtures through P1 before normal bootstrap:

| Held row at restart | Required evidence |
|---|---|
| Flat `linking` or `active`, matching object present | Observe the exact object and independent charge, commit its removal intent, then remove and sync. Confirm the settlement receipt precedes the new writer epoch. |
| Flat `pending`, identity NULL, `dispose_intent = 0` and zero residual charge | Observe `ENOENT`, dispatch only parent-directory fsync, and settle after its matching confirmation and a fresh zero-usage check. Assert no unlink or create. A sync failure or a foreign leaf retains the charge. |
| Clone `preparing` and clone `prepared` (separate cases) | Start with recorded members and an eligible release owner for each state. Exercise `claim_released`, checkpointed cleanup and durable settlement. Interrupt one cleanup after its checkpoint, then reconcile survivors and resume. Unknown members must retain the charge. Neither case enters flat disposal. |

Sentinel acceptance requires Path A evidence of the complete live role and
thread roster, exact groups and capabilities, and the enrolled mount and timer
checks. Exercise probe → VM turnover and held-VM restart. Verify each created
file's owning GID and independent per-GID quota deltas on the observer view.

Hosted CI can verify parsing, ordering, refusal mapping, the schema, framing
and fences only. [Amended by ADR 0101 (hosted handshake coverage)](0101-limited-root-service-handshake.md#acceptance). Every Linux ioctl, quota, mount, trim-timer, socket and KVM
path, and the first VM boot, stay **unverified on real hardware** until
Sentinel runs them under the owner's authorization. Risk R1 is resolved by
owner decision R1-B. Sentinel must still confirm the `exclusive_operation`
values and `MIN_EXCLOP_KERNEL` before TEST opens.

## X05 addendum (2026-12-17): qualifier plan inputs

> **Owner decision (2026-12-17).** The owner approved Option A together with A1.
> The addendum adds no daemon privilege, grant, socket or sandbox change. The
> service already holds every input it names.

The superseded wording drew `Plan.charge` from `designated_probe`. That charge is
the storage probe's disk bytes, which the stage bounds to 4096 B–1 MiB.
`Plan::valid` requires `limits.memory + limits.swap <= charge`, and the worker
journals `charge` against the qualifier's memory capacity. The paused qualifier
launches with `-m 256M`, so no `designated_probe` value can fund it.

**Staged `qualifier` record.** `HostRecord` gains a required
`qualifier: { charge_bytes: u64, limits: { pids: u64, memory: u64, swap: u64 } }`
with `deny_unknown_fields`. The stage refuses any record that fails these checks:
`pids` and `memory` are nonzero, `swap` is `0`,
`charge_bytes == memory + swap`, and `charge_bytes` fits `i64`.

**Code-derived budget, exact match (A1).** Storage custody derives the
expected record from the reviewed paused-qualifier argv (`KVM_PAUSED_ARGS`):

- `memory` is the single `-m` value in bytes (256 MiB) plus a fixed
  `QUALIFIER_OVERHEAD_BYTES` of 256 MiB, for 512 MiB. The overhead covers
  QEMU's own process, its loaded closure and the SeaBIOS mapping.
- `swap = 0`, because the qualifier leaf refuses any nonzero swap.
- `pids` is a fixed `QUALIFIER_PIDS = 64`, which covers QEMU's main, vCPU, RCU
  and I/O threads with headroom.
- `charge_bytes = memory + swap`.

`custody.qualifier()` refuses unless every staged field equals the derived
value. TEST then stays closed at P3. Any drift in either the argv or the stage
refuses rather than being reconciled. The service-side supervisor's journal
capacity is the same derived `charge_bytes`, so it admits exactly one charged
attempt at a time.

**Held assets.** At P3, `custody.qualifier()` takes a duplicate of P0's held
`guest.asset_anchor` descriptor, the same one the guest records lane uses.
Without it, the qualifier refuses. `arxd` runs in its own private mount
namespace, so the `STATX_MNT_ID_UNIQUE` of a path it reopens differs from the
stage pin. The qualifier therefore checks two things at hold and on every
`plan()`:

- It reopens `.` beneath the held descriptor and requires the full pin on it:
  mount ID, device and inode.
- It opens the pinned absolute path without following any symlink and
  requires the same device and inode. It does not compare the mount ID.

It opens `guest.leaves.qemu` and `guest.leaves.seabios` beneath the verified
held anchor without following symlinks or crossing a mount. It then requires each to
be a single-link regular file whose size and full SHA-256 match `assets.qemu`
or `assets.seabios`, and whose fs-verity digest matches the pinned
`verity_sha256`. It holds both descriptors for the life of the qualifier.
Each `Asset.file` is the held descriptor's `(st_dev, st_ino)`. Every `plan()`
call rechecks the writer and both anchor checks. It also reopens both leaves
by name beneath the held anchor and requires the held inodes. A substituted
local anchor, a held descriptor without the full pin, or a substituted leaf
refuses.

**Generations.** `runtime_generation = firmware_generation =
worker_generation = HostRecord.enrollment_generation`, which is nonzero. ADR
0095 requires fresh enrollment and pins for an asset upgrade, so every upgrade
moves all three. The actor's `AssetEnrollment` reports the same
`enrollment_generation` for its runtime and firmware generations.

**X06 companion additions (implemented by W7-A2).** These run on the existing
authenticated actor-to-service request lane. They add no socket, grant or
privilege. No database handle, directory descriptor or key crosses the lane.

- A `permit` request: the current-writer exclusivity check. The service
  answers it with `QualifierCustody::writer_permit`, which runs the same check
  as `journal_permit` without the directory. W7-A2 adds `writer_permit` to
  `QualifierCustody` together with its production caller. The service-side
  check is a snapshot. It requires the following:
  - This incarnation's published writer is current and unfenced, and its helper
    and manager are live.
  - The store's `linux_test_writer_v1` row names that writer's journal, boot,
    binding and epoch.

  The snapshot does not by itself exclude a later writer. The writer helper
  enforces its own writer guard (`NativeWriter` and `OwnerWriterFence`) before
  every writer effect. It does not call `StorageWriter::check_live` or
  `Enrollment::check_binding` literally. A failed check there retires the
  published writer, so every later permit refuses. X06 holds that exclusion
  through the protected operation it permits. No new writer-helper message is
  needed.
- **Option B asset response (clarified 2026-12-18; replaces the former
  `Media` role 7 `SeaBios`).** One dedicated atomic qualifier asset response
  on this existing lane carries three read-only descriptors (QEMU, SeaBIOS
  and bootstrap) plus authenticated metadata (`bootstrap_closure`,
  `qemu_closure`, `enrollment_generation` and `distribution`), within
  `3 <= MAX_FDS = 6`, bound to the active service-issued qualifier plan and
  the held stage pins. `Media` role 7 is dropped so SeaBIOS has a single path,
  `GuestCall`, `Media` roles 1 and 4 and `Produce` kind 10 stay untouched, and
  the response refuses with no active plan, a stage-pin mismatch or a
  generation mismatch ([2026-12-18 X06 addendum](#x06-addendum-2026-12-18-installed-qualifier-contracts), contract 0).
- `reconcile_anchors` and `release_anchors`, executed by the service's
  custody authority.

## X06 addendum (2026-12-18): installed qualifier contracts

> **Owner decision (2026-12-18).** The owner approved Option 1: one addendum
> settles the seven X06 (`ActorQualifier`) contracts below and the Option B
> clarification. It is the last batched expansion before the X06 Rust
> implementation PR. These invariants do not change:
>
> - No new daemon privilege, grant or socket.
>   `packaging/linux/50-arxcovo-standard-rights.conf` is unchanged.
> - No database handle, database directory, socket, writer-mount descriptor or
>   key crosses to the actor. `MAX_FDS = 6`.
> - `GuestCall`, `Media` roles 1 and 4, and `Produce` kind 10 are untouched.

Source locations refer to `8e859ba2a`. Rust paths are relative to
`crates/arxd/src`. [ADR 0099](0099-installing-owner-linux-test-custody.md#x06-addendum-2026-12-18)
carries the matching cross-reference. Every path below is **unverified on real
hardware** until Sentinel runs it.

At X06, `QualifierCustody` (`vm/linux_installed/qualifier.rs:438`) has
exactly these methods, each with its production caller:

| Method | Contract |
|---|---|
| `journal_permit(directory)`, `plan()` | Unchanged (Decision 2, X05). `plan()` also records the minted plan as the active plan (contract 0). |
| `writer_permit()` | X05 `permit`, answered under the turnover guard (contract 3). |
| `turnover_guard(expected)` | Contract 3. It is also `CustodyPermit`'s journal `Permit`. |
| `qualifier_assets(attempt)` | Contract 0. It replaces the X05 `held_seabios`. |
| `reconcile_anchors(original, current, plan)`, `release_anchors(original, current, plan)` | Contract 4. |

Nested actor requests made while one `QualifierStep` is served are answered
by a new qualifier step server. It implements `JournalServer`
(`vm/linux_installed.rs:119`), and `RemoteQualifierHost` passes it to
`ActorRpc::call` in place of today's `None` (`qualifier.rs:131`). It runs on
the same service thread as the outer call, under the outer frame's scope and
deadline, exactly as `ActorSession::call` serves nested `Journal` and `Media`
frames (`service/linux_test_installed/session.rs:281-350`). It answers only
when the outer verb is `QualifierStep`. Byte-only requests (`permit`,
`reconcile`, `release`) use nested `Verb::Journal`. The asset response uses
nested `Verb::Media` and `Verb::MediaReply`, whose existing rule is that an
empty body with no rights is the sole refusal. The guest records server and
`media::Role` never see these requests.

**Outer header.** Nested frames repeat the outer frame's scope. The actor
refuses any nested request other than `Journal` unless
`writer_generation == 1` and `expected_revision == 1`
(`vm/linux_installed.rs:273-282`). That is the
[Step 3d header rule](#step-3d-actor-wire-contract-guestmediasource-and-guestproducers)
for `Produce` and `Media` frames. The qualify path passes
`Scope::default()` today (`service/linux_test_installed/native.rs:480`). Its
zero values would make the actor refuse the asset request. X06 therefore
sends every `QualifierStep` frame with `writer_generation = 1` and
`expected_revision = 1`, so the nested requests exercise the actual installed
scope. The service still refuses any nested frame whose header differs from
the outer frame's.

### 0. Option B asset transport

`ActorQualifier::assets(&Plan)` (`vm/linux_kvm_paused/native/installed/provider.rs:362`)
sends one nested `Media` request naming the step's attempt. The service answers
with one `MediaReply` that carries exactly three `SCM_RIGHTS` descriptors in
this fixed order: QEMU, SeaBIOS, bootstrap. Its JSON body (`deny_unknown_fields`)
holds:

- `attempt`;
- `bootstrap_closure = assets.bootstrap.sha256` and
  `qemu_closure = assets.qualifier_closure` (contract 1);
- `enrollment_generation = HostRecord.enrollment_generation`;
- `distribution`, the service's authenticated `EnrolledLinuxDistribution`;
- `bootstrap_length` and `bootstrap_verity_sha256` from `assets.bootstrap`.
  `Plan` pins only QEMU and SeaBIOS, and `pin_assets`
  (`vm/linux_kvm_paused/native.rs:746-760`) verifies the bootstrap's size,
  full SHA-256 and fs-verity digest. This is the bootstrap descriptor's own
  pin, not a new stage field.

The actor builds `AssetEnrollment` (`native.rs:127`) from that one reply.
`runtime_generation = firmware_generation = enrollment_generation`. The
existing `pin_assets` checks then run unchanged. There is no second request
and no partial answer.

`custody.qualifier()` also holds `guest.leaves.bootstrap` beneath the verified
`guest.asset_anchor`, by the X05 rules for the QEMU and SeaBIOS leaves: no
symlinks, no mount crossing, a single-link regular file, and the size, full
SHA-256 and fs-verity digest of `assets.bootstrap`. Every `plan()` and every
asset response rechecks all three leaves. `QualifierPins` gains the existing
`assets.bootstrap`, `assets.qualifier_closure` and `distribution`. No stage
field is added.

Under the guard of contract 3, the service answers in this order. Any failed
step returns the empty refusal and sends no descriptor.

1. **Active plan.** `plan()` records the plan it mints as the custody's single
   active plan. The `QualifierInputs` run clears it when
   `InstalledQualification::qualify` returns, whether it succeeds or not.
   Refuse when there is no active plan, or when its `attempt` differs from the
   request or from the step's attempt (contract 2).
2. **Stage pins.** Run `HeldAssets::recheck()`. Require the held QEMU and
   SeaBIOS `(st_dev, st_ino)` to equal `plan.qemu.file` and `plan.bios.file`,
   and the held bootstrap to equal its hold-time identity. Refuse on any
   mismatch.
3. **Generations.** Require `plan.runtime_generation`,
   `plan.firmware_generation` and `plan.worker_generation` to equal the staged
   `enrollment_generation`. Refuse on any mismatch.
4. **Anchor row.** Commit the `issued` anchor row (contract 4) in one immediate
   VmStore transaction before any descriptor leaves the service.
5. **Send.** Open a fresh read-only open file description of each held inode by
   reopening through the held descriptor, then `fstat` it against the held
   `(st_dev, st_ino)`. Never use a `dup` that shares the held offset. Deliver
   the reply once. A partial send is never retried.

### 1. Loaded executable closures: `exe` only (pinned rule)

**Rule.** A child's `loaded_closure` is the SHA-256 of the bytes read from its
`/proc/<pid>/exe`, opened `O_RDONLY` beneath the child's held procfs directory.
The rule requires three things:

- Before reading, `object_id` of that descriptor equals `birth.image()`
  `(device, inode, mount)`.
- The read stops at `IMAGE_MAX = 512 MiB`. A copy of `IMAGE_MAX + 1` bytes
  refuses `Stale`.
- The digest is over the whole file from offset 0.

This is `ActorQualifier::image_digest` (`provider.rs:181-206`) as it stands, so X06 keeps
it unchanged. `NativeQualifierHost::workload` (`native.rs:422-467`) also
requires `birth.image()` to equal the `object_id` of the held, fs-verity-measured
asset descriptor. It requires the digest to equal:

- `bootstrap_closure = assets.bootstrap.sha256` in `BeforeReady` and
  `AfterReady`. The bootstrap is a static musl image, so its executable is its
  whole loaded image;
- `qemu_closure = assets.qualifier_closure` in `Qemu`.

**Offline value.** S6-08 sets `assets.qualifier_closure` to the lowercase hex
SHA-256 of the exact `usr/bin/qemu-system-x86_64` member of the pinned Arch
QEMU package, the same bytes staged as the held QEMU leaf. It is therefore
byte-equal to `assets.qemu.sha256` and computable offline with no runtime
input. `custody.qualifier()` refuses at hold, and TEST stays closed at P3,
unless `assets.qualifier_closure == assets.qemu.sha256` and
`assets.bootstrap.sha256` is nonzero. No stage field is added.
[`stage-manifest.md`](../../packaging/linux/test-private/stage-manifest.md#linux-test-hostjson)
records the equality.

**Trust boundary.** The rule does not hash shared libraries, the dynamic
loader, QEMU modules or data files other than SeaBIOS at run time. Those come
from the root-owned, read-only pinned host package install (`/usr/lib`,
`/usr/share/qemu`). The service already runs with `ProtectSystem=full`. The
bootstrap execs QEMU with an empty environment (`handoff::reviewed` requires
`envp.is_empty()`), so `LD_PRELOAD` and `LD_LIBRARY_PATH` cannot redirect the
loader. NoNewPrivs is set. A root compromise that replaces those files is
outside v1's threat model, the same boundary ADR 0101 accepts for system
glibc and NSS ([ADR 0101 account lookup](0101-limited-root-service-handshake.md#owner-decision-2026-12-12-d2-2-account-lookup-option-a), rejected option 1B).
For v1 this narrows ADR 0095's proof of the approved "loader, libraries,
modules, and ancillary firmware" to that boundary. SeaBIOS remains
independently witnessed (contract 7).

**Rejected alternatives:**

- Hashing each mapping through `/proc/<pid>/map_files` needs
  `CAP_CHECKPOINT_RESTORE` or `CAP_SYS_ADMIN`. The actor's bounding set is
  empty, and `arxd.service`'s bounding set is only `CAP_SETUID CAP_SETGID
  CAP_CHOWN CAP_SETPCAP`. Granting either is a new privilege.
- Reopening the paths listed in `/proc/<pid>/maps` is a time-of-check to
  time-of-use read of a name that can change after mapping. It also resolves
  in `arxd`'s private mount namespace rather than the child's.
- Either per-mapping digest depends on the loader's run-time choices
  (`ld.so.cache`, module loading, `dlopen`), so S6-08 could not compute it
  deterministically offline.

### 2. Attempt-bound `OperationContext` for `QualifierStep`

Issuer exchanges (`ChannelLink::begin`, `service/linux_test_installed/peer/registered.rs:492`)
require an entered `OperationContext` when a registered link is published.
Today `ActorQualifierBridge::handle` (`qualifier.rs:491`) enters none. The
first issuer read, `attest_scope` through `InstalledIssuer::scope`, would
therefore refuse and retire the channel.

**Service issues the attempt.** The `QualifierStep` body becomes
`QStep { attempt: AttemptId, call: QCall }` (`deny_unknown_fields`).
`RemoteQualifierHost` holds the attempt it is driving:

- `plan.attempt`, set before `Supervisor::start(plan, ..)` and kept through
  the gate's `Qualified` call;
- the record's `plan.attempt`, set before each `Supervisor::replay(id)`
  (contract 4).

The host clears it afterwards. With no attempt set, `q()` sends nothing and
returns `None`, the existing conservative answer.

**Actor enters it.** `ActorQualifierBridge::handle` takes the frame:

1. It parses `QStep`. It requires a nonzero `attempt`. It also requires
   `attempt` to equal every attempt the `QCall` itself names: the `Pin`,
   `Reconcile` or `Release` plan's `attempt`, `WorkerBinding.attempt`,
   `ProcessKey.attempt`, or a bare `AttemptId`. A mismatch answers
   `QReply::Fail(Invalid)` before any context or effect.
2. It builds the context with the existing
   `use_time::operation(request = attempt.0, attempt = attempt.0, cutoff)`
   (`peer/use_time.rs:45-74`). The result is
   `OperationBinding { registration: facts.launch_id, generation:
   facts.generation, request: attempt, attempt, purpose: Purpose::Operation,
   issuer: link.issuer_view() }`. The service chooses only the attempt. The
   registration, generation and issuer view come from the actor's own
   published link and channel pin, as for guest operations
   (`vm/linux_test_live/native.rs:97-101`).
3. `cutoff` is the frame's `deadline_mono_ms` mapped onto the actor's
   `Instant`, capped at receipt plus `NESTED` (5 s). It is never later than
   the service's wait for the reply.
4. It enters the context (`OperationContext::enter`) for the synchronous
   `serve` call. The `ScopeGuard` drops on return or unwind and restores the
   previous state, which is none on the dispatcher thread.

**Lifetime.** There is one context per frame. Its binding is identical for
every step of one attempt, from `Attest` through `Qualified` or `Release`, so
attestation and all later issuer reads are attributed to that attempt.
Contexts are per frame because `begin` lowers a context's shared cutoff to
`min(enclosing, entry + 2 s)`. A context spanning several steps would expire
two seconds after its first exchange.

**Failure.** Every `QCall` is served inside an entered context, so the
missing-context refusal in `PendingExchange::admit` (`registered.rs:519-546`) is no longer
reachable from this path. These cases still refuse there, and retire the
channel as today:

- a malformed binding, such as an unpinned issuer view, which `check` reports
  as `Cancelled`;
- a registration or generation mismatch;
- a revoked, cancelled or expired context.

A failed `enter` (`ScopeFault::Replaced`) answers `Fail(Invalid)` with no
exchange. Without a published link, `operation()` returns `None`. Production
then answers `Fail(Invalid)`. Only `#[cfg(test)]` socket-only channels serve
without a context, as `ChannelLink::bind` already permits.

### 3. Writer exclusion: `QualifierTurnoverGuard`

**Gate.** `WriterPublication` (`vm/linux_storage/native/installed/custody/session.rs:87`)
gains a turnover gate: a `Mutex` over `{ readers: u32, turning: bool }` with a
`Condvar`.

- **Shared side.** `PublishedWriter::qualifier_shared()` never waits. It
  refuses `GateClosed` while `turning` is set. Otherwise it increments
  `readers`. Drop decrements it and notifies.
- **Exclusive side.** Only the custody thread takes it, through
  `PublishedWriter::turn(by)`. It sets `turning`, so new shared acquisitions
  refuse from then on, and waits with `wait_timeout_while(readers > 0)` until
  `by`. On timeout it clears `turning`, notifies and refuses `UNCONFIRMED`
  with no publication change.
- **Exclusive span.** The custody thread takes the exclusive side before every
  `withdraw` (`session/requests.rs:278`, `:397`;
  `session/qualification.rs:453`, `:563`), before the create turnover's
  `Turnover::withdraw` (`session/create.rs:113`, which takes `current` at
  `session/create/turnover.rs:62-77`) and before every failed-writer
  `set(None)` (`requests.rs:250`, `qualification.rs:459`). It holds it until
  the successor's `set(Some(..))`, or the retirement, completes, on error paths
  too. The P1 bootstrap `set` precedes P3, and so precedes any guard. It takes
  the exclusive side immediately before that `set`. `fence()`, an atomic
  revocation, is not a turnover and is not gated.
- **Final clear.** When the custody loop returns, `serve` clears the
  publication and drains the slot unconditionally (`session.rs:256-260`). The
  loop returns on a closed queue (`session/requests.rs:239`) or on any error,
  including a failed health check (`requests.rs:241-244`). X06 replaces that
  step with this sequence:
  1. Call `fence()`, so every later permit and guard refuses.
  2. Call `PublishedWriter::close(by)` with `by = Instant::now() + TIMEOUT`
     (5 s, `custody.rs:59`). `close` is `turn` without the reset: it sets
     `turning`, waits for `readers == 0` until `by`, and never clears
     `turning`.
  3. If `close` obtains the exclusive side, clear and drain as today.
  4. If `by` expires, a shared holder is still inside its operation. For
     example, a journal flush may hold its permit (`vm/linux_kvm_worker/recovery.rs:489-495`)
     and not yet have committed its `UPDATE`, which can change the charge
     (`recovery.rs:714-741`). The custody thread then neither clears nor
     drains. The fence and `turning` stay set, so no new permit or guard is
     admitted. It reports the retirement as incomplete, then waits on the
     gate's `Condvar` with no bound until `readers` is zero. Only then does it
     clear and drain, and it reports the outcome. No clear or drain ever runs
     while a shared holder exists, so a suspended commit that resumes after
     `TIMEOUT` still commits under the binding it was admitted for, and the
     writer is not drained beneath it.

  **Report.** `serve` writes a diagnostic to stderr, as `LivePair`'s drop does
  for an incomplete pair cleanup (`service/linux_test_installed/launch.rs:1520-1526`).
  It writes one when it defers and one with the final clear-and-drain result.
  The result stays an error, as today. Meanwhile every publication read
  refuses on the fence, so TEST admission and every qualifier step refuse.

  **No deadlock.** The custody thread is detached. `bind_store`
  (`custody.rs:161-176`) drops its `JoinHandle` and waits only for the
  startup result, so no caller joins it. While it waits, `submit` can still
  queue one call, which nothing serves. That caller's `request` times out at
  `TIMEOUT` with `UNCONFIRMED` (`custody.rs:440-459`). A shared holder takes
  no lock that the waiting thread holds (lock ordering below), and the waiting
  thread holds none.

  An RPC holder is bounded by its frame deadline. A journal holder uses
  `busy_timeout(0)` (`recovery.rs:536`), which disables SQLite lock retries
  but imposes no I/O deadline. The deferred wait is safe either way: it
  outlasts a holder only while that holder's operation is still running or
  stalled, and deferral is then the safe direction.

  **Process exit.** If `arxd` exits while the drain is deferred, the
  undrained link is left as a crash leaves it today. X06 adds no cleanup for
  that case.

  **Other clears and drains.** Every other clear or drain on the custody
  thread runs inside an exclusive span, so no shared holder exists when it
  drains:
  - `retire_failed_writer` (`requests.rs:248-257`);
  - the drains after a failed successor (`requests.rs:282-285`, `:403-406`);
  - the failed flat probe (`qualification.rs:458-464`);
  - the probe turnover (`qualification.rs:563-564`).

  A `turn` that times out returns its error before any `set`, `withdraw` or
  `retire`, so that path drains nothing. Two kinds of error differ here:
  - **Request errors.** These go back through the request's reply channel,
    and the loop continues (for example `session/requests.rs:130-140`).
  - **Loop-fatal errors.** A `retired?` or the health check ends the loop,
    and this final clear then handles the publication.

  The final clear is therefore the only path that could drain without
  exclusive ownership, and step 4 closes it.

**Run binding.** A qualifier run is one `InstalledQualification::qualify` call
or one P3 recovery pass (contract 4). When a run opens, before
`Supervisor::open`, the service takes the guard once and records its
`WriterBinding` (identity, epoch, journal and boot) in a run cell. The run's
`CustodyPermit`, the supervisor's `RemoteQualifierHost` and the separate
`gate` host that sends `Qualified` share that one cell. Nothing re-records it
within a run.

**Guard.** `QualifierCustody::turnover_guard(expected)` takes the shared side,
then runs `current_writer()` (`custody.rs:268-276`). It also requires
`PublishedWriter::get()` to equal `expected`, the run's recorded binding. It
returns `QualifierTurnoverGuard { shared, binding }`. If the shared side is
unavailable or the binding differs, a writer turnover has happened, and the
guard refuses `GateClosed`.

**Held through every step and every journal commit.**

- **RPC.** `RemoteQualifierHost::q`, on both the supervisor host and the gate
  host, takes a guard before writing the frame. It holds the guard until it
  returns, and every nested request answered on that thread runs under it.
  After the reply arrives, it runs the binding check again. A failure
  discards the reply and returns `None`, the conservative answer.
- **Journal.** `CustodyPermit`'s `Permit<'a>` becomes `QualifierTurnoverGuard`
  instead of `()`. `CustodyPermit::journal_permit` runs the X05 directory
  check, then the guard, and returns the guard. `JournalStore::read_access`
  and `write_access` (`vm/linux_kvm_worker/recovery.rs:481-495`) already hold
  `_permit` across the whole journal operation. So the shared side, and the
  binding check, cover each commit, including `flush_pending`'s write
  (`vm/linux_kvm_worker.rs:854-857`).
- **Reply to flush.** The supervisor stages a transition from a step's reply
  (`linux_kvm_worker.rs:810-816`) and writes it on a later tick. If a turnover
  happens in between, the flush's permit sees a different binding and refuses
  `GateClosed`. The journal keeps its previous record and the attempt is left
  for recovery. No result obtained under one writer is committed under
  another.
- **Placement.** Every guard is service-side. Neither the guard nor the
  binding crosses to the actor.

**Actor permit.** `ActorQualifier::permit()` (`provider.rs:245-247`) sends the
X05 nested `permit` request. The qualifier step server answers with
`writer_permit()`. It runs the X05 snapshot checks and also requires the held
guard's binding to equal `PublishedWriter::get()`. A refusal maps to
`AdmissionRefusal::GateClosed` on the actor. `ControlFence::Permit<'a>` stays
`()`. The actor's permit carries no database handle, connection, lock guard
or descriptor.

**Lock ordering.** The custody thread acquires in this order:

1. `storage_admission`;
2. the exclusive turnover side;
3. `WriterPublication.current`, the VmStore connection and any
   `hold_authority` or admission-sample checkpoint, as those paths take them
   today.

It never requests the exclusive side while it holds `current`, a VmStore
connection or transaction, or a checkpoint.

While it holds the shared side, the guard holder (an RPC or a journal
operation) takes only these, each released before return:

- `current`, inside `get()`;
- read-only VmStore transactions;
- the anchor transactions of contracts 0 and 4;
- the qualifier journal's own file I/O.

It never takes `storage_admission`, the exclusive side or a checkpoint. The
shared side never blocks. The one blocking wait, for the exclusive side, is
never made while holding a lock the shared holder needs. It is bounded,
except for the final clear's deferred wait, which the custody thread makes
holding no lock at all. No cycle is possible.

### 4. Durable anchor store and P3 qualifier recovery

**Schema.** The next VmStore schema version (25 at `8e859ba2a`) adds
`MIGRATE_V25` beside `MIGRATE_V24` in `store/vm/linux_test/qualification.rs`.
It also adds a matching `#[cfg(test)] DROP_V25`, and `VM_SCHEMA_VERSION`
moves to 25. The migration runs in the existing upgrade transaction and
follows the V24 conventions: `STRICT, WITHOUT ROWID` and nonzero fixed-length
`BLOB` checks.

**u64 encoding.** Every Rust `u64` value is stored losslessly as an 8-byte
big-endian `BLOB`, never as a SQLite `INTEGER`. An `INTEGER` is a signed
64-bit value and cannot hold `2^63` or above. Registration generations are
random `u64`s that exclude only `0` and `u64::MAX`
(`service/linux_test_installed/launch.rs:978-985`, `peer/generation.rs:89-92`),
and device, inode, generation and epoch values are `u64` too. This covers
every `u64` in the row: `worker_generation`, the three device and inode
pairs, `peer_generation` and `writer_epoch`. The 16- and 32-byte identifiers
are already fixed-length `BLOB`s.

`CHECK` constraints enforce `length = 8` and refuse the reserved values:

- `0` for every generation, epoch and inode;
- also `u64::MAX` for `peer_generation`.

Device numbers have no reserved value. `mount` is not stored.

```sql
CREATE TABLE linux_test_qualifier_anchor_v1 (
    attempt BLOB PRIMARY KEY CHECK (length(attempt)=16 AND attempt<>zeroblob(16)),
    host BLOB NOT NULL CHECK (length(host)=16 AND host<>zeroblob(16)),
    boot BLOB NOT NULL CHECK (length(boot)=16 AND boot<>zeroblob(16)),
    invocation BLOB NOT NULL CHECK (length(invocation)=16 AND invocation<>zeroblob(16)),
    claim BLOB NOT NULL CHECK (length(claim)=16 AND claim<>zeroblob(16)),
    challenge BLOB NOT NULL UNIQUE CHECK (length(challenge)=16 AND challenge<>zeroblob(16)),
    worker_generation BLOB NOT NULL CHECK (length(worker_generation)=8
        AND worker_generation<>zeroblob(8)),
    qemu_device BLOB NOT NULL CHECK (length(qemu_device)=8),
    qemu_inode BLOB NOT NULL CHECK (length(qemu_inode)=8 AND qemu_inode<>zeroblob(8)),
    bios_device BLOB NOT NULL CHECK (length(bios_device)=8),
    bios_inode BLOB NOT NULL CHECK (length(bios_inode)=8 AND bios_inode<>zeroblob(8)),
    bootstrap_device BLOB NOT NULL CHECK (length(bootstrap_device)=8),
    bootstrap_inode BLOB NOT NULL CHECK (length(bootstrap_inode)=8
        AND bootstrap_inode<>zeroblob(8)),
    peer_registration BLOB NOT NULL CHECK (length(peer_registration)=16
        AND peer_registration<>zeroblob(16)),
    peer_generation BLOB NOT NULL CHECK (length(peer_generation)=8
        AND peer_generation<>zeroblob(8)
        AND peer_generation<>X'FFFFFFFFFFFFFFFF'),
    writer_journal BLOB NOT NULL CHECK (length(writer_journal)=32
        AND writer_journal<>zeroblob(32)),
    writer_binding BLOB NOT NULL CHECK (length(writer_binding)=32
        AND writer_binding<>zeroblob(32)),
    writer_epoch BLOB NOT NULL CHECK (length(writer_epoch)=8 AND writer_epoch<>zeroblob(8)),
    state TEXT NOT NULL CHECK (state IN ('issued','released')),
    released_boot BLOB CHECK (released_boot IS NULL
        OR (length(released_boot)=16 AND released_boot<>zeroblob(16))),
    CHECK ((state='released') = (released_boot IS NOT NULL))
) STRICT, WITHOUT ROWID;

CREATE UNIQUE INDEX linux_test_qualifier_anchor_outstanding
    ON linux_test_qualifier_anchor_v1 ((1)) WHERE state='issued';
```

This DDL was checked in an in-memory SQLite 3.49.1 database:

- `2^63` and `u64::MAX - 1` round-trip unchanged in every `u64` column.
- These are refused: `0`, `u64::MAX` for `peer_generation`, a 7-byte value,
  an `INTEGER` bound to a `BLOB` column, a duplicate `challenge`, and either
  inconsistent `state`/`released_boot` pair.
- A second `issued` row is refused until the first is released.

The outstanding index admits one `issued` row, matching the journal capacity
of one charged attempt. Only the service's custody authority opens these
transactions. No handle crosses to the actor.

**Identity classes.** The row's columns fall into two classes.

- **Journal identity.** These are compared on every `reconcile_anchors` and
  `release_anchors` against the supervisor's journal record. They are exactly
  the `original` scope and `plan` that `recover_new_boot`
  (`vm/linux_kvm_worker/recovery.rs:928-960`) passes, and that `Scope` and
  `Plan` (`vm/linux_kvm_worker.rs:57-70`, `:173-184`) carry:
  - from the scope: `host`, `boot` and `invocation`;
  - from the plan: `attempt`, `claim`, `challenge`, `worker_generation`,
    `qemu_device`/`qemu_inode` and `bios_device`/`bios_inode`.

  A mismatch refuses.
- **Issuance evidence.** These are immutable and recorded at issuance. They
  are never compared against current values:
  - `bootstrap_device`/`bootstrap_inode`;
  - `peer_registration`/`peer_generation`;
  - `writer_journal`, `writer_binding` and `writer_epoch`.

  On a new boot they are not consulted. On the same boot only the peer
  columns are used, to decide absence below. The current writer and the
  current registration never replace them.

**Absence.** Durable absence holds only in these cases:

- **No row.** The row commits before any descriptor is sent, so this proves
  that none was issued.
- **Released.** The row is `released` (idempotent, on any route).
- **New boot.** The row is `issued` and `row.boot != current.boot`. The prior
  boot's processes, and every descriptor they held, no longer exist. This
  case is decided on exactly two routes:
  - **Open attempt.** Inside `recover_new_boot`'s existing order
    (`vm/linux_kvm_worker/recovery.rs:928-971`). The service answers a
    new-boot `reconcile` or `release` from the actor only while the run is
    replaying the attempt that `open_attempt()` returned (P3 step 2 below).
    That record is not terminal. At any other time the service refuses it.
  - **Terminal attempt.** The P3 terminal settlement below.
- **Same boot.** The row is `issued` and `row.boot == current.boot`. Absence
  holds only on one of the following:
  - **(a) Live-peer closure.** The step comes from the row's peer (the live
    session's registration `launch_id` and `generation`), and that actor has
    closed every copy of the attempt's descriptors. These are the outer
    `Assets` slot and the duplicate held in `Current.assets`
    (`vm/linux_kvm_paused/native.rs:819-847`). It also holds no `Current` for
    the attempt. Today `release_holds` (`native.rs:1339-1374`) calls
    `release_anchors` before it drops those copies. X06 reverses this: it
    closes both copies and clears `Current` first, then forwards `release`
    stating that it holds none. A refused `release` leaves nothing open; a
    retry then meets this case again.
  - **(b) Proven peer teardown.** In this service invocation, the row's peer
    was retired by the contract 6 teardown, and that teardown proved the reap
    and recursive `populated 0` of the `actor/` subtree. Losing the
    registration alone (`service/launch/registration.rs:224-237`) proves
    nothing.
  - **(c) Prior invocation.** The row's `invocation` is a predecessor service
    invocation on this boot, and ADR 0101's verified predecessor exit holds
    for this activation. That exit covers the predecessor's whole
    `arxd.service` cgroup, including its actor and `actor/workloads`.
- **Otherwise refuse.** Every other case is ambiguous persistence and refuses
  with no write.

**`reconcile_anchors(original, current, plan)`.** The actor provider's
`reconcile_anchors` (`provider.rs:427`) forwards one nested `reconcile` request
under its outer `Reconcile` step. Under the guard, the service:

1. requires `current.valid()` and `current.host == original.host`;
2. checks the journal identity of any row;
3. requires one of the absence cases above.

It writes nothing.

**`release_anchors(original, current, plan)`.** The service rechecks every
`reconcile_anchors` condition. Then, in one immediate VmStore transaction, it
sets `state='released'` and `released_boot = current.boot`. An already
released row or an absent row succeeds with no write. No helper or actor call
happens inside the transaction.

**Terminal anchors.** Phase 10 (`Terminal`) is the only terminal phase
(`recovery.rs:52-64`). Every terminal commit goes through `Record::finish`
(`recovery.rs:231-242`):

- the live terminal (`vm/linux_kvm_worker.rs:1150`) and live quarantine
  (`:1279`);
- replay's issuer-mismatch quarantine (`recovery.rs:884`) and its `recover`
  result (`:912`);
- `recover_new_boot`'s `RecoveredRelease` (`:955`). That path releases the
  anchors before it commits, and clears `cleanup` (`:962`).

`housekeep` clears `cleanup` only after `release_holds` succeeds
(`recovery.rs:1077-1118`, cleared at `:1111`). So a terminal record with its
`cleanup` bit clear and no quarantine has no `issued` row. Two cuts remain,
and on them a row stays `issued` after its attempt's terminal commit:

- **Crash before housekeeping.** `finish` sets `cleanup` for every
  disposition except `Quarantined` (`recovery.rs:241`), and housekeeping then
  calls `release_holds`. If the service crashes in between, a later `replay`
  returns the terminal receipt from its receipt branch
  (`recovery.rs:851-862`). It discards any housekeeping failure and never
  reaches `recover_new_boot` (`:874-878`). On the same boot,
  `can_access_anchors` (`native.rs:1506-1514`) refuses a record from another
  invocation. After a reboot, the actor's new-boot `release` is refused,
  because it does not come from P3 step 2.
- **Terminal quarantine after issuance.** `finish` never sets `cleanup` for
  `Quarantined`, and the schema forbids it (`recovery.rs:40-42`; verdict 5 at
  `:263-272`). `open_attempt` selects `phase <> 10` and `next_housekeeping`
  selects `cleanup = 1` (`recovery.rs:578-590`). So recovery never visits a
  quarantined attempt again, and its row stays `issued` on the same boot and
  across a reboot.

Either row would block every later issuance through the outstanding index.

**P3 terminal settlement.** P3 settles both cuts itself, on the same boot and
across a reboot (step 3 below). For each `issued` row, under the run's guard,
the service runs these steps:

1. **Read the journal.** It reads the journal record for `row.attempt`
   through a new read-only accessor, `Supervisor::terminal_binding(id)`. The
   accessor runs under `read_access` and returns the record's `scope` and
   `plan` only when the record is terminal (phase 10).
2. **Match the journal.** It requires `Some`, and requires the row's journal
   identity columns (above) to equal that scope and plan.
3. **Attest the current scope.** It sends `QCall::Attest` through the run's
   `gate` host, bound to `row.attempt` (contract 2). It requires
   `current.valid()`, `current.host == row.host`, and `current.boot` equal to
   the run binding's `boot` (contract 3), which `WriterBinding::check`
   verifies against `linux_test_writer_v1.boot_id`.
4. **Require absence.** One of these must hold:
   - **Prior boot.** `row.boot != current.boot`. The reboot ended every
     process and descriptor of that boot.
   - **Same-boot predecessor.** `row.boot == current.boot`, `row.invocation`
     is not the current service invocation, and ADR 0101's verified
     predecessor exit holds (absence case (c)).
5. **Release.** In one immediate VmStore transaction, it sets
   `state='released'` and `released_boot = current.boot`.

Any other result leaves the row `issued`, and readiness then fails.

This settlement:

- touches no journal record, charge, leaf or `cleanup` bit. A quarantined
  attempt stays journaled, charged (`charged` covers verdicts 0 and 5,
  `recovery.rs:274-276`) and quarantined, and a later `qualify` still refuses
  for capacity;
- grants no authority over the old leaf, which keeps its existing treatment;
- never settles an open record. A non-terminal record that crosses a reboot
  still goes through `recover_new_boot`'s intent and release order,
  unchanged.

After settlement, a prior-boot crash-cut record still has `cleanup` set. The
housekeeping pass (step 4) replays it. Its `release_holds` meets a released
row and succeeds, and `housekeep` then skips leaf removal because the boot
differs (`recovery.rs:1094-1106`) and clears `cleanup`. A same-boot crash-cut
record keeps its `cleanup` bit, because `can_access_anchors` still refuses it.
That record carries no charge, since `charged` is clear for verdicts 1–4.

**Order against the charge.** Across a reboot, `recover_new_boot` calls
`reconcile_holds` before it commits `boot_release_intent`, and
`release_holds` before it commits `RecoveredRelease`, which releases the
charge. Persistent absence of the prior boot's exact anchors is therefore
confirmed and marked before that charge is released. That new-boot intent and
release order is unchanged. On the original boot, the existing housekeeping
retries `release_holds` after the terminal commit. The P3 terminal settlement
acts only on records whose charge transition is already committed and
immutable, so it cannot release a charge early. This addendum does not
change when the supervisor commits a terminal or clears a charge.

**P3 replay and housekeeping.** Installed P3 recovery runs once these
conditions hold:

- P3 steps 1–4 have succeeded;
- the actor's issuer-ready acknowledgment has been accepted ([ADR 0101](0101-limited-root-service-handshake.md#ordering-service-readiness-and-test-admission),
  ordering step 4);
- TEST publication, tool registration and dispatch have not yet happened.

It then runs these steps:

1. Open `InstalledQualification` over the held `linux-test-qualifier` journal
   with `CustodyPermit` and capacity `qualifier_capacity()`. This records the
   run binding (contract 3).
2. If `open_attempt()` is `Some(id)`, call `replay(id)`. This is the only
   step in which the service decides the actor's new-boot `reconcile` or
   `release` for an `issued` row. Step 4 still acknowledges an
   already-released row idempotently.
3. Run the P3 terminal settlement, as above, for every `issued` row. This
   covers both prior-boot terminal cases and both same-boot ones.
4. Starting from `after = None`, call `next_housekeeping(after)`. For each
   returned `id`, call `replay(id)` once and set `after = Some(id)`. Stop at
   `None`.
5. Require that no `issued` anchor row remains.

The qualify budget bounds the whole run. Each replay runs with
`RemoteQualifierHost` bound to that `id` (contract 2). A `Quarantined` receipt
is a resolved outcome. A later `qualify` then refuses for capacity, as today.

This readiness step fails on any of the following:

- any `Err`;
- `Ok(None)` for an unresolved attempt;
- a remaining `issued` row.

On failure, provisional state retires and TEST stays closed, as for a failed
P3. The next activation retries.

### 5. QMP runtime driving

The actor's dispatcher is synchronous. The observer that `handoff_qmp` spawns
(`native.rs:1094-1105`) runs on the actor's existing `current_thread` runtime
(`service/linux_test_installed/actor.rs:666-669`). A `current_thread` runtime
runs tasks only inside `block_on`, and no qualifier path drives it today. The
observer therefore never progresses.

`ActorQualifierBridge::handle` now takes the dispatcher's
`&tokio::runtime::Runtime`, as `ActorGuest::handle` already does. Every drive
is written as `runtime.block_on(async move { tokio::time::sleep(d).await })`.
The `sleep` is created inside the future, so it is constructed within the
runtime context. The `runtime.enter()` guard in `ActorDispatcher::open`
(`vm/linux_installed.rs:402-424`) ends when `open` returns, so a `sleep` built
outside `block_on` would panic.

- **Polling.** Before it answers `QCall::Report` or `QCall::WorkerAlive`, the
  bridge drives one slice with `d` equal to the smaller of `STEP_POLL` (20 ms)
  and the time left before the context cutoff. It then evaluates the call as
  today, so the observer progresses within the step deadline.
- **Cancellation.** `close_channels` aborts the observer (`native.rs:700-706`).
  `JoinHandle::abort` takes effect only when the runtime next runs that task,
  and `transports_closed` (`native.rs:691-698`) requires `is_finished()`.
  Cleaning phases never send `WorkerAlive` or `Report`
  (`vm/linux_kvm_worker.rs:781-785`, `:906`). So, after it serves
  `QCall::Close`, the bridge drives 1 ms slices until every observer task of
  that binding reports `is_finished()` or the context cutoff passes. Every
  `QualifierStep` also starts with one 1 ms slice. That slice gives an abort
  left pending another opportunity to progress. It does not guarantee
  completion, and the next step may never come: the installed `qualify` loop
  returns `Error::Stale` at its outer cutoff (`vm/linux_installed/qualifier.rs:375-383`),
  which leaves recovery (contract 4) to finish the attempt.
- **Timeout.** If the task is still unfinished, `transports_closed()` stays
  false. `populated` then answers `None` and `release_holds` answers `false`
  (`native.rs:1260-1267`, `:1339-1374`), so the supervisor keeps the attempt in
  cleanup with its charge. After `CLEANUP` (2 s), the supervisor detaches only
  the caller's result (`linux_kvm_worker.rs:745-751`) and keeps driving. The
  attempt settles on a later tick or at recovery (contract 4), never by
  assuming the task finished.

This adds no thread, no second runtime and no change to the observer's own
`after(ms)` deadline.

### 6. Watchdog attribution

`watch_leaf` (`provider.rs:127-146`) currently writes `cgroup.kill` blindly
at the deadline.

**Attribution slot and reap exclusion.** `arm_watchdog` creates a slot keyed by
`WorkerBinding.attempt`. Right after `clone3` returns the child, and before
`Go`, the native host publishes into it a duplicate of the original
`CLONE_PIDFD` and the child's `ProcessKey`. The watchdog also shares the
leaf's sticky `foreign` flag.

The slot holds a reap-exclusion lock shared with the host's sole waiter:

- `try_reap` (`native.rs:1204`) takes it with `try_lock`. While the watchdog
  holds it, `try_reap` answers `Wait::Pending` for that tick.
- The watchdog holds it from its first membership sample through the
  `cgroup.kill` write, and never sleeps while holding it.

While it is held, the original child cannot be reaped, so its PID cannot be
reused, even after the child exits.

**Deadline sequence.** At the deadline the watchdog does the following:

1. **Empty slot.** No birth is attributable. Run
   `members_fd(leaf, foreign, None)` (`native/leaf.rs:506-523`). Any member,
   descendant or read error latches `foreign`. Never write `cgroup.kill`.
2. **Proven exclusive.** Take the reap exclusion, then:
   1. `members_fd(leaf, foreign, Some(key.pid))` must report `Members::Exact`.
   2. Validate identity: the held pidfd is live, and the PID's start time
      equals `key.start_ticks`, read from the procfs directory opened for that
      PID and checked against the pidfd. These are the facts `Birth::check`
      verifies in `kill_leaf`.
   3. `members_fd` must report `Exact` again, with `foreign` unset.
   4. Validate the pidfd identity again, **after** this last sample.
      `members_fd` reads only numeric PIDs, so the sample alone proves nothing
      about identity. `kill_leaf` likewise rechecks `birth` after its last
      sample (`native.rs:1183-1186`).
   5. Only then write `1` to the held leaf's `cgroup.kill`, and release the
      reap exclusion.
3. **Any other result.** This covers `Members::Foreign`, `Members::Empty`
   with the original live, descendants, an unreadable fact, or a failed
   identity check or recheck. Do **not** write `cgroup.kill`. Latch `foreign`,
   which closes release gates and quarantines the leaf (ADR 0099). Signal the
   original only with `pidfd_send_signal(original pidfd, SIGKILL)`, ignoring
   `ESRCH`. Release the reap exclusion. This matches `contain_child`
   (`native.rs:681-685`) and `kill_leaf` (`native.rs:1133-1194`).
4. **`Members::Empty` with the original gone.** Do nothing.

**What the write excludes.** `cgroup.kill` acts on the whole leaf, so the
watchdog uses it only in step 2's proven case. Whenever exclusivity is
uncertain, it uses only the original pidfd and quarantines. Between the last
check and the write:

- **Reaping and PID reuse.** Excluded by the reap exclusion.
- **The original forks.** Not excluded. A task the original forks after the
  last sample is its own descendant, so the kill stays attributable to the
  attempt.
- **Another principal migrates a task into the leaf.** Excluded by cgroup v2
  delegation containment. Migration needs write access to the destination
  `cgroup.procs` and to the common ancestor's `cgroup.procs`. The workload
  branch is owner-owned beneath the root-owned `actor` node
  (`packaging/linux/test-private/actors.md:36-49`).
- **The installing owner moves its own process in.** Not excluded by the
  kernel. ADR 0099 already trusts the owner to refrain from deliberate
  interference, and this case relies on that trust.
- **`cgroup.freeze`.** Not used. A task migrated into a frozen cgroup becomes
  frozen rather than being refused, so freezing would not close the migration
  window, and it would add a thaw step to every path.

**Actor crash.** The watchdog is a thread of the actor, so it dies with the
actor. The actor and its supervisor share `arxd.service`:

- the supervisor is in `<unit>/supervisor`;
- the actor is in `<unit>/actor/process`;
- workloads, including the qualifier leaf, are beneath
  `<unit>/actor/workloads`.

See `packaging/linux/arxd.service:9-20` and `actors.md:36-49`. An actor exit
therefore does not stop the unit. The doc comment on `arm_watchdog`
(`native.rs:98-106`) is reconciled as follows.

- **Authority.** Containment uses the supervisor's existing retirement
  teardown. The service enters it through `LivePair::retire`
  (`service/linux_test_installed/launch.rs:1494-1516`). That trips and joins
  the loss watch, then calls `RegisteredPair::cleanup`
  (`service/launch/registration.rs:235-238`), which calls `refuse`
  (`launch.rs:1037-1060`). `refuse` calls `generation::retire`
  (`peer/generation.rs:546-570`), which always calls `reap_held`. That writes
  the root-owned `actor/cgroup.kill` through the held pin, drains the pidfds
  and requires recursive `populated 0` (`actors.md:76-80`). No new authority
  is added.
- **Trigger.** The service starts that teardown on actor loss: the actor's
  original pidfd reports exit, `ActorRpc::alive()` is false, a
  `QualifierStep` RPC fails on transport or times out at `NESTED`, or the
  generation watch returns any `Revoked` outcome. An `Acknowledged`
  revocation returns without fencing (`peer/generation.rs:228-233`), so it
  is a trigger and never ends the obligation. During a step, the trigger
  fires within one `NESTED` (5 s) of the loss. Independently, the loss watch
  probes the actor pidfd every round (`peer/generation.rs:516-536`). The
  teardown's own timing is enumerated below.
- **Charge.** Until the teardown proves the reap and recursive
  `populated 0`, the attempt stays journaled and charged. An unproven step
  keeps the charge and keeps TEST closed. A proven teardown is absence case
  (b) of contract 4.
- **Backstop.** systemd's stop of `arxd.service` (`KillMode=mixed`,
  `TimeoutStopSec=30s`) remains only a backstop.

**Teardown timing.** The teardown has no single overall deadline. It is a
fixed sequence of individually bounded waits. These constants apply:

- `REVOKE_DRAIN` (2 s), `DRAIN_WINDOW` (5 s) and `WATCH_TICK` (100 ms), at
  `launch.rs:77-81`;
- `MANAGER_BUDGET` (2 s), at `peer/registered.rs:50`.

The waits are these:

- **One drain.** `drain_both` (`peer/generation.rs:253-268`) waits for the
  serial lock (`serial_until`, `:195-206`), then for `LOCK_EX` (`drain`,
  `:283`). Both wait against one deadline, polling every 1 ms (`SLICE`,
  `:55`). So one drain takes at most `REVOKE_DRAIN`.
- **Revoke.** `revoke` (`peer/generation.rs:214-233`) runs one drain. If that
  succeeds, it returns `Acknowledged` with no fence. If it times out, it calls
  `fence`, runs a second drain and returns `Fenced`. It takes its `owner`
  lock without a bound. Only the watch (`:531`) and `generation::retire`
  (`:557`, `:563`) take that lock, and `LivePair::retire` joins the watch
  first, so the lock is uncontended.
- **The watch's fence.** The fence (`launch.rs:1313-1322`) calls
  `actor_leaf::kill`, then polls `drained` every 10 ms for up to
  `DRAIN_WINDOW`.
- **The reap.** `reap_held` (`launch.rs:445-455`, `launch/reap.rs:46-72`)
  writes `cgroup.kill` first. It then waits for the birth child and the
  recursive drain, both against one `DRAIN_WINDOW` deadline counted from the
  kill. Each child wait takes up to 50 ms (`launch.rs:407`), with 10 ms
  pauses (`:440-442`). So the reap takes at most about `DRAIN_WINDOW` plus
  60 ms.
- **Retire.** `generation::retire` runs `revoke`, whose fence is the reap.
  It then reaps if `revoke` did not, and after `Fenced` calls
  `settle(REVOKE_DRAIN)`. `settle` returns at once if a drain has already
  succeeded.
- **The watch join.** The watch checks `stop` only at the top of each round
  (`peer/generation.rs:526-534`). One round can spend up to `MANAGER_BUDGET`
  in the manager probe (`launch.rs:1300-1311`) and `WATCH_TICK` asleep. A
  round that sees the loss runs its own `revoke` before it returns.

Times below are measured from the service's call to `LivePair::retire`.

**Time to initiate containment**, meaning until the `cgroup.kill` write. The
join and the first drain come first:

- If the watch is idle, the join takes at most `MANAGER_BUDGET` plus
  `WATCH_TICK`. `retire`'s first drain follows, and the kill is written either
  by its fence on timeout or by its reap after `Acknowledged`.
- If the watch sees the loss, its probe and first drain come first. A
  `Fenced` watch writes the kill itself. After `Acknowledged`, `retire`
  returns the recorded outcome at once and its reap writes the kill.

Either way the kill is written within `MANAGER_BUDGET` + `WATCH_TICK` +
`REVOKE_DRAIN`, about 4.1 s plus millisecond polling slices.

**Time to confirm containment**, meaning until the reap, recursive
`populated 0` and both drains are proven.

- **Watch idle.** The join takes at most 2.1 s. Then `retire` runs the first
  drain (2 s), the reap (about 5.06 s), the second drain (2 s) and `settle`
  (2 s). That totals about 13.2 s, or about 9.2 s when the first drain is
  acknowledged.
- **Watch revoking.** The join waits for the watch's round: the manager
  probe (2 s), its first drain (2 s), its fence (5 s) and its second drain
  (2 s), 11 s in all. `retire` then reaps (about 5.06 s) and settles (2 s).
  That totals about 18.1 s.

The worst case is `MANAGER_BUDGET` + 3 × `REVOKE_DRAIN` + 2 × `DRAIN_WINDOW`
(18 s), plus at most one 50 ms child wait and the polling slices: about
18.1 s.

`refuse` then runs `retire_listeners` (`launch.rs:624-631`), which can wait
up to `DRAIN_WINDOW` for its lock. That wait is not part of containment, but
`LivePair::retire` returns only after it. The configured wait budget to an
answer is therefore about 23.1 s.

The 4.1 s, 18.1 s and 23.1 s figures are configured wait budgets. They
assume prompt scheduling and system calls, so they are not wall-clock return
bounds, and they do not guarantee a successful kill. Listener retirement also
unlinks and syncs outside its lock deadline (`service/linux_test_installed/filesystem.rs:657-662`,
`:687-688`). systemd's `TimeoutStopSec=30s` stays a unit-stop backstop only.

**Outcome.**

- **Intermediate timeouts are not fatal.** An intermediate timeout escalates
  to fencing or to the next confirmation attempt. Examples:
  - the first drain expires, and `revoke` fences (`peer/generation.rs:228-233`);
  - a second drain expires, and `settle` confirms later (`:557-566`);
  - the watch discards its fence poll and its outcome before the normal join
    (`launch.rs:1313-1322`, `:1498-1506`).

  Retirement still returns `Ok(())` when the later reap, drain and `settle`
  prove containment.
- **Missing proof.** While proof is missing, the attempt stays charged and
  TEST stays closed.
- **Terminal confirmation failures** fail closed: they return an error, keep
  the charge and keep TEST closed. These are a failed reap, an unconfirmed
  final drain, a failed `settle` and a cleanup error.

X06 adds no new propagation that makes an intermediate timeout fatal.

This adds no privileged watchdog helper, unit or grant.

### 7. BIOS consumption witness: `ObjectId` plus QMP `prelaunch`

**Why the current check fails.** `consumed_bios` (`provider.rs:208-239`)
waits for `fdinfo/3` `pos` to reach EOF. On Linux, QEMU's
`open("/proc/self/fd/3")` for `-bios` creates a new open file description at
offset 0. Fd 3's own offset never moves, so the check stays `Pending`.

**Replacement.** X06 removes the `fdinfo/3` read and `Bios::Pending`. For the
QEMU image, `consumed_bios` is `Some(birth.object("fd/3"))`. This is the
`O_PATH` `ObjectId`, which must be a regular file. The supervisor's existing
checks (`native.rs:452-458`) require it to equal `stdio.bios`. That is the
`ObjectId` of the held SeaBIOS descriptor installed as fd 3, whose device,
inode, mount, size, full SHA-256 and fs-verity digest `PinnedAssets::verify_held`
measured. They require it in both `exec_before` and `exec_after`.

**Consumption.** Consumption is witnessed by the QMP observer's `prelaunch`
result (`observe_prelaunch`, `vm/linux_kvm_worker.rs:433-450`). It covers the
handshake, `query-status` reporting `running: false` and `status: "prelaunch"`,
and KVM present and enabled. The witness is the conjunction that
`linux_kvm_worker.rs:1025-1040` already forms before `Cause::Witness`:

1. fd 3's identity before the QMP handoff;
2. an `Ok` `prelaunch` report;
3. the same process and fd 3 identity after the report.

**Assumption to prove.** The rule relies on QEMU answering in-band QMP only
after machine initialization, which loads `-bios /proc/self/fd/3` or exits.
This is behavior of the pinned QEMU build. It is **unverified on real
hardware**.

The Sentinel dress rehearsal must prove the witness with the pinned QEMU and
SeaBIOS:

- the positive qualifier path;
- a direct run of the pinned QEMU with the reviewed `KVM_PAUSED_ARGS` and an
  empty regular file on fd 3. It must exit before any `prelaunch` reply.

If the rehearsal fails either case, stop and send the owner a memo. Do not
weaken the check: no `fdinfo` offset, mapping scan or `prelaunch` reply without
the fd 3 identity may substitute.

### X06 implementation PR

The X06 PR also carries the already-scoped fixes:

- **Deadline equality.** Exact deadline equality across `Clone`, `Go` and
  `Qmp`, which today each compute `after(ms)` afresh (`qualifier.rs:498-500`, `:524-546`;
  `native.rs:1086`).
- **cgroup v2 `"max"`.** Fresh parsing of `"max"` in `memory.max` and
  `pids.max` (`provider.rs:80-86`, `:310`, `:352`).

It needs these tests:

- the four production-constructor integration tests;
- regressions for contract 5 (the observer report arrives within the step
  deadline) and contract 7 (fd 3 identity plus `prelaunch`, with no `fdinfo`);
- refusal tests for contract 3 (writer turnover returns `GateClosed`) and
  contract 6 (a foreign cgroup member means no `cgroup.kill` write);
- Option B refusal tests: no active plan, stage-pin mismatch and generation
  mismatch;
- contract 3: a turnover between a step's reply and the supervisor's
  `flush_pending` refuses the flush and leaves the journal record unchanged.
  Also a paused commit across the final-clear timeout: a journal flush holds
  its permit past `TIMEOUT`, and the custody thread neither clears nor drains
  until it ends. The fence refuses every new permit meanwhile, the deferral
  is reported, and the clear and drain follow the reader's exit;
- contract 4: `2^63` and `u64::MAX - 1` in every `u64` column through
  issuance and replay. Also the same-boot crash cut between terminal commit
  and housekeeping: it settles only with verified predecessor exit, grants no
  authority over the old leaf, and readiness fails while any `issued` row
  remains. Also both prior-boot terminal cases across a reboot:
  - a normal terminal commit before housekeeping;
  - a terminal quarantine after issuance.

  Each settles only with a terminal, journal-matched record and a different
  current boot. The quarantine keeps its charge. Neither touches the old leaf,
  and a new-boot `release` of an `issued` row outside P3 step 2 refuses;
- contract 5: an observer still pending at its timeout is driven to
  `is_finished()` through `Close` and cleanup, and stays charged in cleanup
  when it does not finish;
- contract 6: identity loss (pidfd death or start-tick mismatch) between the
  membership samples means no `cgroup.kill` write. Also actor loss while the
  supervisor survives, including after an `Acknowledged` revocation: the
  retirement teardown runs, and the charge is kept until it proves the reap.
  Also two cases with a surviving supervisor:
  - **First timeout, then success.** The first 2 s drain expires and the
    fence runs. A later drain or `settle` then proves containment, and
    retirement returns `Ok(())`.
  - **Persistent stall.** A held shared section stalls every drain. The kill
    is written within the initiation budget. The unconfirmed final drain
    returns an error, the charge is kept and TEST stays closed.

Hosted CI can verify parsing, ordering, refusal mapping, the schema and the
fences only. Every kernel, KVM, QEMU and Sentinel path above stays
**unverified on real hardware**.
