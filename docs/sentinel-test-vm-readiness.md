# Sentinel TEST VM readiness (LH-06)

Use this checklist from the owner's existing non-root login in a separately
authorized Sentinel session. It records what is observable before any root
work. The Arch-based host uses the standalone
[Linux owner-account profile](adr/0091-linux-owner-account-service-profile.md).
For Sentinel preflight, use only the three systemd manager calls below for
service state. Cluster onboarding and its deployment-specific service principals are
outside this checklist. Sentinel requires the owner's exact non-root login; a
linked root session cannot qualify as that owner under [ADR 0094](adr/0094-installing-owner-execution-accounts.md). Every root operation remains on Path A under [ADR 0088](adr/0088-homelab-agent-sudo-via-secret-cards.md) until the exact status-only grant in [ADR 0093](adr/0093-sentinel-scoped-passwordless-sudo.md) is approved, deployed and verified. See [ADR 0092](adr/0092-linux-test-vm-hosts.md)
and the [Linux hosts plan](linux-hosts-plan.md).

Sentinel readiness, the installed KVM path, and disk enforcement are
**unverified on real hardware** for this rollout. LH-02 and LH-03 still supply
the final KVM and storage criteria. Start each field as `unknown`. Record an
observed mismatch as `refuse` and a checked match as `pass` for that field
only. Missing, inaccessible, stale, or ambiguous facts stay `unknown`.
Either `refuse` or `unknown` on a required fact leaves TEST admission closed.

## Non-root observations

Before collecting observations, match the current session to the owner's
approved Sentinel target record. Compare the authenticated linked-environment
identity with that record, or have the owner confirm the local console is on
the approved machine. A hostname by itself is insufficient. Record only
`approved_host_match=pass`, `refuse` for a mismatch, or `unknown` when the
match cannot be verified. Stop before running probes unless it passes.

Run individual commands in that owner-private session against known local
objects. Keep stdout and stderr private. Keep raw paths,
usernames, IDs, cgroup paths, mount details and device identifiers local.
Share redacted outcomes, non-sensitive version or artifact pin facts,
necessary counts and exit codes. Collect only the documented fields. Leave
credentials, environment, command lines, raw configs, file listings and logs
out of collection. Skip a check if it requires elevation, traversal of an
unknown path, or contact with a peer.

### Platform, package and service state

Read `ID` and `ID_LIKE` locally from the vendor's
[`os-release`](https://www.freedesktop.org/software/systemd/man/latest/os-release.html)
file. Compare the kernel, machine architecture and systemd release to the
reviewed candidate manifest. The current unit uses cgroup v2 delegation and
a supervisor subgroup, which requires systemd 254 or later.

```sh
uname -srm
busctl --system --auto-start=no --allow-interactive-authorization=no --timeout=5s call \
  org.freedesktop.systemd1 /org/freedesktop/systemd1 \
  org.freedesktop.DBus.Properties Get ss org.freedesktop.systemd1.Manager Version
busctl --system --auto-start=no --allow-interactive-authorization=no --timeout=5s call \
  org.freedesktop.systemd1 /org/freedesktop/systemd1 \
  org.freedesktop.systemd1.Manager GetUnit s arxd.service
busctl --system --auto-start=no --allow-interactive-authorization=no --timeout=5s call \
  org.freedesktop.systemd1 /org/freedesktop/systemd1 \
  org.freedesktop.systemd1.Manager GetUnitFileState s arxd.service
```

On Arch, query one reviewed package name at a time. Set `package` locally to
the exact name from the manifest under review. For a verified existing QEMU,
qemu-img, or firmware file, set `asset` locally to the reviewed absolute path.
These are local package-database queries. A package match is inventory evidence.
An unowned file needs separate provenance. Neither result supplies a digest pin.

```sh
pacman -Q -- "${package:?set the reviewed package name}"
pacman -Qo -- "${asset:?set the reviewed absolute asset path}"
```

Read the running manager's `Version` as a single property. `GetUnit` returns
an object path only for a unit already in manager memory. `GetUnitFileState`
reads the separate on-disk unit-file state. Record these facts separately in
`unit_manager_state`. An object path shows residency. An enablement result
describes unit files. Leave active state unknown unless a reviewed service
receipt establishes it. A failed lookup leaves that field unknown rather than
implying absence. Skip property reads on the returned unit path: systemd can
reload a vanished unit during object lookup.

Compare the reviewed installed fragment and drop-in pins with the
[unit](../packaging/linux/arxd.service) and
[hardening drop-in](../packaging/linux/50-arxcovo-standard-rights.conf).
A masked unit, unexpected path, missing drop-in, or changed artifact blocks
preflight. A later candidate receipt must compare loaded hardening and the
exact `DelegateControllers` set with the reviewed unit. The current D2-2 unit
delegates `cpu cpuset memory pids` with `DelegateSubgroup=supervisor`. Kernel controller availability and enablement,
the supervisor identity, and the child's effective confinement require their
own checks. The intended boundary keeps a confined root supervisor and a
non-root owner child. Check that approved private evidence binds the configured owner and
client to the same non-root local login and confirms local account/NSS
agreement, standard rights, no cluster configuration, and the protected local
socket. Keep the credential file closed. Add a local-client readiness outcome
only when the approved Claude Code configuration and standalone stdio route
are independently known. A running unit can still have owner command execution
unavailable and TEST dispatch closed.

**Service generation.** Match the daemon, unit and hardening drop-in to the
same reviewed release manifest. Compare the complete start and post-stop
commands separately. In the current [D2-2 unit](../packaging/linux/arxd.service),
both use `/usr/local/libexec/arxcovo/arxd`. Their arguments are
`service run --unit-abi=d2-2` and `service stop-cleanup --unit-abi=d2-2`.
The unit also carries `Wants=arx-lookup.service` and `After=arx-lookup.service`.
It sets no `FileDescriptorStoreMax`, so the loaded value must read `0` and the
inherited descriptor set must be exactly `{0, 1, 2}`, per
[ADR 0101 Option B](adr/0101-limited-root-service-handshake.md#no-listener-descriptor-store-in-v1-2026-12-14).
The [hardening drop-in](../packaging/linux/50-arxcovo-standard-rights.conf)
bounds the supervisor to `CAP_SETUID CAP_SETGID CAP_CHOWN CAP_SETPCAP`
(`0x1c1`). A D2-1 pair (`--unit-abi=d2-1`, bound `0xc1`), a bare start, a stale
cleanup command or a daemon from a different generation fails the comparison
even when the bound matches.

The shipping release is four root-owned files under
`/usr/local/libexec/arxcovo/`: `arxd`, `arxcovo-b1`, `arx-lookup` and the
`release.sha256` manifest. The static lookup service runs as the locked
`arx-lookup` account from the reviewed
[`arx-lookup.service`](../packaging/linux/arx-lookup.service) and
[sysusers fragment](../packaging/linux/arx-lookup.sysusers.conf). Compare the
four release files, both units and the drop-in to the same reviewed release,
one file at a time, and record a mixed generation as `refuse`.

Record the on-disk match separately from the loaded commands. Use the
reviewed service receipt for the latter. If an upgrade or rollback left
cleanup pending, require evidence that cleanup stayed with its original
generation or the transition was blocked. Leave an unobserved outcome
unknown. [ADR 0101](adr/0101-limited-root-service-handshake.md) keeps TEST
closed until Steps 5 and 6 pass, even when the ordinary service reports ready.
Live Proofs 2 and 3 of D2-3
([7 of 7 on `a4cc2b8ca`](PROGRESS.md#docs-batch-71--main-a4cc2b8ca-2026-12-15),
alongside hosted CI checks, Proof 1 static SQLite and independent cross-family
reviews) ran only under QEMU TCG on a hosted runner, so the installed D2-2
service stays **unverified on real hardware**.

**Package hold (Path A).** [ADR 0101](adr/0101-limited-root-service-handshake.md#two-profile-systemd-table-2026-12-14)
requires `systemd`, `systemd-libs` and `filesystem` held on Sentinel at the
audited Arch `systemd` release, because a rebuild or upgrade changes the
manager `Version` and the generated service environment. The hold is a root
operation. It needs one expiring Path A one-use secret card that the owner
authorizes in the Sentinel thread. Do not run it from this checklist. Record
the loaded manager `Version` and the three package versions as the non-root
observation (`pacman -Q`, one name at a time). Treat a version that differs
from the reviewed row, or any pending upgrade of those packages, as `refuse`.
Record the hold itself as `unknown` until the Path A receipt exists.

Compare SHA-256 only for reviewed non-secret artifacts bounded by the candidate
manifest, such as the installed binary, unit, drop-in, and pinned media. First
verify the exact intended regular file and its parents locally. Skip symlinks,
unknown custody, and unreadable inputs. Run one file at a time and retain any
paths locally.

```sh
sha256sum -- "${artifact:?set the verified absolute artifact path}"
```

Before LH-02 activation, the QEMU executable and BIOS each need a protected
enrollment anchor and read-only access on an approved, protected
fs-verity-capable filesystem mount.
For each held file, record a redacted match for the approved full-byte SHA-256
and the separate SHA-256 fs-verity digest. Require a trusted issuer to resolve
both roles relative to the protected root on the approved mount and retain
the role-bound anchors through identity comparison. Bind launch and recovery
evidence to the same qualification attempt. Before activation, record that its
confined child used the original descriptors, approved loader, libraries,
modules, and ancillary firmware. Record exclusive descriptor and QMP custody
and an independent pause fence through termination. Require the surviving
recovery owner to durably settle the exact attempt after confirmed reap and
empty containment, including after worker loss. Initial preflight collects only
approved read-only evidence. Missing fs-verity support or an unproved pin
leaves LH-02 closed. See [ADR 0095](adr/0095-held-qemu-assets-for-linux-qualification.md).

[GNU uname](https://man.archlinux.org/man/uname.1.en) ·
[busctl](https://www.freedesktop.org/software/systemd/man/latest/busctl.html) ·
[systemd manager methods](https://www.freedesktop.org/software/systemd/man/254/org.freedesktop.systemd1.html#Methods) ·
[Unit object lookup](https://github.com/systemd/systemd/blob/v254/src/core/dbus.c#L253-L287) ·
[systemd execution settings](https://man.archlinux.org/man/systemd.exec.5.en) ·
[systemd resource control](https://man.archlinux.org/man/systemd.resource-control.5.en) ·
[Arch pacman](https://man.archlinux.org/man/pacman.8.en) ·
[GNU sha256sum](https://man.archlinux.org/man/sha256sum.1.en)

### Installed paths before LH-07

Use two separate records. The first captures what the installing owner can
observe without elevation. The second belongs to the reviewed installed
candidate and must refer to the same deployment and boot. Recheck after a
restart, a mount change or a new installation. Neither record authorizes a
service change, a permission repair or a VM launch.

**Owner preflight.** Compare the approved layout with the most specific mount
covering each path in the current namespace. Check accessible ancestors in
order, without following links. Stop at the first untrusted, inaccessible or
missing component. Do not list protected directories, open records or connect
to sockets. Record the first failure separately from the unobserved descendants.

From the reviewed checkout on the approved host, run as the installing owner
with Python 3.11 or later.

```sh
python3 -I -B scripts/sentinel-installed-paths.py
```

Keep the JSON local. Compare each symbolic mount boundary, filesystem and
`ro`/`rw` state with the approved layout. The collector skips unsupported
filesystems and stops at the private directories. A metadata `pass` covers
only type, ownership, mode and link checks. Check search access separately.

Each observed row also records two mount identity fields. Neither field
includes raw device numbers or mount root names.

- `mount_root_is_slash` is `false` when the covering mount is a bind mount or
  a subvolume such as Btrfs `@`. This value is informational, not a refusal.
  Compare it with the approved layout.
- `device_match` compares the object's `st_dev` with the covering mount's
  `major:minor` on ext4, xfs and tmpfs. A `mismatch` value means the mount
  table does not describe the object. The row reads `device_mismatch` with
  metadata `unknown`, and the collector does not descend. Btrfs reports
  per-subvolume device numbers. Its rows read `btrfs_subvolume_uncompared`,
  so device identity on Btrfs stays unverified.

A malformed or out-of-range `major:minor` anywhere in the mount table
discards the sample. Offline fixtures exercise these fields. On Sentinel they
remain **unverified on real hardware**. Matching metadata alone never qualifies
the installation or TEST.

Exit 0 means all listed metadata checks matched, 1 means a mismatch or
incomplete sample, and 2 means the collector refused to run. Mount approval,
ACLs, protected contents and TEST admission remain unknown.

The [D2-1 publisher](../crates/arxd/src/service/native/ordinary.rs) keeps
one private link to the public client socket. The collector expects two
links in total. A matching count cannot establish the private link's identity
or the loaded service generation.

| Location | What to compare |
| --- | --- |
| `/run`, `/etc` and `/var/lib` | Filesystem type, mount boundary, read/write state, root ownership and protection against writes by other users. Check for a more specific mount before attributing the parent's filesystem to a child. |
| `/run/arxcovo` | Distinguish the local client socket `arxd.sock` from the private `installed` directory and the separate writer manifest `writer-manager.v1.json`. Record each observation independently. |
| `/etc/arxcovo` and `/var/lib/arxcovo` | Compare ownership and directory protections to the approved layout. Where the owner lacks search permission, leave the configuration, staging, lock and storage checks unknown. |
| Installed daemon, service fragment and standard-rights drop-in | Check regular-file type, protected ancestry, owner and mode before the artifact comparison above. Loaded policy needs a separate receipt. |

A verified missing prerequisite blocks that stage. For example, if `installed`
is absent, record its presence check as `refuse` and leave the listener and
enrollment checks `unknown`. A visible client socket cannot establish either
listener. A fixture on tmpfs cannot qualify a Btrfs path. Directory link
counts and ancestor search permissions must be checked where the role runs.

**Installed candidate receipt.** The following targets come from
[ADR 0101](adr/0101-limited-root-service-handshake.md). They describe the
required private profile, which is still unqualified. Obtain protected
observations from the reviewed installation and service checks. Keep them
unknown until then. All names below are relative to `/run/arxcovo/installed`.

| Name | Required type, owner and mode | Additional evidence |
| --- | --- | --- |
| `owner-enrollment.v1` | Regular file, root:root, `0440` | Enrolled owner has read access to the authenticated current record. |
| `service` | Directory, root:root, `0710` | Enrolled owner has search only. No default ACL. |
| `service/actor.sock` | Socket, root:root, `0620` | Enrolled owner has write only on the pathname inode. |
| `runtime` | Directory, enrolled owner and primary group, `0700` | Revalidate the same protected directory on restart. |
| `registration` and `registration/launch.sock` | Directory `0700` and socket `0600`, both root:root | No extended or default ACL. Verify the separate launch listener within the window below. |

`launch.sock` is single-use. It exists only during the registration window before
record 9 completes, and is retired right after record 9, before P3
([ADR 0101 Option B03-1](adr/0101-limited-root-service-handshake.md#early-retirement-of-launchsock-after-record-9--option-b03-1-2026-12-16)).
Its absence after P3 is expected and does not verify its earlier type, mode or ACL.
Without an observation from inside that window, leave the launch listener `unknown`.
The `registration` directory is still checked.

For the first three rows, compare the entire raw access ACL on the held object
with ADR 0101 section (a). The group bits show the mask. The owning group and
other users have no access. An extra entry fails even if the mask hides it.
Match the service's pinned objects and mount identities in its own namespace.
Matching modes alone leave the ACL and authenticated handshake unknown.

### KVM visibility and access

```sh
id -u
id -g
id -G
LC_ALL=C stat -c '%F %a %u %g %t:%T' -- /dev/kvm
test -c /dev/kvm
test -r /dev/kvm
test -w /dev/kvm
```

Use the metadata and the exit codes to describe the current login's view.
The `test` checks do not open the device. Keep three distinct fields:

- **Login visibility** records whether the expected character device is visible
  and which access checks returned true under the login.
- **Loaned access** is temporary or borrowed access, such as a grant for an
  interactive login or a witness from another process. Record its scope and
  expiry locally if known. Leave actual child access `unknown` even if the
  loaned access worked. Clearing supplementary groups can remove access
  visible to the login.
- **Confirmed child access** needs a reviewed LH-02 witness from the intended
  non-root child with the actual UID/GID, groups, namespace, device policy and
  cgroup. It must open the verified KVM device and obtain a valid
  `KVM_GET_API_VERSION` on that descriptor. A separately reviewed paused QEMU
  witness must show KVM initialized in the pinned launcher with no TCG fallback.
  The initial checklist opens no device and launches no guest or qualifier.

[GNU id](https://man.archlinux.org/man/id.1.en) ·
[GNU stat](https://man.archlinux.org/man/stat.1.en) ·
[POSIX test](https://man.archlinux.org/man/test.1p.en) ·
[Linux KVM API](https://docs.kernel.org/virt/kvm/api.html)

### Effective limits, data mount and workload separation

Set `probe_dir` to the approved existing absolute directory for TEST data or
its independently approved outer reserve filesystem. Confirm locally that the
directory and parents are known, that the filesystem is local, and that the
path has no unexpected symlink or mount. If the intended root is missing, leave
that check unknown. Do not substitute an ancestor as evidence for the missing
root. Compare the visible mount from this login with the approved mount,
including filesystem type, mount ID, source, target, filesystem root and
options. No match, clipped output, or ambiguous stacked mounts leave the
check unknown. Run the storage commands separately for each approved directory.
`stat` reports total, free and non-root available blocks. Multiply counts by
the fundamental block size to get bytes and retain free inode headroom.

```sh
findmnt --kernel --notruncate --target "${probe_dir:?set the approved absolute directory}" --output ID,TARGET,SOURCE,FSTYPE,FSROOT,OPTIONS
LC_ALL=C stat -f -c 'block_bytes=%S blocks_total=%b blocks_free=%f blocks_available=%a inodes_free=%d' -- "${probe_dir:?set the approved absolute directory}"
findmnt --kernel --mountpoint /sys/fs/cgroup --output TARGET,FSTYPE
nproc
free -b
```

The CPU and available RAM readings are login and system snapshots. For an
existing cgroup v2 unit, use a cgroup path from the reviewed service evidence
and independently match it to the approved unit. Set `cgroup_dir` only to
that verified absolute directory on the observed cgroup v2 mount. Inspect
these kernel files one at a time at the relevant unit and ancestors. Missing or
unreadable files require interpretation against the controller hierarchy. A
leaf's `max` can coexist with an ancestor limit, and an empty CPU set or an
unavailable controller does not establish usable capacity.

```sh
cat -- "${cgroup_dir:?set the verified cgroup directory}/cgroup.controllers"
cat -- "${cgroup_dir:?set the verified cgroup directory}/cgroup.subtree_control"
cat -- "${cgroup_dir:?set the verified cgroup directory}/cpu.max"
cat -- "${cgroup_dir:?set the verified cgroup directory}/cpuset.cpus.effective"
cat -- "${cgroup_dir:?set the verified cgroup directory}/memory.max"
cat -- "${cgroup_dir:?set the verified cgroup directory}/memory.current"
cat -- "${cgroup_dir:?set the verified cgroup directory}/pids.max"
cat -- "${cgroup_dir:?set the verified cgroup directory}/pids.current"
```

Record observed unit limits separately from qualified TEST-child limits,
including affinity, ancestor quotas, memory headroom, process count, and the
owner's CPU/RAM reserve and activity. The current unit delegates `cpu`,
`cpuset`, `memory` and `pids`. Missing idle evidence stays unknown. The
[portable policy defaults](../crates/arxd/src/vm/policy.rs) are reference values.
Sentinel needs its own reviewed effective limits and reserves.

Track the enforced aggregate ceiling, the maximum charged usage, and the outer
free-space floor after charges as three independent values. Include sparse
growth, helper and state writes, and unresolved claims in the maximum charge.
A mount and free-space sample cannot verify an enforceable cap.
LH-03 must qualify a bounded filesystem or hard quota tied to the exact TEST
mount, including writer and mount-identity checks, inode margin and a separate
outer reserve. Keep the cap and accounting `unknown` until qualified.

**Stock storage producers (Step 3e).** The stock-Arch producers merged in
[#1008](https://github.com/Dytschgo/arxcovo/pull/1008) (see
[Batch 72](PROGRESS.md#docs-batch-72--main-5420d70f4-2026-12-15)). They ran only
in hosted `ubuntu-latest` CI, so every Btrfs, ext4 quota, mount, trim and sysfs
behavior stays **unverified on real hardware** until the Sentinel evidence
pass. Record these as separate fields and leave each `unknown` until observed:

- **Outer Btrfs directory.** The private provisioner creates a helper-readable
  directory: root-owned, the installing owner's primary group, mode `0750`, no
  access or default ACL, holding only the root-owned workspace (`0600`) and
  read-only golden (`0400`) images ([owner decisions of 2026-12-10](PROGRESS.md#owner-decisions-recorded-2026-12-10);
  mode `0711` refuses). The non-root helper reopens it under its own final
  zero-capability credentials. Compare the observed owner, group, mode and
  ACL absence with this layout. A `0711` directory or unproved ACL absence is
  `refuse`.
- **Quota observer mount namespace (N1).** Mount IDs are per mount namespace.
  Confirm the confined quota observer unit runs in the mount namespace where the
  pinned read-only ext4 quota view's mount ID appears in
  `/proc/thread-self/mountinfo`. If the unit has its own namespace (for example
  through `PrivateTmp=` or `ProtectSystem=`), the observer refuses. That fails
  closed, so confirm the layout before relying on the quota view.
- **Btrfs exclusive operation (N4 and the kernel minimum).** Run the `#[ignore]`
  test `bind_mounted_idle_leaf_is_unknown_through_the_stock_kernel_status`
  (needs a pre-enrolled outer Btrfs fixture named by `ARX_R5B_OUTER_DIR` in a
  disposable mount namespace) in the Sentinel evidence pass. Record the observed
  `exclusive_operation` values on both sides of the sample and confirm the
  running kernel meets `MIN_EXCLOP_KERNEL` (5.18.0) so a paused balance is
  distinguishable from idle. A bind-mounted leaf on another sysfs mount must
  read `Balance::Unknown`.
- **Trim exclusion.** Record the `nodiscard` mount option, the timer and job
  inventory and a stable thread roster, as
  [ADR 0100](adr/0100-linux-test-v1-composition-and-userspace-producers.md)
  requires. The stock policy also accepts a loaded-but-disabled `fstrim` unit
  and re-observes it at both ends of the bracket, so a privileged operator could
  still start it (nit N2). Record that unit state as observed.

**Step 6 root resource provisioner contract (from
[#1011](https://github.com/Dytschgo/arxcovo/pull/1011)).** Installed-create Tx 1
and Tx 2 merged in [#1011](https://github.com/Dytschgo/arxcovo/pull/1011) and the
restart media reopen in [#1012](https://github.com/Dytschgo/arxcovo/pull/1012)
(see [Batch 73](PROGRESS.md#docs-batch-73--main-cb138b26b-2026-12-16)), both
tested only in hosted CI and **unverified on real hardware**. The private root resource provisioner that the Step 6 package must supply sits
outside this repository (the in-repo manager handles `BindClone` at
`helper/responder.rs:261-293`). Alongside baseline provisioning, the external
provisioner must serve the three new resource commands (`BoundObserver`,
`RetireAdmission` and `CloneMedia`, `helper/resource.rs:76-102,145-188`),
supply the bound observer grant with `setup` (which the observer consumes at
`helper/stock/observer.rs:33-44,118-119`), and supply the sealed seed, VARS and
linked disk. Without baseline provisioning, manager startup
(`responder.rs:165-169`) and admission provisioning (`responder.rs:563-571`)
refuse before Tx 1 with no Tx 1 charge. With an otherwise functional provisioner
missing the new commands, a production create fails closed after Tx 1 (during
`BindClone` if `BoundObserver` `setup` or `RetireAdmission` is missing, or at
`CloneMedia` in `session/create.rs:168-180`). A failure after Tx 1 fences the
writer permanently: the clone stays `preparing` and `recovering` with its
charge, claim and confirmed checkpoints preserved, and only a daemon restart
ends the fence. Record both as separate `unknown` fields in the Sentinel evidence pass.
This note is documentation only. It grants no Sentinel or root authority, and
every root step stays on Path A.

Compare storage, service and runtime custody with the owner's known layout.
Require separate TEST roots and claims, a read-only golden, and private runtime
paths. An unresolved bind alias, shared writable path, foreign service
registration, or overlapping static workload closes preflight. Leave existing
static VMs, their backups, the Windows v1 pin and unrelated services outside
the maintenance scope. Keep TEST publishing off.

[util-linux findmnt](https://man.archlinux.org/man/findmnt.8.en) ·
[GNU stat](https://man.archlinux.org/man/stat.1.en) ·
[GNU nproc](https://man.archlinux.org/man/nproc.1.en) ·
[procps free](https://man.archlinux.org/man/free.1.en) ·
[Linux cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)

## Recovery and later authorization

The [Step 6 qualification runbook](sentinel-step6-runbook.md) drafts the
card-by-card plan and lists the owner decisions it still needs. It authorizes
nothing.

Before proposing an update, identify a known-good rollback target with a
previously verified build, matching unit and hardening drop-in, compatible
configuration and state, and prior evidence that the standalone service
returns to its known state. Keep protected recovery inputs local. Confirm a
maintenance window and a usable owner recovery path independent of the
management link being used for the update. Leave recovery `unknown` if a
known-good target, compatibility, or local recovery is missing. Any reviewed
rollback must be scoped to the exact TEST change. It must account for attributable child
processes and claims before restoring service and preserve anything with
uncertain custody.

1. **Prepare the candidate.** Verify read-only inventory and the known-good
   rollback target. Pin a CI-green reviewed build and manifest covering
   arxd and its unit, QEMU, qemu-img, runtime dependencies, firmware CODE and
   initial VARS, Ubuntu installer ISO and kernel/initrd, recipe, seed and
   arx-guest. Record version and digest pins plus read-only golden custody
   when applicable.
2. **Install or update with TEST dispatch closed.** When the candidate needs
   installation to produce its own confinement evidence, use a separately
   authorized Path A step. Verify the candidate service and pinned inputs
   before progressing. The readiness form grants no update authority.
3. **Qualify the installed candidate.** Use the separately reviewed LH-02
   pause-only qualifier and LH-03 storage qualification to verify KVM,
   confinement, hard storage caps and reserves on that candidate. Obtain
   separate authorization for any required root step. Open TEST admission
   only after the matching evidence passes, then proceed to LH-07.

For a needed root step, [ADR 0088](adr/0088-homelab-agent-sudo-via-secret-cards.md)
and [ADR 0092](adr/0092-linux-test-vm-hosts.md) require a separate owner decision
and independently reviewed, scoped, hash-pinned Path A block, with a rollback
plan. The historical six-step grant covers only its named steps. Before any
reviewed, separately authorized Path A card opens, the coordinator must have the
owner type `Authorized` in that exact Sentinel execution thread. Follow the ADR
handoff to the babysitter when a card is created. Use one expiring one-use card
at a time, verify the block hash on the host, record the exit and sudo-cleared
proof, and stop on failure. Route any proposed `pacman -Syu` to the owner first.
This checklist provides no privileged command or package transaction.

## Redacted preflight evidence template

Replace `unknown` only with a fact backed by the operator's local record. Keep
the UTC time and reviewed source commit with the sample. Record each check's
exit code if observed, while retaining the detail needed to resolve any refusal
in the private record. Use `unknown` for checks that were skipped.

```text
observed_utc=unknown
reviewed_source_commit=unknown
approved_host_match=unknown
platform_and_arch=unknown
kernel_and_systemd_versions=unknown
package_inventory_match=unknown
candidate_manifest_qualified=unknown
unit_manager_state=unknown
installed_artifacts_and_hardening_match=unknown
on_disk_daemon_and_unit_generation_match=unknown
loaded_start_and_post_stop_match=unknown
standalone_owner_identity_and_socket_match=unknown
local_client_route=unknown
runtime_mount_and_ancestry=unknown
configuration_mount_and_ancestry=unknown
state_mount_and_ancestry=unknown
installed_directory_present=unknown
writer_manifest_present=unknown
protected_stage_and_storage_checks=unknown
enrollment_record_and_acl=unknown
service_directory_and_listener_acls=unknown
owner_runtime_match=unknown
registration_directory_and_listener_match=unknown
authenticated_installed_handshake=unknown
kvm_login_visibility=unknown
kvm_loaned_access=unknown
kvm_confined_child_access=unknown
kvm_paused_qemu_witness=unknown
data_mount_match=unknown
filesystem_type=unknown
available_bytes_and_inode_headroom=unknown
hard_disk_cap_qualified=unknown
aggregate_charge_and_outer_disk_reserve=unknown
observed_unit_limits=unknown
qualified_child_limits=unknown
owner_cpu_and_ram_reserve=unknown
owner_idle_observation=unknown
static_workload_separation=unknown
publishing_disabled=unknown
known_good_rollback_and_local_recovery=unknown
check_exit_codes=unknown
preflight_disposition=unknown
```

## Installed acceptance receipts

Use these records only during the separately authorized
[installed journey](linux-hosts-plan.md#acceptance-record). Hosted paired NSS
boots, an LH-06 preflight and a pause-only KVM check cannot establish LH-07
or LH-08. Both remain **unverified on real hardware**.

Keep the original VM, operation, process and boot identifiers in the private
record. Compare them there and share only the outcomes below, UTC times,
elapsed times, exit codes and non-sensitive build and input pins. Use
`unknown` for missing evidence and `refuse` for a mismatch. Neither counts
as a pass. Record the reviewed source commit and the installed build and
input manifest digests with each receipt.

| Receipt | What to check on Sentinel | What to record separately |
| --- | --- | --- |
| LH-07 first boot | Through the installed local MCP route in Claude Code, compare the admitted TEST tools with the expected set. Create a fresh Ubuntu TEST VM. Match the running QEMU process to the pinned executable and the create operation. | Tool-set match, create outcome, KVM use by that process, and fresh guest readiness tied to this VM and first boot. |
| LH-08 restart | Through the same route, observe the LH-07 VM stopped before restarting it. Compare the restarted VM and boot with the first receipt. | Stopped observation, restart outcome, same VM, distinct boot, and fresh guest readiness for the restart operation. |
| LH-08 cleanup | Account only for children, allocations and durable claims attributable to this TEST run. Preserve anything with uncertain custody. | Child release, disposition of TEST allocations, claims closed or retained for recovery, and collision status. |

A QMP connection can establish transport while the guest is still unavailable.
Leave guest readiness unknown without a response tied to the current boot.
If the restart returns the first boot's response, record a freshness refusal
even when the VM matches. Keep the cleanup receipt separate so a successful
restart cannot hide an outstanding claim.
