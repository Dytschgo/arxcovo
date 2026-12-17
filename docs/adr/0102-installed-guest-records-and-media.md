# 0102 Installed Linux TEST guest records and media

Status: **Accepted (2026-12-16, per Dylan Option 1 & Codex Astra R2 PASS `#1020`,
amended 2026-12-16 for Dylan E2 Option B)**. The R2 review covered the text merged in
#1020. The [E2 amendment](#owner-decision-d3-2026-12-16) is reviewed with the change
that adds it.

Written for Step 5 B02, 2026-12-16. Extends ADR 0100. Installed Linux host
paths, observer integration, fs-verity on Sentinel filesystems, KVM, `LH-07`
and `LH-08` remain **unverified on real hardware**.

## Owner decision: Option 1, Modified Path 2 (2026-12-16)

Dylan decided on 2026-12-16:

- The `linux-test-guest.v1` observation publisher is an explicit **Step 6
  external host dependency**. It covers ten minutes of continuous owner
  inactivity, cgroup outstanding-demand accounting and Linux network probe
  receipts. Its [contract](#publisher-contract) is part of this ADR. *Who provides
  it was superseded by [D3](#owner-decision-d3-2026-12-16).*
- **B02-B.** The [in-repo confined writer](#seed-fs-verity) seals the seed
  with fs-verity. Nothing outside it changes the seed after the copy.
- The Step 6 runbook has a [gate](#step-6-runbook-gate): it names who provides
  the publisher on Sentinel and how.

This decision grants no authority to run anything on Sentinel and no root
authority. The
[Option 2 shipping credential-history gate](0101-limited-root-service-handshake.md#step-5-shipping-credential-history-gate-option-2-2026-12-16)
and the [Path A](0088-homelab-agent-sudo-via-secret-cards.md) rules are
unchanged.

## Owner decision: D3 (2026-12-16)

Dylan decided later on 2026-12-16:

- **E1.** The publisher is a reviewed artifact in this repository, and `arxd` gets
  an authenticated read-only export of its boot facts.
  [ADR 0103](0103-installed-guest-observation-publisher-and-handoff.md) defines both.
- **E2, Option B.** The record moves into a dedicated root-owned
  [`guest/` subdirectory](#a-trusted-publisher-identity) of the state directory.
- **E3.** ADR 0103 defines
  [owner activity](0103-installed-guest-observation-publisher-and-handoff.md#owner-activity-e3)
  on a headless host.

E4, E5 and WM-Direct, the private producers and how the service reaches them, are
[ADR 0104](0104-installed-p0-manager-socket.md). Option NR-A, the source of the
network receipt, is
[ADR 0103](0103-installed-guest-observation-publisher-and-handoff.md#pre-reserve-network-qualification-option-nr-a).
D3 grants no authority to run anything on Sentinel and no root authority.

## Decision 1A Addendum (2026-12-17)

Dylan approved **Decision 1A** on 2026-12-17. The full text is
[ADR 0101's addendum](0101-limited-root-service-handshake.md#decision-1a-addendum-2026-12-17-owner-approved-split-pre-p3-readiness-from-live-test-vm-admission).

- Pre-P3 storage and golden readiness is decoupled from live TEST VM admission.
- The logind inactivity sampler starts before P0 is consumed.
- The full `VmPolicy` (16 GiB owner RAM reserve, CPU halving and 10-minute logind idle)
  stays enforced on every TEST VM create and start. There is no trace-only weakening.

No privilege or security boundary changes. The installed paths remain **unverified on real
hardware**, and this addendum grants no authority to run anything on Sentinel and no root
authority.

## Authority and lifetime

At P3 the existing accepted peer witness, P1 writer and exact store bind a
service ledger. The enrolled principal and owner IDs have to agree. The
service selects the VM and boot from its original call and resolves the
scoped VM, Start outbox and boot intent, current unreleased run, prepared
clone, charge and sealed golden in private state. The installed claim is the
allocation scope. Its preparation operation is a separate key. Legacy
allocation identities are valid only outside installed VM associations.

The service holds generation and release authorization across record
collection, storage work and the bounded descriptor write. A weak reference
to the published runtime keeps a provisional or retired session closed.
Start and Stop also require the original registered grant for that boot,
kind and activation. Inside release authorization, nested store access
uses a nonblocking connection attempt to avoid reversing lock order.

## External observations

The stage, database and writer cannot attest owner activity, current cgroup
accounting or completed network probes on their own. A publisher outside the
service writes them to one record, `linux-test-guest.v1`, in the `guest/`
subdirectory of the stage-pinned state directory
(`state_dir/guest/linux-test-guest.v1`). The service only reads it. The actor
cannot select a path or replace any of these values in a request.

The publisher and the surface that exports the private facts it echoes are
designed in [ADR 0103](0103-installed-guest-observation-publisher-and-handoff.md)
and implemented in [#1030](https://github.com/Dytschgo/arxcovo/pull/1030),
together with the `guest/` reader path. The integration test supplies
observations and measurements only in its fixture. No shipping, child,
networking or KVM qualification follows from the tests; installed behavior is
**unverified on real hardware**.

## Publisher contract

### (a) Trusted publisher identity

The publisher is a root-owned host observer: UID 0 and GID 0, separate from
the unprivileged owner-role actor and from the workload cgroups, running
outside the guest and outside actor control. ADR 0103 names the artifact and
unit, and the Step 6 Sentinel runbook MUST name the exact installed bytes.

The observer MUST NOT be granted unrestricted access to protected service
state: SQLite journals, authority sockets or private keys. UID 0 alone does
not enforce this.

The state directory also holds the storage layout records that recovery reads,
and replacement under (e) needs create and rename rights in the record's
directory. The record therefore has its own directory, `guest/`, which MUST be:

- a directory directly inside the stage-pinned state directory;
- mode `0700`, owner `root:root`, with no extended or default ACL;
- on the same filesystem and mount as the state directory. It is **not** a
  separate mount, because the reader refuses cross-mount resolution
  (`RESOLVE_NO_XDEV`).

The installer creates it before the publisher starts.

**What the kernel enforces.** The mode keeps every non-root process out. It does
not confine a UID 0 publisher, which also owns the state directory. The
publisher's unit MUST therefore see `guest/` as its only path into the state
directory, through its own
[mount namespace](0103-installed-guest-observation-publisher-and-handoff.md#confinement).
The kernel then gives the publisher's atomic temporary and rename writes no way
to reach the storage layout records. The bind mount exists only in the
publisher's namespace, so the reader still sees one mount. If the Step 6 host
cannot apply this confinement, Step 6 stops and returns to the owner.

### (b) Authenticated source of private boot and writer facts

The record echoes private binding facts: stage digest, accepted scope
identity, writer grant, replay query, boot epoch, hierarchy, peak, validity
and endpoints, along with `activity_source` and `seed_verity_measurement`.
The publisher MUST obtain them from one of:

- an authenticated, read-only, root-custody surface exported by the
  supervisor; or
- an authenticated stage and activation handoff defined for Step 6.

ADR 0103 selects the first, as its
[export socket](0103-installed-guest-observation-publisher-and-handoff.md#supervisor-boot-fact-export).

Both sources MUST authenticate the producer and handoff to the publisher for
the current stage, activation, selected boot and writer epoch, including all
post-selection facts such as `replay_query`, `boot_epoch`, `activity_source`
and `seed_verity_measurement`. Matching a stage alone cannot prove upstream
provenance of later boot facts, and reader-side binding checks under §(f) do
not substitute for upstream authentication. If that provenance cannot be
verified for the current stage, activation, selected boot and writer epoch,
the publisher MUST refuse publication and the service MUST refuse release.

The publisher MUST NOT take any of these facts from untrusted actor input.
Neither source may expose the writable database or socket custody to the
observer, and supplying `activity_source` and `seed_verity_measurement`
through the authenticated handoff ensures the observer does not open clone
storage.

Replay query, boot epoch and other boot facts exist only after the service has
selected that boot. A handoff written only at stage time cannot supply them.
The record binds one boot, so this contract does not serve concurrent boots.

### (c) Refresh cadence

The reader refuses a capture that is five seconds old or older. The publisher
MUST refresh faster than that: periodically, at an interval of at most one to
two seconds, or on demand immediately before Start or Stop admission. Either
way the five-second window is the hard bound. Running checks read the record
too, so publication continues for as long as the boot needs live evidence. An
on-demand design that cannot do that is not sufficient. ADR 0103 selects the
periodic form.

Across refreshes the publisher tracks ten minutes of continuous owner
inactivity and the current outstanding cgroup demand across reservations. Any
activity, restart or observation gap restarts the continuity interval. It
never claims time it did not observe. ADR 0103 defines
[what counts as activity](0103-installed-guest-observation-publisher-and-handoff.md#owner-activity-e3).

### (d) Fields, order and stability

The record is at most 4096 bytes in the existing guest record codec:
little-endian integers, one-byte option tags and no trailing bytes. Times use
the host `CLOCK_MONOTONIC` that the service reads. This amendment adds no
field and widens no record format, under the
[ADR 0101 stop rule](0101-limited-root-service-handshake.md#stop-rule-for-both-exceptions)
(lines 2061–2069).

| # | Field, in reader order | Stability |
|---|------------------------|-----------|
| 1 | `version` = 1 | stable |
| 2 | `stage_digest` | stable |
| 3 | `accepted_scope_identity` | stable |
| 4 | `writer_grant` | stable |
| 5 | `replay_query` | stable |
| 6 | `boot_epoch` | stable |
| 7 | `monotonic_capture_time` | sampled each refresh |
| 8 | `hierarchy` | sampled; held for an attempt |
| 9 | `peak` | sampled; held for an attempt |
| 10 | `validity` | sampled; held for an attempt |
| 11 | `endpoints` | stable |
| 12 | `activity_source` | stable |
| 13 | `seed_verity_measurement` | stable |
| 14 | `host_sample` | sampled each refresh |
| 15 | `storage_sample` | sampled each refresh |
| 16 | `idle_evidence` (optional) | sampled each refresh |
| 17 | `network_receipt` (optional) | held from one qualification; checked on every read |

"Stable" means unchanged for one boot and activation. `hierarchy`, `peak` and
`validity` are observed values, but the reader builds them into the binding and
requires the same binding on every later read. The publisher MUST repeat them
byte for byte within one attempt, or that attempt refuses.

#### Capture time

The earliest actual capture time MUST survive final authorization and watchdog
expiry. `monotonic_capture_time` is the earliest capture of any live sample in the
record. When `idle_evidence` is present, its `source_capture` MUST carry that
same instant. No reader or actor may replace a source capture with a later
time of its own.

`network_receipt.issued` is not one of these captures. Admission
([`evidence.rs`](../../crates/arxd/src/vm/linux_test_admission/native/evidence.rs),
[`linux_test_admission.rs`](../../crates/arxd/src/vm/linux_test_admission.rs))
leaves it out of the five-second freshness window, and both the deadline and the
watchdog include the receipt's `expires`. An eight-day receipt therefore works with
fresh live samples. The publisher owns the rule that `issued` is no later than
`monotonic_capture_time`
([ADR 0103](0103-installed-guest-observation-publisher-and-handoff.md#receipt)).
The reader's issuance check in `installed/files.rs` covers the binding validity,
not the receipt.

The wire carries no capture time for the host and storage samples. It does
carry the idle source capture, which the actor includes in the earliest
capture and watchdog deadline.

**B02-A landed** in [#1021](https://github.com/Dytschgo/arxcovo/pull/1021)
(`df8ca7257`), with no wire widening. The idle source capture is bounded by the
record's `monotonic_capture_time`. Admission reads idle evidence first and
stamps the host and storage snapshot with that instant instead of its own
clock. The installed producer refuses a capture earlier than one it has already
accepted. This is covered by hosted tests only.

### (e) Replacement

For each publication the publisher MUST:

1. write the complete payload to a temporary file in `guest/`;
2. set mode `0400`, owner `root:root`, link count 1, and no extended or default
   ACL;
3. `fsync` the file;
4. atomically `rename` it over `guest/linux-test-guest.v1`;
5. `fsync` `guest/`.

It never truncates or partly rewrites the published file.

The reader opens `guest` beneath the pinned state directory with `openat2`,
without symlink or cross-mount traversal. It requires a directory owned by the
service UID and GID (0), mode exactly `0700`, with no access or default ACL. It
then opens the record beneath `guest/` the same way. It requires a regular
file, mode `0400`, the service UID and GID, link count 1, no access ACL and at
most 4096 bytes. It refuses a read during which the name was replaced. It never
falls back to `state_dir/linux-test-guest.v1`. The state directory keeps the
existing pinned-identity and not-group- or other-writable checks.

**Code gap closed** in [#1030](https://github.com/Dytschgo/arxcovo/pull/1030): the
[reader](../../crates/arxd/src/vm/linux_installed/journal/records/installed/files.rs)
now opens the record through `guest/`. Installed behavior is **unverified on real
hardware**.

### (f) Fail-closed handling

Each of these MUST refuse binding and release, with no dependent media:

- a missing record or `guest/` directory;
- a `guest/` directory with the wrong type, owner, group, mode, ACL or mount;
- a capture that is stale, measured from the earliest actual capture (five
  seconds or older);
- a truncated, oversized or malformed record;
- the wrong owner, group, mode, ACL or link count;
- mismatched binding fields;
- an unauthenticated observation.

Authentication here is root-only write custody plus the binding match. The
record carries no signature.

A missing optional `idle_evidence` or `network_receipt` closes that individual
check. Current admission checks require both, so neither absence permits a
guest to run. Per-evidence checks still apply to values that are present.

## Seed fs-verity

The seed MUST have a matching fs-verity measurement. The in-repo confined
writer
([`prepare_create.rs`](../../crates/arxd/src/vm/linux_storage/native/effects/prepare_create.rs))
owns sealing with `FS_IOC_ENABLE_VERITY`. It seals before `0400` publication
and checkpointing, which keeps the exclusive writable-anchor custody of
[ADR 0100](0100-linux-test-v1-composition-and-userspace-producers.md) (lines
978–982). The kernel requires that no writable descriptor remains and that the
caller still has write permission on the file, so the writer closes its
writable descriptor and seals through a read-only one before removing the
write mode
([kernel documentation](https://docs.kernel.org/filesystems/fsverity.html)).

**B02-B landed** in [#1021](https://github.com/Dytschgo/arxcovo/pull/1021)
(`df8ca7257`, [`seed.rs`](../../crates/arxd/src/vm/linux_storage/native/effects/prepare_create/seed.rs)).
The writer checks identity, size, byte pin and `FS_IOC_MEASURE_VERITY` against a
digest derived from the source before it checkpoints the leaf. A failure removes
only its own uncheckpointed leaf. No external process changes the seed after the
copy. The publisher only echoes the measurement. Real fs-verity on Sentinel
filesystems is **unverified on real hardware**. If sealing needs a frozen line,
a wider privilege or a wire change, the ADR 0101 stop rule applies.

## Step 6 runbook gate

Before first boot, the Step 6 runbook MUST concretely state:

- **who** provides the `linux-test-guest.v1` publisher on Sentinel: the ADR 0103
  artifact, at a pinned digest;
- **how**: its install steps, including `guest/`, and every Path A one-use
  secret card they need;
- the source of the facts in (b), and the confinement and publication mechanism
  in (a).

An unspecified "external" dependency at first boot does not pass this gate. The
new subsystem was escalated to Dylan and approved as E1. A further subsystem or
ADR needs a new escalation.

## Storage

Restart admission reopens the released pair under the prior boot proof.
Once the new boot has a durable reservation, helper operation 14 transfers
the writable pair and read-only seed from that same prepared slot. The
supervisor checks the reservation and slot before and after transfer.
The helper closes its copies before its completion receipt. No database
transaction spans helper IPC.

Both guest media and disposal use a synchronous rendezvous with the worker.
A caller that times out before acceptance cannot leave a runnable request.
After acceptance, authorization stays held through completion. Disposal
uses the existing expiry owner, closure and settlement checks. The outer
reply can only confirm the durable receipt. Lost or disputed custody retains
the charge.
