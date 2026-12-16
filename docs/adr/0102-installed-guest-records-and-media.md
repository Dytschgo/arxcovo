# 0102 Installed Linux TEST guest records and media

Status: Proposed, ready for independent Astra ADR review and acceptance
(amended 2026-12-16 per Dylan's Option 1, Modified Path 2). Acceptance takes
effect only when that review passes. It is not accepted before then.

Proposed for Step 5 B02, 2026-12-16. Extends ADR 0100. Installed Linux host
paths, observer integration, fs-verity on Sentinel filesystems, KVM, `LH-07`
and `LH-08` remain **unverified on real hardware**.

## Owner decision: Option 1, Modified Path 2 (2026-12-16)

Dylan decided on 2026-12-16:

- The `linux-test-guest.v1` observation publisher is an explicit **Step 6
  external host dependency**. It covers ten minutes of continuous owner
  inactivity, cgroup outstanding-demand accounting and Linux network probe
  receipts. Its [contract](#publisher-contract) is part of this ADR.
- **B02-B.** The [in-repo confined writer](#seed-fs-verity) seals the seed
  with fs-verity. Nothing outside it changes the seed after the copy.
- The Step 6 runbook has a [gate](#step-6-runbook-gate): it names who provides
  the publisher on Sentinel and how.

This decision grants no authority to run anything on Sentinel and no root
authority. The
[Option 2 shipping credential-history gate](0101-limited-root-service-handshake.md#step-5-shipping-credential-history-gate-option-2-2026-12-16)
and the [Path A](0088-homelab-agent-sudo-via-secret-cards.md) rules are
unchanged.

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
accounting or completed network probes on their own. An external publisher
writes them to one record, `linux-test-guest.v1`, in the stage-pinned state
directory. The service only reads it. The actor cannot select a path or replace
any of these values in a request.

This repository has no installed writer for the record and no surface that
exports the private facts the writer must echo. Both are Step 6 dependencies.
The integration test supplies observations and measurements only in its
fixture. No shipping, child, networking or KVM qualification follows from the
tests.

## Publisher contract

### (a) Trusted publisher identity

The publisher is a root-owned host observer: UID 0 and GID 0, separate from
the unprivileged owner-role actor and from the workload cgroups, running
outside the guest and outside actor control. The Step 6 Sentinel runbook MUST
name the exact service unit or reviewed artifact.

The observer MUST NOT be granted unrestricted access to protected service
state: SQLite journals, authority sockets or private keys. UID 0 alone does
not enforce this, so the runbook MUST state the confinement that does.

The pinned state directory is itself protected state, and replacement under
(e) needs create and rename rights in it. Ordinary file modes and a writable
directory grant cannot limit those rights to the record's names. The runbook
MUST therefore state the mechanism that limits publication to the temporary
file and `linux-test-guest.v1`, for example a minimal reviewed publishing step
separated from sampling. Without such a mechanism, Step 6 stops and returns to
the owner.

### (b) Authenticated source of private boot and writer facts

The record echoes private binding facts: stage digest, accepted scope
identity, writer grant, replay query, boot epoch, hierarchy, peak, validity
and endpoints, along with `activity_source` and `seed_verity_measurement`.
The publisher MUST obtain them from one of:

- an authenticated, read-only, root-custody surface exported by the
  supervisor; or
- an authenticated stage and activation handoff defined for Step 6.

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
on-demand design that cannot do that is not sufficient.

Across refreshes the publisher tracks ten minutes of continuous owner
inactivity and the current outstanding cgroup demand across reservations. Any
activity, restart or observation gap restarts the continuity interval. It
never claims time it did not observe.

### (d) Fields, order and stability

The record is at most 4096 bytes in the existing guest record codec:
little-endian integers, one-byte option tags and no trailing bytes. Times use
the host `CLOCK_MONOTONIC` that the service reads. This amendment adds no
field and widens no wire format, under the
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
| 17 | `network_receipt` (optional) | sampled each refresh |

"Stable" means unchanged for one boot and activation. `hierarchy`, `peak` and
`validity` are observed values, but the reader builds them into the binding and
requires the same binding on every later read. The publisher MUST repeat them
byte for byte within one attempt, or that attempt refuses.

#### Capture time

The earliest actual capture time MUST survive final authorization and watchdog
expiry. `monotonic_capture_time` is the earliest capture of any sample in the
record. When `idle_evidence` is present, its `source_capture` MUST carry that
same instant. No reader or actor may replace a source capture with a later
time of its own.

The wire carries no capture time for the host and storage samples. It does
carry the idle source capture, which the actor includes in the earliest
capture and watchdog deadline.

**Open code gap.** The Step 5 code does not yet enforce this requirement for
host and storage samples. It reads the record separately for successive
samples and stamps the host snapshot with its own clock. Those samples can
come from an older record than the carried idle capture. Close this within the
existing wire before TEST opens. If that is not possible, return to the owner
under the stop rule.

### (e) Replacement

For each publication the publisher MUST:

1. write the complete payload to a temporary file in the same root-owned,
   stage-pinned state directory;
2. set mode `0400`, owner `root:root`, link count 1, and no extended or default
   ACL;
3. `fsync` the file;
4. atomically `rename` it over `linux-test-guest.v1`;
5. `fsync` the parent directory.

It never truncates or partly rewrites the published file.

The reader opens beneath the pinned directory with `openat2`, without symlink
or cross-mount traversal. It requires a regular file, mode `0400`, the service
UID (0), link count 1, at most 4096 bytes, and a parent owned by that UID and
not group- or other-writable. It refuses a read during which the name was
replaced. The current reader does **not** check the group or ACLs. Those remain
publisher obligations.

### (f) Fail-closed handling

Each of these MUST refuse binding and release, with no dependent media:

- a missing record;
- a capture that is stale, measured from the earliest actual capture (five
  seconds or older);
- a truncated, oversized or malformed record;
- the wrong owner, group, mode or link count;
- mismatched binding fields;
- an unauthenticated observation.

Authentication here is root-only write custody plus the binding match. The
record carries no signature. As (e) states, the current reader cannot detect a
wrong group or ACL, so it does not yet meet that part of the refusal list on
its own.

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

Identity, byte pin, `FS_IOC_MEASURE_VERITY` and storage usage are then
revalidated. No external process changes the seed after the copy. The publisher
only echoes the measurement.

**Not implemented.** The current preparation copy does not enable verity, so it
does not establish the measurement. If sealing needs a frozen line, a wider
privilege or a wire change, the ADR 0101 stop rule applies.

## Step 6 runbook gate

Before first boot, the Step 6 runbook MUST concretely state:

- **who** provides the `linux-test-guest.v1` publisher on Sentinel: a separate
  reviewed artifact in this repository or a named existing host tool;
- **how**: its install steps, and every Path A one-use secret card they need;
- the source of the facts in (b), and the confinement and publication mechanism
  in (a).

An unspecified "external" dependency at first boot does not pass this gate. If
the publisher needs a new subsystem, or an ADR beyond 0102, escalate to Dylan
first.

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
