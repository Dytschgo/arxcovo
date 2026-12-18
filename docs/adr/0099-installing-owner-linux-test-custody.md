# 0099 Installing-owner Linux TEST custody

Status: Accepted (Step 4, 2026-12-15; amended by
[ADR 0100](0100-linux-test-v1-composition-and-userspace-producers.md) and
[ADR 0101](0101-limited-root-service-handshake.md)). Promoted from
`Proposed for independent review` at Step 4, as ADR 0100 requires. No decision
below changed. Acceptance records the design only. Installed admission, KVM,
storage enforcement, Sentinel, LH-07 and LH-08 remain **unverified on real
hardware** until Step 6 Path A qualification, and the production `TEST` launch
gate stays closed. Slice F-2a-qualifier implements the private qualifier port
on Linux x86-64 LP64 GNU and musl. Installed selection and dispatch remain
dormant pending Steps 5 and 6.

> **Amendment (ADR 0100, 2026-12-09).** Besides the actor-side
> `InstalledIssuer::scope`, the service may mint `InstalledOwnerScope` through
> one witness, `InstalledOwnerScope::attest_accepted(&ActorSession)` in
> `owner_custody.rs`. It uses only the service's own immutable
> `owner-enrollment.v1` and a live `SO_PEERCRED` check on the accepted actor
> socket. It runs after `route.accept()` and before any qualify, create or
> guest-birth request is served. Its only caller is the `pub(crate)`
> `ServiceLedger::attested`, and the scope never leaves `crate::vm`.
> `owner_custody/native/*` stays unchanged, and
> the authority-fence probes and census are extended. The service–actor route
> gains bounded `Produce` and `Media` verbs for guest producers and media.
> See ADR 0100 Decisions 2–4. [Amended by ADR 0101](0101-limited-root-service-handshake.md).

## Installed identity and trust

Use the eligible non-root installing login and confirmed local primary group
under [ADR 0091](0091-linux-owner-account-service-profile.md) and
[ADR 0094](0094-installing-owner-execution-accounts.md). The confined service
keeps protected authorization and ledger authority. A manager-started custody
actor uses the owner login, directly creates and waits for its own child, and
reports through an authenticated internal route. A storage worker may use that
same login with the protected, temporary claim-group grant under
[ADR 0096](0096-linux-test-storage-custody.md). Requests cannot choose roles or
credentials.

Trust the installing owner to refrain from deliberate interference. Linux
ordinarily lets that login manipulate its writable files and signal same-UID
processes where allowed. Guest code, untrusted inputs, other OS principals,
competing daemons and unauthorized writers stay outside the control plane.
A detected anomaly revokes authority even when it involves the owner UID.
Protected service state and credentials stay inaccessible to the workload.
The same-UID exclusion language in the LH-07 package needs reviewed amendment
before owner submission.

On acceptance, this decision supersedes the general same-UID exclusion
requirement and the `Rights::Confined` variant in lines 48–54 of
[ADR 0098](0098-linux-test-custody-adapter-prerequisites.md#L48-L54).
`Rights::InstallingOwner` requires an attempt-bound proof of the installed
workload restrictions. ADR 0098's guest isolation, protected service
state, enforcing writer domain and quota observer, and exclusion of
competing leaf writers and signals still apply.

The protected enrollment revision binds the service and actor invocations,
their executable and live process identities, boot and namespace identities,
the writer epoch and the installed workload policy generation. The owner
child must match all four UID and GID slots, have no supplementary groups,
have `NoNewPrivs` set and use fair scheduling. Independently verify each of
`CapInh`, `CapPrm`, `CapEff`, `CapBnd` and `CapAmb` as zero on every
workload thread. The confined service inherits a nonempty bounding set and
lacks the rights to empty it. Start the separate actor with an empty
bounding set, zero ambient and supplementary rights and NNP from birth.
The installing login must be able to open KVM in that context. [Amended by ADR 0101](0101-limited-root-service-handshake.md).

An installed workload policy must stay effective across bootstrap and QEMU
execs and worker threads. It prevents credential changes, elevation, scheduler
and affinity escape, cgroup or namespace mutation, and workload access to
writer descriptions or control-plane sockets. The actor has only the
delegated placement rights required by [ADR 0097](0097-linux-clone3-cgroup-spawn.md),
including migration permission at the common ancestor. Qualification binds
the actual installed policy and its generation to the original attempt.
Missing provenance refuses new authority. Previously recorded evidence and
terminal receipts retain their original interpretation.

## Birth, qualification and release

The journal records reservation and clone intent before the exact held leaf
receives a child through `CLONE_INTO_CGROUP | CLONE_PIDFD`. Hold the enrolled
hierarchy and writer permit. Check CPU and cpuset delegation and read back
CPU quota, period and burst, effective cpuset, pids, memory and swap. Check
ancestor demand and outstanding claims while retaining at least half the
CPU and 16 GiB RAM for the owner. Bind the checked CPU policy to the journal
generation. Pin QEMU and SeaBIOS with both byte and fs-verity evidence under
[ADR 0095](0095-held-qemu-assets-for-linux-qualification.md).
Independently pin the bootstrap and both loaded executable closures.
[Clarified by ADR 0100 (X06, 2026-12-18)](#x06-addendum-2026-12-18).

Inherit one unnamed `SOCK_SEQPACKET` endpoint as bootstrap fd 0. The
authenticated record path binds its socket cookie, original pidfd, kernel
sender PID and credentials, attempt, challenge, generation and fixed
manifest. Stage the protected enrollment before clone and close the
parent's duplicates of the child endpoint after clone. Observe earliest
membership, birth and executable before sending the setup descriptors.
The bootstrap normalizes its signals, validates its installed context,
checks KVM API 12 and installs the persistent qualifier KVM_RUN denial.
The journal commits Go intent before the single authenticated send.
Separate the qualifier's filter from the guest's workload policy and
separate private pre-exec endpoints from live post-exec peer evidence.

Verify the held QEMU, loaded closure, original QMP fd 0/1 peer and held
BIOS fd 3, including independent observation of BIOS consumption. Give a
short-lived observer the sole QMP endpoint. With the qualifier filter
still effective, confirm KVM is present and enabled and QEMU is paused
in prelaunch. Re-observe the original process and its execution evidence
after the QMP result. A guest still needs its own paused QMP and guarded
resume gate under [ADR 0098](0098-linux-test-custody-adapter-prerequisites.md).
[Clarified by ADR 0100 (X06, 2026-12-18)](#x06-addendum-2026-12-18).

The independent installed watchdog owns attempt containment across a
request or actor failure. Hold ambiguous spawn outcomes and any pidfd.
Use cgroup.kill only when the original live child is the sole attributable
member of the exact leaf and there are no descendant cgroups. A foreign
task closes release gates and quarantines the leaf. Signal a known child
only through its original handle under the installed authority. The
direct parent is the sole consuming waiter, caches the terminal result
and journals it before dropping custody. ECHILD without a prior receipt
leaves the charge unconfirmed. Terminal release requires original-leaf
emptiness, closed transports, a finished observer, and durable settlement.
Retain any uncertain custody and charge for reconciliation. After a
reboot, commit a release intent under separately authenticated current
custody, confirm durable absence of the previous attempt's exact anchors,
then release its charge. A prior-boot leaf name confers no authority on
the current boot.
[Clarified by ADR 0100 (X06, 2026-12-18)](#x06-addendum-2026-12-18).

## Installed acceptance

Slice F-2b must supply the authenticated installed route, qualified actor,
workload restrictions, persistent anchors and independent watchdog. The
actor holds kernel child custody while the service retains protected
ledger authority. The stock installed profile cannot establish these
prerequisites. Storage qualification also requires the ext4 group-quota
observer and coherent Btrfs metadata witness from ADR 0096.

Linux runtime, KVM, delegated cgroup2, mounted storage, first VM boot and
Sentinel are **unverified on real hardware**. A hosted pidfd-only fixture
can exercise a wait or peer binding. It establishes no atomic leaf
placement, installed policy, storage authority or Sentinel readiness.

Slice F-2a-qualifier Part 1 delivers the installing-owner custody proof types,
visibility fence and portable supervisor recovery/settlement invariants. Slice
F-2a-qualifier Part 2 adds the dormant native Linux qualifier adapter
(`NativeQualifierHost`) and its opt-in delegated test suite
(`linux_kvm_paused/native/tests/delegated.rs`). Those opt-in delegated tests
use a held test ELF that serves the qualifier's QMP exchange without KVM: run
the Linux `arxd` test binary with
`linux_kvm_paused::native::tests::delegated --ignored --test-threads=1`
under the eligible actor profile, setting `ARX_QUALIFIER_TEST_DELEGATION`
to a disposable cgroup2 parent with all four controllers delegated and
`TMPDIR` to executable fs-verity storage with `cc` and `fsverity` on
`PATH`. The new-boot case seeds prior-boot evidence and checks it against
the machine's actual current boot without rebooting the fixture.

## X06 addendum (2026-12-18)

> **Owner decision (2026-12-18, Option 1).**
> [ADR 0100's X06 addendum](0100-linux-test-v1-composition-and-userspace-producers.md#x06-addendum-2026-12-18-installed-qualifier-contracts)
> settles the installed qualifier contracts that this ADR states in general
> terms. Where the wording above is less specific, ADR 0100 governs. Nothing
> here adds a daemon privilege, grant or socket.
> `packaging/linux/50-arxcovo-standard-rights.conf` is unchanged.

**Loaded executable closures.** Each closure follows one pinned rule:
`exe` only.

- **Measurement.** The SHA-256 of the child's verified `/proc/<pid>/exe`. Its
  `ObjectId` equals the held, fs-verity-measured image, and the read is
  bounded by `IMAGE_MAX` (512 MiB).
- **Pins.** The bootstrap closure is `assets.bootstrap.sha256`. The QEMU
  closure is `assets.qualifier_closure`, which must equal
  `assets.qemu.sha256`.
- **Trust boundary.** The loader, shared libraries, QEMU modules and data
  files other than SeaBIOS rely on the root-owned, read-only pinned package
  install. They are not hashed per mapping.

**BIOS consumption.** Observing BIOS consumption means two things:

- fd 3's `ObjectId` equals the held SeaBIOS identity before and after the QMP
  result;
- the QMP observer reports `prelaunch`.

The `fdinfo` offset is not evidence. The Sentinel dress rehearsal must prove
this witness. If it fails, work stops and goes to the owner as a memo. The
check is not weakened.

**Watchdog.** The watchdog writes `cgroup.kill` only when it can prove
exclusivity. It holds a reap exclusion shared with the sole waiter, so the
original child cannot be reaped and its PID cannot be reused. Under that
exclusion it requires all of the following:

- `cgroup.procs` holds only the original child, with no descendants, on two
  samples;
- the original pidfd is live and its start ticks match, checked again after
  the last sample.

Otherwise it writes nothing, quarantines the leaf, and signals the original
child only through `pidfd_send_signal` on the original pidfd.

`cgroup.freeze` is not used, because it does not refuse migration into the
leaf. Cgroup v2 delegation excludes migration by other principals. Migration
by the installing owner is outside the trust boundary stated above.

The watchdog thread dies with the actor. The actor shares `arxd.service` with
its supervisor, so an actor exit does not stop the unit. "Owns attempt
containment across a request or actor failure" therefore means this:

- On actor loss, including after an acknowledged generation revocation, the
  supervisor runs its existing retirement teardown. The teardown kills the
  root-owned `actor/` subtree through its held pin and requires the reap and
  recursive `populated 0`. It is a sequence of bounded waits, not one
  deadline. ADR 0100 contract 6 enumerates them. Their configured wait
  budgets are about 4.1 s to the kill and about 18.1 s to confirmation; these
  are not wall-clock guarantees. An intermediate timeout escalates, while a
  terminal confirmation failure returns an error.
- Until that is proven, the attempt stays charged.
- systemd's unit stop is only a backstop.

No privileged watchdog helper exists, and no authority is added.

**Reboot anchors.** The "previous attempt's exact anchors" are its
`linux_test_qualifier_anchor_v1` row. Every `u64` in the row is stored as an
8-byte big-endian `BLOB`. The row has two classes of column:

- **Compared.** The scope (`host`, `boot`, `invocation`) and plan fields that
  the supervisor journal holds. These are compared against the journal
  record.
- **Not compared.** The bootstrap identity, the receiving peer and the issuing
  writer. These are immutable issuance evidence and are never compared against
  current values.

For an attempt still open across a reboot, `reconcile_anchors` confirms
durable absence and `release_anchors` marks the row released before the
prior-boot charge is released, in the existing new-boot intent order. Some
rows stay `issued` after their attempt's terminal commit: a crash before
housekeeping, or a terminal quarantine, which recovery never revisits. P3
settles those rows itself, but only when the journal record is terminal and
matches the row, and the row's boot differs from the current boot. This path
keeps a quarantine's charge and grants no authority over the old leaf. On the
same boot, a row is released only in one of three cases:

- the live peer has closed every copy of the descriptors;
- the peer's retirement teardown proved its reap;
- ADR 0101's verified predecessor exit holds for a prior service invocation.

Losing a registration alone proves nothing. The third case settles the crash
cut between a terminal commit and housekeeping, and grants no authority over
the old leaf.

Installed P3 replays the qualifier journal and its housekeeping after P3 and
the actor's issuer-ready acknowledgment, and before TEST publication. It
requires that no `issued` row remains.

**Route.** Each `QualifierStep` meets four conditions:

- It runs inside an attempt-bound `OperationContext`.
- It holds a `QualifierTurnoverGuard` against writer turnover for the whole
  RPC. The same guard, bound to the run's recorded writer, is the journal
  permit held through every journal commit. A turnover returns `GateClosed`.
  The custody thread never clears or drains the writer while a guard is
  held. If its final clear times out, it stays fenced, reports the
  retirement as incomplete, and defers the clear until every guard is
  released.
- It receives QEMU, SeaBIOS and bootstrap through one Option B asset response,
  within `MAX_FDS = 6`.
- No database handle or lock crosses to the actor.

Every path in this addendum is **unverified on real hardware** until Sentinel
runs it.
