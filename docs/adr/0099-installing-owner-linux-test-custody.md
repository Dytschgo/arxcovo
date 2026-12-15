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
