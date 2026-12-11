# 0101 Limited-root service and installing-owner handshake

Status: Accepted by the owner on 2026-12-11 (D2, Option 1). Implementation and installed
acceptance are pending.

## Decision

For standalone Linux TEST,
**the installing owner's own user runs all workloads; only the arxd service runs as limited root; no extra accounts.**
The confined supervisor owns the release database, ledger and enrollment. The actor, QEMU,
writer and quota observer run with the installing owner's verified credentials. The manager's
existing fixed credential transition ends before a role qualifies. Keep the supervisor's
UID/GID 0, NNP and capability ceiling `0xc1` (CHOWN, SETGID, SETUID). Keep NNP, all five
capability sets empty and the existing exact group rules on every workload thread.

Step 3c-2 stopped because the actor must open a root-owned `0400` record by name. Two other
failures occur on the same route. The supervisor lacks directory access to bind inside the
owner's private runtime, and neither side has the rights needed to inspect the other side's
protected procfs entries. An acceptance test running both peers as one user misses all three
failures.

## (a) Enrollment publication and B2

The one service-written file the owner may read is
`/run/arxcovo/installed/owner-enrollment.v1`. Let `U` be the numeric UID from protected
installation enrollment, verified against the accepted actor. The complete Linux access ACLs
below are sets of raw entries, including the mask. Reject additional entries, even if masked
off. The group-class bits reported by stat encode the mask.
[POSIX ACL semantics](https://man7.org/linux/man-pages/man5/acl.5.html)

| Object | UID:GID | User object | Named user U | Group object | Mask | Other | Stat mode |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Enrollment record | 0:0 | `r--` | `r--` | `---` | `r--` | `---` | `0440` |
| Service listener directory | 0:0 | `rwx` | `--x` | `---` | `--x` | `---` | `0710` |
| Service socket inode | 0:0 | `rw-` | `-w-` | `---` | `-w-` | `---` | `0620` |

1. At each accepted request-lane enrollment, validate the live pair under (c), the P1 epoch
   and the complete fixed 364-byte `ARXENRL1` record. Under the pinned root-owned installed
   directory, serialize publication and create a fresh, exclusive, no-follow temporary inode
   with restrictive permissions. Write the full record. Apply and read back the **entire**
   record ACL on that held inode, including the numeric qualifier. Verify regular type, one
   link, owner/group, exact mode, length, mount and bytes. This must work under the shipped
   `UMask=0077`.
2. Sync the file after writing the ACL. Atomically rename within the held parent, sync the
   parent, and confirm the fixed name still refers to the published inode. Close writable
   descriptions and retain a read-only inode pin and the exact bytes in the accepted session.
   Only then send the request-lane `Enrolled`. If any step or a subsequent lane fails, keep
   TEST closed and retire the session. A record surviving a crash grants no authority.
3. Before minting scope at P3, the B2 service witness independently reopens the fixed name
   relative to the held installed root with no-follow, checks the full ACL against the
   independently enrolled UID on that fd, and repeats the type, ownership, mode, size, link,
   mount, held-versus-named identity and byte checks. A byte-identical replacement fails the
   inode check. Compare decoded fields to the accepted installation, principal, P1 writer
   epoch and fresh evidence under (c). Missing ACL support, failed readback or sync, and
   ambiguous publication all refuse.
4. The actor continues its existing anchored named open and re-read. Its reader already
   accepts `0440` and cannot distinguish ACL shapes that produce that mode. The publisher and
   B2 own that check. **No frozen edit for (a).** Other processes of UID U may read these
   bytes. Possession confers neither a session nor a grant.

## (b) Service listener and private runtime

Bind the three P2 lanes at `/run/arxcovo/installed/service/actor.sock`. The limited-root
service itself creates the listener. Use the directory and socket ACLs above, verify both
through pinned filesystem objects before serving, and require an absent directory default ACL.
Pin the root-controlled ancestry and check names, types, mount and inode without following
symlinks. The socket ACL belongs to the pathname inode. The enrolled owner can traverse the
directory and connect, but cannot list it, create a file, rename or unlink the listener, or
substitute another endpoint. A shared primary group gives no access. Linux requires write
permission on a pathname stream socket to connect.
[Linux UNIX-domain sockets](https://man7.org/linux/man-pages/man7/unix.7.html)

Serialize setup across starts. Remove a stale socket only after establishing the prior service
is fenced and the exact leaf belongs to that deployment. A live listener, unexpected object,
substituted parent or ambiguous owner refuses startup. The manager provisions the separate
owner:primary-GID `0700` directory `/run/arxcovo/installed/runtime` for bootstrap handoffs,
QMP and guest endpoints. Revalidate existing directories on restart. In particular, the
supervisor cannot unconditionally chmod an already owner-owned runtime under its capability
ceiling.

Change `crates/arxd/src/service/linux_test_installed/actor.rs` together at `ACTOR_SOCKET`
(356), `serve` (396–399) and `serve_on` (477–482). Connect every lane to the new listener and
explicitly give `HandoffStager` the pinned owner runtime. Deriving the handoff directory from
the listener's parent would put it in the service directory. Update the corresponding service
bind and restart setup (`authority.rs:188–200`, `actor.rs:548–574`). Authenticate every
accepted connection under (c), including the dedicated authority and control connections.

## (c) Authenticate the process in both directions

**At connect and accept.** Before speaking the application protocol, each side reads
`SO_PEERCRED` and obtains the original peer pidfd from that connected socket with
`SO_PEERPIDFD`. Retain both the socket and the pidfd. Reject exit, hangup, unavailable peer
binding or a credential mismatch. Never reopen a numeric PID to recover a missing handle. For
each lane, match the live peer to the same manager-launched main process, boot and invocation.
A service-created listener and an actor connection made after its final credential transition
are essential to the meaning of those credentials.
[Linux socket implementation](https://github.com/torvalds/linux/blob/v6.18/net/core/sock.c)
and [UNIX peer credentials](https://man7.org/linux/man-pages/man7/unix.7.html)

**Independent evidence.** Query the protected **system** manager using the held process
handle. For example, `GetUnitByPIDFD` returns unit identity and invocation. Compare them with
the root-enrolled role, effective unit definition including drop-ins, exact launch arguments,
expected main process, delegated subgroup and current boot. Membership in the right unit alone
also describes its children. The service verifies the actor after the fixed launcher has
dropped all transition rights. The actor independently verifies the limited-root service
before trusting its preamble or grants. Start ticks remain part of the encoded birth identity.
A live pidfd survives exec, and socket credentials describe connection time. Neither proves
the current image, its continuity, namespaces, final per-thread rights or manager invocation.
[systemd manager API](https://www.freedesktop.org/software/systemd/man/258/org.freedesktop.systemd1.html)

**Producer for the missing facts.** The proposed producer is the
**system manager's fixed role-launch attestor**, confined to read-only evidence for these two
manifest-selected launches. It is part of protected launch/activation, with a private
manager-provisioned channel to each verifier available before P2. It accepts a fresh challenge
for the enrolled pair. It cannot take a caller-selected PID, path, unit, executable or
command, start a workload, mint scope or read the ledger. This contract adds no privileged
daemon. The present writer activation adapter and `systemctl show` do not implement it.

The attestor must pair the manager's original launch handle with the socket-derived handle
while both are live. Bind the final executable actually entered to its held immutable image
and pin the four actual namespace objects (PID, user, cgroup, mount) at launch. Use the
protected fixed launcher to capture the actual namespace descriptors in the launch context and
identify the held executable used for the final exec. Require successful entry of that image
with the verified final thread profile. Bind those facts to the exact effective unit revision,
invocation, start ticks and boot. The namespace identities must agree between the two roles as
required by the existing scope. Similar sandbox directives or identical-looking mount tables
cannot establish that equality.

For each final role verify all four UID/GID slots, supplementary groups, NNP and all five
capability sets across the live thread roster. Compare namespace handles by kernel identity.
The shipped service drop-in uses `PrivateTmp=yes`, `ProtectHome=yes` and `ProtectSystem=full`.
A separately launched actor can see a different mount namespace even when its paths resolve to
the same inodes. If the manager cannot establish the required shared identities while
preserving both profiles, refuse.

Launch facts need a kernel-enforced continuity check through use. The producer must either
fence subsequent exec and namespace changes for the enrolled peer or invalidate its evidence
on every such transition before a successor can act. Cover exec of the same inode and exec
from another thread. Checking the executable inode twice misses a re-exec back into the same
image. One candidate to qualify for the exec check is a per-task, non-inheriting
`remove_on_exec` perf event armed in trusted final-role entry before any application input.
The manager must retain and authenticate the original event, prove removal or thread exit
invalidates its evidence through use, and refuse if the host denies the event. Such an event
supplies neither image provenance nor namespace identity. Do not grant perf capabilities or
change host policy to make it work.
[Linux perf event attributes](https://man7.org/linux/man-pages/man2/perf_event_open.2.html)

The implementation must demonstrate continuity under the existing ceilings while still
allowing the actor's **child** to exec bootstrap/QEMU. Until that guarantee and the namespace
topology are demonstrated, (c) is an implementation blocker.

**At use.** Give each verifier a bounded, versioned, challenge-bound result over its
independent manager channel. Bind it to the pinned pair, effective unit revisions, invocation
and evidence generation. Refuse stale, replayed, incomplete or ambiguous evidence. Recheck the
same handles, unit generation, credentials, namespaces, image continuity and channel liveness
around each witness and at privileged use. Bind frames to the current session, challenge,
lane, sequence and deadline. Verify the actual sender or enforce exclusive custody of the
connected endpoint across fork, exec and descriptor passing. Connection-time credentials do
not identify a later holder. Fence all lanes and grants on replacement, evidence loss or
change. A manager restart requires fresh evidence and a new enrollment.

P2 uses these facts for the publication. The accepted session retains a private read-only
reference to the manager evidence alongside its pinned descriptors. At P3 B2 obtains a fresh
observation through that reference and compares it with the accepted session, decoded record
and service's own live facts. The actor independently makes the reverse comparison on each
`InstalledIssuer::scope` read. Both retain ADR 0100's epoch, installation/principal, policy
and equality checks. Grant fields echoed from the record have one origin. The record, grant
reply, peer environment and caller-supplied descriptors cannot supply independent process
evidence. Keep the fixed `ARXAUTH1` wire, existing child proof and its dedicated stream. Carry
manager evidence separately. Neither verifier reads cross-UID procfs entries for this proof.
Preserve Yama and the installed confinement. No `CAP_SYS_PTRACE`, actor/workload ptrace grant
or DAC bypass is authorized.

## Exact exception to the freeze

All line ranges below refer to base `1f1289745be9060d2bfbfe4ccf9d79963344b4ab`,
**before any code edit**. These are the only editable locations in the frozen actor surface
and directly coupled parent. They apply solely to consuming (c). The path prefix is
`crates/arxd/src/vm/linux_test_admission/owner_custody/`.

| File | Item and permitted base lines | Purpose |
| --- | --- | --- |
| `native/scope.rs` | `KernelScopeObserver::pidfds` field, 78 | Retain original peer and self handles and the private manager evidence source. |
| `native/scope.rs` | `KernelScopeObserver::open_installed`, 82–88 | Select the protected production evidence source. |
| `native/scope.rs` | `KernelScopeObserver::open_for_test`, 96 only | Adapt the existing test-only call to the constructor. |
| `native/scope.rs` | `KernelScopeObserver::open_with`, 98–104, 124–125, 132–145 | Wire the evidence source and socket-bound handle into the observer. Preserve the named enrollment, ancestry, runtime and distinct-process checks. |
| `native/scope.rs` | `<KernelScopeObserver as ScopeObserver>::observe_live_scope`, 175–212 | Use fresh attestor evidence for the foreign peer, keep the local observations and all identity/grant comparisons, and recheck at return. |
| `native.rs` | `InstalledIssuer::open_installed`, 68–69 only | Wire the request and authority peer checks and protected source into the observer. Keep the issuer API and child producers. |

Keep source imports qualified within those hunks if needed. The production path may call the
existing `observe_proc` only for self. The existing same-UID test fixture may still exercise
local procfs. Neither the test-only constructor nor a caller-selected evidence provider is
reachable on the installed route.

Everything else under `**/owner_custody/native/**` stays byte-identical, including tests,
`scope.rs::read_enrollment_at`, the runtime walk, `installed.rs`, child, endpoint and transfer
code. The rest of `native.rs` and both
`crates/arxd/src/vm/linux_storage/native/owner_authority.rs` and
`crates/arxd/src/vm/linux_storage/native/provisioning.rs` stay byte-identical. The new B2
witness and the service-side P2 observer are outside this frozen surface. Implement transport
and manager queries outside it. Keep the existing authority-fence probes strict, the masked
census and its exact allowed constructors/callers.

The consumer fits these locations if the protected producer delivers the evidence above. If it
requires a change to the frozen authority exchange, a different namespace equality rule, a
wider privilege grant or any additional frozen line,
**stop and take that specific change back to the owner**. This decision gives no fallback to a
weaker proof.

## Prior decisions

Ranges use the same base as the unfreeze list.

| ADR and base lines | Effect of this amendment |
| --- | --- |
| [0091](0091-linux-owner-account-service-profile.md) 7, 21–24 | Clarifies the limited-root supervisor's private TEST listener and enrolled-UID read grant. The owner account and supervisor ceiling remain authoritative. |
| [0094](0094-installing-owner-execution-accounts.md) 45–52, 57–63 | Makes the separate Linux service identity explicit and specifies the single readable enrollment record. The service retains protected operational state and authenticated client access. |
| [0099](0099-installing-owner-linux-test-custody.md) 8–19, 50–59 | Extends the two witnesses' peer evidence and replaces the blanket observer freeze only as listed. Preserves the manager launch, child proof and every role credential check. Its Proposed status continues. |
| [0100](0100-linux-test-v1-composition-and-userspace-producers.md) 916–922, 958–963, 969–999 | Replaces the P2 listener/observation and publication rules, the blanket freeze, and B2's record-plus-socket-only construction and `0400` check. Add the published inode pin and protected evidence to the accepted session. Keep `ActorSession` as B2's only input. |
| [0100](0100-linux-test-v1-composition-and-userspace-producers.md) 1020–1057, 1804–1807 | Replaces cross-UID observation and specifies repeated independent live evidence. Extends hosted execution to the real handshake and its refusals. Hardware qualification remains separate. |

ADR 0100 lines 286–300, 450–457 and 689–748 still govern rights, root database custody, role
transitions and owner-only Sentinel setup. Lines 1059–1065 and 1126–1156 still govern probes,
census and independent B2 reviews.

## Acceptance

Execute the Linux tests in **hosted CI before implementation review**. Use a disposable
systemd environment, the shipped umask, real ACLs, distinct credentials and production
observer paths. Capture assertions and refusal results. Cross-compilation, test discovery,
skipped privileged cases and same-UID mocks cannot pass this gate.

| Case | Required result |
| --- | --- |
| Fresh install and restart | From an empty runtime, then after a clean and a crash restart, the confined service binds and the enrolled actor completes request, authority and control lanes, named issuer open/re-read and P3 B2. Verify a fresh inode, epochs and invocations as applicable. Old lanes, grants and record cannot reopen admission. Concurrent starts cannot displace a live listener. |
| Enrollment access | Under `0077`, verify all five ACL entries by fd and stat `0440`. U reads and cannot write or replace. A different UID with the same primary GID cannot read. Same UID, wrong process may read but cannot enroll, get a grant or use the ledger. |
| ACL shape and publication failure | Refuse bare `0440`, `0400`, wrong/missing named UID, extra named reader or group (even masked), nonempty group/other, wrong mask, owner or group. Exercise unsupported ACLs, readback failure and failed file/parent sync. Verify no usable session. |
| Record substitution | Refuse symlink, extra link, wrong size, mount, changed bytes and replacement by a new inode with identical bytes. Keep the old fd open across rename. The actor's continuing named check and B2 must each detect stale identity. |
| Socket permissions | Verify exact directory and pathname ACLs. U can connect but cannot list, create, unlink, rename or replace in the listener directory. Deny shared-GID foreign UID and reject extra/default ACLs. Stage a bootstrap handoff and resolve QMP only in the owner-private runtime. Refuse a foreign stale leaf without removing it. |
| Process and unit substitution, both directions | Refuse a sibling with the same UID and even the same ELF/unit membership, a forged invocation, wrong image, namespace or thread profile, a swapped lane, a transferred endpoint, PID reuse and a dead original peer. Re-exec to a different image and to the same inode, including from a secondary thread. The old session must refuse even with a live pidfd. Reject a replaced unit/drop-in or manager incarnation between pin and use. |
| Interrupted authentication and fences | Kill a peer between enrollment and P3, withdraw a live grant and lose the evidence producer. No ledger, qualify, create or guest birth may proceed. Refuse wrong principal/installation or missing/mismatched P1 epoch. Run the strict compiler probes, masked caller census and frozen-source diff. Require independent product/code and separate security reviews for B2. |

Installed stock-Arch cold start, restart, namespace layout, peer attestation and the full
Linux TEST/Sentinel journey are **unverified on real hardware**. Only the owner can qualify
the installed route through the existing Path A procedure.
