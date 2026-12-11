# 0101 Limited-root service and installing-owner handshake

Status: Accepted by the owner on 2026-12-11. D2 Option 1 retains the limited-root service.
On the same date the owner approved A (actor-side use-time validity) and B1 (the root
actor launch attestor), rejected B2 (relaxed namespace equality), and declined any further
unfreeze. This rejection concerns launch alternative B2. The P3 service witness also
called B2 remains required. Installed qualification still requires the hosted tests and
namespace placement described below.

## Decision

For standalone Linux TEST,
**the installing owner's own user runs all workloads; only the arxd service runs as limited root; no extra accounts.**
The confined supervisor owns the release database, ledger and enrollment. The actor, QEMU,
writer and quota observer run with the installing owner's verified credentials. The manager's
fixed launch transition, including the B1 actor attestor, ends before a role qualifies.
Keep the supervisor's UID/GID 0, NNP and capability ceiling `0xc1` (CHOWN, SETGID, SETUID).
Keep NNP, all five capability sets empty and the existing exact group rules on every
workload thread.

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

The manager provisions the separate owner:primary-GID `0700` directory
`/run/arxcovo/installed/runtime` for bootstrap handoffs, QMP and guest endpoints.
Revalidate existing directories on restart. The supervisor lacks the capability to chmod
an already owner-owned runtime.

### Restart ownership of the socket name

Use one root-owned installation lock, outside any service-cleaned subtree, for all legitimate
mutators of the fixed name and ancestry. The service holds it from before lookup/bind until
the listener closes. Keep the private profile's runtime directory across stops
(`RuntimeDirectoryPreserve=yes`) so systemd cannot recursively remove an unverified leaf.

At bind, before serving, the supervisor registers a restart record with PID 1 in the **arxd
unit's descriptor store**. Reserve four named slots: a held parent directory, a no-follow
`O_PATH` pin of the socket *pathname inode*, the supervisor's original self pidfd, and a
write-sealed manifest. The manifest binds the four slots to the installation, stage digest,
effective unit revision, boot, predecessor invocation, parent and leaf identities, and basename.
Keep the listening file description out of the store. Use `NotifyAccess=main`, a bounded
`FileDescriptorStoreMax=`, restart preservation and `FDPOLL=0` for the predecessor pins.
Synchronize submission with the manager and verify its inventory before admitting a peer.
On reactivation, separate these slots from P0 storage activation and validate count, names,
types, seals and identities. A partial set is ambiguous.
[systemd descriptor store](https://systemd.io/FILE_DESCRIPTOR_STORE/) and
[runtime directory lifetime](https://www.freedesktop.org/software/systemd/man/258/systemd.exec.html#RuntimeDirectoryPreserve=)

On restart, acquire the same lock. Match the prior manifest to this installation and boot,
the protected predecessor revision and the incoming manager activation. Require exit on the
original predecessor pidfd, retirement of its grants, drainage of its actor/old role
incarnations and absence of outstanding predecessor jobs. Confirm that the predecessor
listener stayed close-on-exec, was excluded from every fd transfer/child manifest and was
never stored as a listening description. Under the lock a bounded connection probe to the
exact old name must report `ECONNREFUSED`; success, timeout or another error refuses cleanup.
Compare the held old parent with the current anchored directory by filesystem and inode,
validating each mount in its own namespace. Resolve the basename without following links;
the directory entry must still identify the exact held socket inode and have the expected
ownership and ACL. Keeping the pins open prevents inode reuse. Hold the lock and pins through
the final comparison, `unlinkat` in the checked parent and parent sync; then retire the old
slots. Validate and bind the new incarnation before accepting traffic.

An empty initial directory needs no predecessor cleanup. A present leaf with missing pins
(including a crash between bind and registration), changed deployment, foreign same-shape
inode, incomplete drainage or unaccounted writer **stays in place and TEST stays closed**.
Mode, a failed connect, a reused PID or a stored inode number alone cannot authorize unlink.

Change `crates/arxd/src/service/linux_test_installed/actor.rs` together at `ACTOR_SOCKET`
(356), `serve` (396–399) and `serve_on` (477–482). Connect every lane to the new listener and
explicitly give `HandoffStager` the pinned owner runtime. Deriving the handoff directory from
the listener's parent would put it in the service directory. Update the corresponding service
bind and restart setup (`authority.rs:188–200`, `actor.rs:548–574`). Authenticate every
accepted connection under (c), including the dedicated authority and control connections.

### Ordering service readiness and TEST admission

The installed supervisor is `Type=notify`. The actor is ordered `After=arxd.service` with
`BindsTo=arxd.service` and `Restart=no`. The base awaits `open_runtime` during ordinary
startup (`service/application.rs:569–595`), then sends `READY=1`. P2 blocks in
`route.accept()` waiting for the very actor whose start job is waiting for that notification.

1. Register the TEST control entry and its shutdown owner with TEST admission closed. Complete
   ordinary service setup, bind its listeners and send `READY=1` for those ordinary tools.
   Do not await TEST composition, actor connect or P3 before notifying PID 1. Do not advertise
   previously enabled TEST tools or admit queued work on the strength of service readiness.
2. In the private generated profile, each start job for arxd pulls in the fixed actor unit
   (`Wants=` on the service, `After=` and `BindsTo=` on the actor). Keep `Restart=no` for the
   actor and use the service's normal restart mode. Couple explicit restarts with
   `PartOf=arxd.service`. Each new service activation must pull a fresh actor after the
   predecessor drains. The actor waits, cancellably, for *this* service invocation's P2
   listener. Retry connecting to the fixed name with a capped delay on absence or connection
   refusal. Directory listing or an inotify watch on the search-only directory is unnecessary.
   With no selection or staged open, this wait creates no authority. Refuse a wrong live
   peer and terminate on service-incarnation change.
3. For an enabled selection, enqueue the startup open after ordinary readiness. Revalidate
   the selection and stage against the pinned incarnation under the single construction slot.
   With no enabled selection, only the existing authenticated, stage-digest-bound control
   operation may open the runtime lazily. Read-only recovery does not trigger it. Both opens
   share the shutdown-owned slot. Serialize racing eager and lazy requests and recheck their
   bindings before returning any result.
4. Under that slot run P0, store opening/reconciliation and P1 binding, **then** bind the
   listener, publish its restart pins and enter bounded P2 accept. Only an authenticated
   three-lane session and successful P3 B2, ledger and qualifier binding permit runtime
   registration, background work or TEST dispatch. A P1 failure creates no P2 listener.
   A P2/P3 failure retires provisional state and closes TEST; ordinary service readiness
   survives. Stop cancels pending waits and drains an in-flight open before the successor.
   After a service crash, repeat these steps with a fresh invocation, actor, pins and session.
   The stopped actor's `Restart=no` cannot be used as a retry mechanism.

This changes the timing of the private runtime open and the actor's initial connection in
the generated units. The P1-before-P2 and P3-before-use requirements of ADR 0100 still
apply. [systemd service readiness](https://www.freedesktop.org/software/systemd/man/258/systemd.service.html#Type=)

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

### B1. Witness the final actor exec

On 2026-12-11 the owner approved a small, single-purpose root **actor launch attestor** in
the generated actor unit. The system manager starts the enrolled attestor ELF directly.
The attestor runs only during the credential transition and replaces itself with the actor.
Its pidfd therefore identifies the actor unit's original main task across that one expected
exec. The supervisor keeps its existing direct `arxd service run` entry. The writer manager
continues to handle storage-role start/stop and fd transfer. It has no role in launch
attestation, session revocation or validation of an authority reply.

1. **Supervisor entry.** PID 1 supplies the protected direct launch, unit, main task and
   invocation. Before processing application input, the verified supervisor pins its own
   executable, boot, start time and four namespace objects, arms its original exec monitor
   (below) and binds a private registration socket in root-controlled ancestry. Use a
   distinct root-only `SOCK_SEQPACKET` listener with per-message credentials. Pin that
   listener and the original entry evidence to this activation before ordinary readiness.
   Closing or replacing either retires the invocation's registration. Ordinary readiness
   can now release the actor start job without waiting for registration, P1 or P2. Launch
   registration alone grants no TEST authority.
2. **Authenticate before the drop.** The attestor takes its role, fixed argv, numeric
   owner IDs, deployment, current unit revisions and image digests only from protected
   installation and system-manager state. Over the registration socket both ends check
   connect-time credentials and original socket-bound pidfds. Resolve each handle through
   the system manager and compare its live main task, boot, invocation, exact direct
   ExecStart and effective unit including drop-ins. The supervisor expects the fixed root
   launcher at this step. The launcher expects the direct limited-root supervisor. Use a
   fresh challenge in both directions. Each side pins the other's accepted registration
   and compares the actual self-executable handle from the trusted entry to its own
   independently enrolled release identity. Reject an unknown sender, extra fd, type
   mismatch, untrusted loader, writable image or changed unit. No caller chooses a
   descriptor, command, owner, path or target role.
3. **Compare the namespaces before exec.** The two trusted entries open their own kernel
   namespace handles for PID, user, cgroup and mount. Exchange only the specified handles
   on the authenticated registration channel. Compare namespace type and nsfs device/inode
   for each pair while both handles are held. Check each role's own required cgroup
   placement separately. A mismatch ends the launch before credentials are dropped.
   Retain the pins and bind the comparison to the two original main tasks and invocations.
4. **Execute the checked file.** The attestor opens the fixed arxd ELF relative to
   protected directory handles, without symlink traversal. Verify regular type, ownership,
   permissions, absence of set-ID bits and file capabilities, enrolled filesystem identity
   and release digest. Require immutable content through exec (including the trusted
   loader and libraries), and recheck the named release against the held object before
   use. Authenticate this exact fd and the fixed actor argv to the supervisor. Clear
   supplementary groups, set all UID/GID slots to the enrolled owner, clear all five
   capability sets and enforce NNP. Close unrelated fds. Execute the **same held fd** with
   `execveat(AT_EMPTY_PATH)` and the fixed `linux-test-actor` entry. Any error exits.
   The launcher's attestation covers its exclusive choice of final executable. It neither
   looks up arxd by path again after the drop nor accepts work as root.
5. **Prove entry after the drop.** Allow only this invocation's registration endpoint to
   survive this single exec in addition to the role's documented ordinary fds. At verified,
   single-threaded actor entry restore close-on-exec before application input or fork.
   Return the outstanding launch challenge with a fresh kernel sender credential message,
   actual self-image and namespace handles and the original exec monitor. The supervisor
   requires the **same live main task** as the root launcher, now sending as the enrolled
   UID/GID, the same held ELF, the current protected release still naming that inode,
   all four matching namespace objects and exact final rights.
   Connect-time root credentials on this inherited channel cannot certify the final sender.
   The actor authenticates the continuing supervisor and the two original registrations
   before opening P2. Pin both entry records on this channel. An exec error, missing
   post-exec response, duplicate registration or unexpected descriptor retires the attempt.
   Neither the actor's assertion of its own image nor PID 1's exec of the launcher
   suffices alone. [Linux descriptor-based exec](https://man7.org/linux/man-pages/man2/execveat.2.html)

**Continuity through use.** Bind the launch transcript to a single non-renewable generation
for the pair. P2 joins each new lane's socket-derived peer pidfd to the original task for
that role. At publication, B2, issuer return and each consuming decision, check original
pidfds, generation, cutoff, named release identities, protected unit revisions and live
manager invocations. Recheck
each role's thread roster, four UID/GID slots, groups, NNP and five capability sets against
the protected profile using trusted in-role observations of self. Bind those observations to
the original registered task and exec monitor. Compare the pinned namespace objects to
current membership and require enforced continuity for every role thread through use.
The installed role policy must prevent unobserved movement (including a move away and back)
or synchronously retire the generation before changed membership can authorize work.
A namespace fd alone remains valid after a task leaves it.

Qualify a per-task, non-inheriting perf `remove_on_exec` event armed in each verified final
entry before input or fork. Pin the original event on the authenticated channel. Removal,
hangup, error, lost custody or death permanently invalidates the generation. Test same-image
exec and exec by a secondary thread that kills the monitored thread while the process
pidfd stays live. A permitted child exec must leave its parent's monitor live. Denied perf
or a monitor whose invalidation cannot be ordered before use closes TEST. The event covers
subsequent exec only. [Linux perf event attributes](https://man7.org/linux/man-pages/man2/perf_event_open.2.html)

**Flag for owner — stock unit placement.** The supervisor's `PrivateTmp=yes`,
`ProtectHome=yes` and `ProtectSystem=full` create a per-invocation filesystem namespace.
The separate actor unit has no established placement in that same mount namespace.
`JoinsNamespaceOf=` can share temporary directories without sharing the namespace object.
B1 authorizes checking the four identities. B2, relaxing equality, was rejected. Refuse
the mismatch on the actual generated units. If positive hosted qualification requires a
placement change beyond this launcher, stop and return that dependency to the owner.
[systemd mount namespaces](https://www.freedesktop.org/software/systemd/man/258/systemd.exec.html#PrivateMounts=)

### A. Check authority at receipt and use

| Traffic | Receiver contract |
| --- | --- |
| Request/control `Frame` | Each lane checks its challenge, expected verb/role, installation, boot, invocation, ordered sequence, request scope and absolute monotonic deadline at dispatch (`service/linux_test_installed/protocol.rs:99–125`). Match the sender to the original lane and live generation. Authenticate the initial peer before accepting any preamble. |
| Launch registration and validity evidence | The separate private channel authenticates each sender, challenge, role, bounded fd manifest, boot, original main-task handles, unit revisions, invocations, generation and cutoff. It supplies the independent evidence used on all three P2 lanes. |
| Dedicated `ARXAUTH1`, **both** verbs | One outstanding exchange on its own ordered stream. Request is exactly 33 bytes (verb, fresh 16-byte challenge, 16-byte argument). Reply is exactly 177 bytes (magic, verb, echoed challenge, 152-byte payload). Verb 1 requires the zero argument for a grant. Verb 2 binds a child request to its attempt. Session, sequence ordering, generation and deadline are enforced locally. No wire change. |

At connect, `Channel` pins the original distinct request and authority sockets, their same
live service peer and the pair's registration generation. Both authority receivers enable
`SO_PASSCRED` before application traffic. Use credential-aware `recvmsg` for **every**
contributing data span and compare kernel sender PID/UID/GID with the original live handle
and final role. Reject missing, truncated, additional or ambiguous ancillary data, received
rights, trailing bytes or a swapped endpoint. The service checks the accepted session,
generation, cutoff and verb/argument on receipt and again before queuing either reply.
Keep authority and evidence endpoints out of child manifests, close inherited duplicates
before child code and retain close-on-exec. The P2 lanes use the credentials of the
post-transition roles. Only launch registration crosses the authorized launcher exec.

The supervisor is the sole issuer of the pair's generation. Give the actor a **read-only**
view of its revocation state through the authenticated registration (for example, a sealed,
fixed-size shared object with a single retained supervisor write mapping and future writes
sealed). Publish revocation synchronously, latch it permanently, and retire on manager,
channel or monitor loss. A new activation gets new pins and a different generation.
A queued message or a cached positive registration cannot report current validity.

1. At entry to `ServiceAuthority::exchange` capture the original generation, verb, argument
   and one absolute monotonic cutoff **before** waiting for the mutex. Use the earlier of
   the enclosing operation cutoff and the exchange limit. Charge mutex wait, partial sends,
   reads and final checks to that cutoff. On timeout, desynchronization or failed validation,
   retire the channel. Under its mutex verify both original peers before writing. After
   the last byte, check framing, challenge, sender, pidfds, exec monitors, revocation state
   and the original cutoff **before returning any payload**, for verb 1 and verb 2 alike.
2. For a grant, revalidate the same observation at the return from `observe_live_scope`.
   For a child, `InstalledIssuer::child` captures the operation guard before reading scope,
   binds it to the issuer and attempt, and retains it across the registry lookup and
   `OwnerChildProof::observe`. Treat the frozen child producer's result as provisional.
   Revalidate that original guard **after** the complete proof is built and before returning
   it. Both nested exchanges inherit the enclosing cutoff. Never refresh a generation or
   deadline to make an old reply usable.
3. At the existing non-frozen consumers (`native/gates.rs:137–161`,
   `native/evidence.rs:419–452`), carry the original operation binding to the guarded
   decision. The supervisor owns the generation's commit gate. Under that gate compare the
   expected generation and attempt, cutoff, current kernel pins and manager facts, then
   commit the authorized transition. Revocation closes the gate to new uses and publishes
   invalidity before acknowledging withdrawal. Keep the gate out of waits for wire
   replies and provisional child observations so revocation can win during either.
   Actor-side proof return samples the original read-only validity state. A later
   consuming decision must obtain its own commit on that same original binding. A revocation ordered first must prevent the effect even if both peers are
   alive and all bytes arrived earlier. A check followed by an unguarded effect fails
   qualification. Keep the production child verb closed until its journal-backed producer
   is available.

P2 retains the published enrollment pin, bytes and independent registration in the accepted
session. At P3 B2 reopens the name, validates the ACL, compares the record, grant and P1
epoch, and obtains fresh independent evidence through the session. The actor makes the
reverse comparison at each installed scope read. Preserve installation, principal,
policy, birth and namespace equality. Neither verifier reads cross-UID procfs. Keep Yama
and the supervisor ceiling. No `CAP_SYS_PTRACE`, DAC bypass or actor/workload ptrace grant.

## Exact exception to the freeze

The following table is the **complete** owner-approved exception, pinned before any code
edit to base `1f1289745be9060d2bfbfe4ccf9d79963344b4ab`. Paths are relative to
`crates/arxd/src/vm/linux_test_admission/owner_custody/`. The original rows cover only
actor-side peer observation. On 2026-12-11 the owner added the four A rows solely for
use-time validity of authority replies.

| File | Field or function | Base lines | Permitted change |
| --- | --- | --- | --- |
| `native/scope.rs` | `KernelScopeObserver::pidfds` | 78 | Hold original process handles and the protected evidence source. |
| `native/scope.rs` | `KernelScopeObserver::open_installed` | 82–88 | Select the installed evidence source. |
| `native/scope.rs` | `KernelScopeObserver::open_for_test` | 96 only | Adapt the test-only constructor call. |
| `native/scope.rs` | `KernelScopeObserver::open_with` | 98–104, 124–125, 132–145 | Wire the protected source and socket-bound handle. Preserve enrollment, ancestry, runtime and distinct-process checks. |
| `native/scope.rs` | `<KernelScopeObserver as ScopeObserver>::observe_live_scope` | 175–212 | Observe the peer, preserve self observations and identity comparisons, and recheck the grant at return. |
| `native.rs` | `InstalledIssuer::open_installed` | 68–69 | Connect the two peers and wire their protected evidence into the observer. |
| `native/installed.rs` | `Channel` | 60–63 | A. Hold the original endpoints, generation and validity source. |
| `native/installed.rs` | `ServiceAuthority::connect` | 72–85 | A. Bind that source to the distinct sockets and start kernel sender checks. |
| `native/installed.rs` | `ServiceAuthority::exchange` | 87–110 | A. Enforce sender, original cutoff and use-time validity on both replies. |
| `native.rs` | `InstalledIssuer::child` | 149–160 | A. Bracket the full child witness and check the same guard at return. |

**Stop rule.** No further widening. Every other frozen line stays byte-identical, including
`native/installed.rs:239–269`, the enrollment reader, runtime walk, child/endpoint/transfer
code, tests, the rest of `native.rs` and `**/owner_custody/native/**`, and
`crates/arxd/src/vm/linux_storage/native/{owner_authority,provisioning}.rs`. Keep the
authority-fence probes, masked caller census and allowed constructors strict. Keep the
test-only constructor unreachable in production. Put supporting implementation outside the
freeze. If a listed check needs another frozen line, a wire change, wider privilege or
any launch change beyond B1, stop and return the dependency to the owner.

## Prior decisions

Ranges use the same base as the unfreeze list.

| ADR and base lines | Effect of this amendment |
| --- | --- |
| [0091](0091-linux-owner-account-service-profile.md) 7, 21–24 | Clarifies the limited-root supervisor's private TEST listener and enrolled-UID read grant. The owner account and supervisor ceiling remain authoritative. |
| [0094](0094-installing-owner-execution-accounts.md) 45–52, 57–63 | Makes the separate Linux service identity explicit and specifies the single readable enrollment record. The service retains protected operational state and authenticated client access. |
| [0099](0099-installing-owner-linux-test-custody.md) 8–19, 50–59 | Extends the two witnesses' peer evidence and replaces the blanket observer freeze only as listed. Preserves the manager launch, child proof and every role credential check. Its Proposed status continues. |
| [0100](0100-linux-test-v1-composition-and-userspace-producers.md) 689–739 | B1 supersedes only the actor's path-based `setpriv` launch. The fixed root attestor executes the verified arxd fd after the same credential drop. |
| [0100](0100-linux-test-v1-composition-and-userspace-producers.md) 916–922, 958–963, 969–999 | Replaces the P2 listener/observation and publication rules, the blanket freeze, and B2's record-plus-socket-only construction and `0400` check. Add the published inode pin and protected evidence to the accepted session. Keep `ActorSession` as B2's only input. |
| [0100](0100-linux-test-v1-composition-and-userspace-producers.md) 1020–1057, 1804–1807 | Replaces cross-UID observation and specifies repeated independent live evidence. Extends hosted execution to the real handshake and its refusals. Hardware qualification remains separate. |

ADR 0100 lines 286–300 and 450–457 still govern rights and root database custody.
Within 689–748 retain the supervisor, storage-role launches, owner-only Sentinel setup
and every role's final credential and placement checks. Lines 1059–1065 and 1126–1156 still govern probes,
census and independent B2 reviews.

## Acceptance

Execute the Linux tests in **hosted CI before implementation review**. Use a disposable
systemd environment, the shipped umask, real ACLs, distinct credentials and production
observer paths. Capture assertions and refusal results. Cross-compilation, test discovery,
skipped privileged cases and same-UID mocks cannot pass this gate.

**Hosted boundary before Step 3e.** Use a GitHub-hosted x86-64 Ubuntu 24.04 VM sized for
the owner reserve and test demand. Boot a disposable, pinned Arch guest with its own systemd
PID 1 (v258) and Linux 6.18 using QEMU system emulation. Run the generated private units
with their actual sandbox, distinct UIDs, cgroup v2 and shared-GID negative fixture inside
that guest. Record versions and probe fd-store handback, ACLs on the actual runtime mount,
`SO_PEERPIDFD`, `GetUnitByPIDFD`, sender credentials and the selected continuity mechanism
under the final roles. A missing facility fails qualification. Emulation can exercise the
handshake without claiming KVM or real storage qualification.
[GitHub-hosted runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
and [QEMU system emulation](https://www.qemu.org/docs/master/system/introduction.html)

Use two builds in separate boots of that image:

- In the shipping build, `native/compose.rs:105–110` calls `native/deployment.rs:35–44`.
  `HostStorageProducers::stock()` supplies `None`, as does `stock_writer()` in the helper
  (`vm/linux_storage/native/installed/custody.rs:66–75`). Assert P0 refuses with
  `AllocatorUnavailable` before a listener, enrollment or P3 ledger exists.
- In the CI-only build inject the fixture at the **storage custody factory** called by
  `qualify_storage`. Supply bounded disposable P0 observations and a storage-only P1
  adapter that binds the real temporary `VmStore`, establishes the test writer binding
  and epoch there, and presents the corresponding grant cell/qualifier inputs. Its
  missing-epoch and mismatched-epoch variants must refuse before ledger construction.
  It may stand in for the unavailable storage roles and their observation producers.
  It must never mint scope, supply a peer identity, implement B2 or select release.
  Compile/link this adapter only into the CI artifact; a shipping binary has no flag,
  environment variable or request that selects it. Pin the tested artifact in the fixture's
  private generated manifest and keep ordinary startup, staged open, P2/P3 and the
  production actor entry identical between builds.
- Launch through PID 1. Require the real listener, publisher, all three P2 sockets, the B1
  launch attestor and its private registration channel, actor issuer, `attest_accepted` and `ServiceLedger::attested` to run. A stub
  for `InstalledTestEffects::bind_route`, the entire runtime or the attestor invalidates
  this test. A refusal on namespace placement is a negative result; the positive installed
  journey remains blocked until it passes through those same generated units. For queued
  child-reply negatives, use the real actor receiver and validity source. A protocol
  fixture may delay a challenge-correct child reply on a real socket.
  Record it separately from the installed case, which needs a real journal-backed child
  verb. Until that exists, assert the current service refuses child and leave the positive
  installed child case pending. After Step 3e repeat the journey with shipping producers.

| Case | Required result |
| --- | --- |
| Enabled startup, staged open, service crash | Start the actual generated units from an empty runtime. Verify ordinary READY, P1, then listener/three authenticated lanes, actor named re-read and P3 B2 before TEST opens. Separately start disabled, wait with no listener, then trigger one authenticated staged open after READY. Race opens and check single registration. Crash the service with a verified leftover; require PID 1 to restart it and start a fresh actor despite `Restart=no`. Old grants refuse. No manual actor start, readiness timeout or mock accept counts. |
| Listener ownership on restart | Retain the published pins and an expected crash leftover; only that leaf may be removed. Replace it with a different socket having the same basename, IDs, mode and full ACL; require refusal and the substitute's inode to survive. Exercise a live predecessor, lost/incomplete store, crash before registration and a concurrent start. Check the original parent remains pinned through unlink. |
| B1 launcher refusal and final entry | Exercise the fixed manager launch with the enrolled ELF. Reject a wrong digest, a different inode substituted between open and exec, a writable image, untrusted loader, failed credential drop and failed fd-exec. A successful exec with a missing or wrong-task final registration must also refuse. Verify that the final sender is the original main task with owner rights and that the verified executable is the one entered. No failing case may enroll. |
| Four-namespace comparison | At launch substitute each namespace handle in turn, including a different mount namespace with identical paths. Require refusal before actor exec. Repeat with a stale registration, swapped challenge or unrelated sender before P2. An authentic launch that meets all four comparisons proceeds to the separate P2 checks. |
| Queued authority reply | For each of grant and child, hold the actual receiver after the sender queues a challenge-correct reply (use the child fixture above until its installed producer exists). Revoke the generation with both peers live, then resume. Repeat with only the absolute cutoff expired, including a reply delivered in fragments. Require refusal at receive and no scope, child proof, paused state or committed effect from that reply. Also revoke after receipt but before grant return, during the provisional child witness, and between proof return and the consuming decision. Each must refuse. Include mutex wait in the cutoff and reject a wrong sender on a later fragment in both directions. |
| Exec and namespace continuity | After enrollment, attempt a namespace transition for an enrolled role thread. Verify kernel denial with membership unchanged, or demonstrate an actual transition permanently invalidates authority before use. Separately exec the same and different image from the original and a secondary thread. Deny perf in a negative case and require closure. Positively exercise the enrolled actor forking its legitimate child, the child's permitted bootstrap/QEMU exec, and a fresh successful actor witness afterward. Verify the child receives no authority socket or registration handle. |
| Enrollment access | Under `0077`, verify all five ACL entries by fd and stat `0440`. U reads and cannot write or replace. A different UID with the same primary GID cannot read. Same UID, wrong process may read but cannot enroll, get a grant or use the ledger. |
| ACL shape and publication failure | Refuse bare `0440`, `0400`, wrong/missing named UID, extra named reader or group (even masked), nonempty group/other, wrong mask, owner or group. Exercise unsupported ACLs, readback failure and failed file/parent sync. Verify no usable session. |
| Record substitution | Refuse symlink, extra link, wrong size, mount, changed bytes and replacement by a new inode with identical bytes. Keep the old fd open across rename. The actor's continuing named check and B2 must each detect stale identity. |
| Socket permissions | Verify exact directory and pathname ACLs. U can connect but cannot list, create, unlink, rename or replace in the listener directory. Deny shared-GID foreign UID and reject extra/default ACLs. Stage a bootstrap handoff and resolve QMP only in the owner-private runtime. Refuse a foreign stale leaf without removing it. |
| Process and unit substitution, both directions | Refuse a sibling with the same UID and even the same ELF/unit membership, a forged invocation, wrong image, namespace or thread profile, a swapped lane, a transferred endpoint, PID reuse and a dead original peer. Re-exec to a different image and to the same inode, including from a secondary thread. The old session must refuse even with a live pidfd. Reject a replaced unit/drop-in or manager incarnation between pin and use. |
| Interrupted authentication and fences | Kill a peer between enrollment and P3, withdraw a live grant and lose the evidence producer. No ledger, qualify, create or guest birth may proceed. Refuse wrong principal/installation or missing/mismatched P1 epoch. Run the strict compiler probes, masked caller census and frozen-source diff. Require independent product/code and separate security reviews for B2. |

Installed stock-Arch cold start, restart, namespace layout, peer attestation and the full
Linux TEST/Sentinel journey are **unverified on real hardware**. Only the owner can qualify
the installed route through the existing Path A procedure.
