# 0101 Limited-root service and installing-owner handshake

Status: The owner accepted D2 Option 1 on 2026-12-11. The enrollment and socket decisions
below stand. Clause (c) is parked for the two decisions identified below. No implementation
handoff for (c) or installed acceptance until those decisions and their gates are satisfied.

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

### Which launch can the system manager actually witness?

For the supervisor, PID 1 runs the enrolled `arxd service run` directly. Resolve the unit by
the socket-derived pidfd and match the manager's original main task and invocation. Verify
the effective unit, immutable executable, loader and protected ancestry. The manager's exec
handoff covers this one program. The actor has **two** image transitions. ADR 0100:706–739
directs PID 1 to exec `setpriv`. After dropping credentials, `setpriv` calls `execvp` on
the arxd pathname. Its success does not deliver PID 1 a held final image, an authenticated
post-exec channel or namespace descriptors. The original pidfd spans both images. A perf
event armed later by a process claiming to be arxd cannot establish which image first entered.
[systemd exec handoff](https://github.com/systemd/systemd/blob/v258/src/core/exec-invoke.c#L6365-L6392)
and [setpriv final exec](https://github.com/util-linux/util-linux/blob/v2.41.2/sys-utils/setpriv.c#L1155-L1166)

There is a second independent obstacle. The service's `PrivateTmp=yes`, `ProtectHome=yes` and
`ProtectSystem=full` create its own filesystem namespace. The actor is another system-unit
invocation. `JoinsNamespaceOf=` can share temporary directories but cannot give those units
the same kernel mount namespace. `scope.rs:183–185` compares the actual PID, user, cgroup
and mount namespace identities for equality. Neither the two current units nor copying their
sandbox directives establishes that equality. There is **no approved producer/topology
for (c) on this baseline**. See the owner choices below.
[systemd mount namespaces](https://www.freedesktop.org/software/systemd/man/258/systemd.exec.html#PrivateMounts=)

### Bindings on each lane

| Lane | Binding checked by the receiver |
| --- | --- |
| Request and control | Each has its own challenge and ordered session. `Frame` carries verb/role, installation, boot, invocation, sequence, request scope and absolute monotonic deadline (`service/linux_test_installed/protocol.rs:99–125`). Check the lane's original peer and generation, expected sequence and cutoff at dispatch. Require kernel sender identity on data-bearing reads or verified exclusive endpoint custody. |
| Dedicated `ARXAUTH1` | One ordered stream, one mutex, one outstanding exchange. The 33-byte request carries verb, random 16-byte challenge and 16-byte argument (zero for grant, attempt for child). The fixed 177-byte reply carries magic, verb, echoed challenge and 152-byte payload. The receiver checks size, trailing bytes and that this distinct stream and the request stream still have matching connection-time credentials and no hangup. There is **no** wire sequence, lane ID, authority generation, absolute deadline or per-read sender check. The two-second socket timeouts bound individual blocking I/O. |
| Proposed manager evidence | Separate, private per-role channels. Bind the challenge and bounded result to the two original main-task handles, boot, unit revisions, invocations, immutable evidence generation and absolute monotonic cutoff. A manager loss or revocation permanently spends that generation and fences all lanes. Neither ARXAUTH1 payload nor a writer-manager grant is manager evidence. |

For grant **and** child, the service must associate the authority socket with the original
accepted session. Use `SO_PASSCRED` and credential-aware `recvmsg` on the service receiver
before the actor sends authority data. Require every contributing span to have the pinned
sender PID/UID/GID and bracket it with the live original process handle. On both verbs,
check the current generation and verb/argument, and check again before queuing a reply.
No control fd may enter a child fd manifest or escape via descriptor passing. Use
close-on-exec and close inherited duplicates in children before workload code executes.
Test a transferred endpoint in both directions with the original peer still alive. Checking
`SO_PEERCRED` on a transferred descriptor still returns the original connection's credentials.

Those service checks cannot withdraw bytes already queued for the actor. The grant path can
bracket `current_grant()` and check at the return of `observe_live_scope`. For the child
path, `native.rs:149–160` accepts scope **before** invoking the child witness.
`native/installed.rs:261–269` subsequently decodes the child binding into independent
evidence. A paused actor can resume there after expiry or revocation with both peers alive.
There is no approved receiver-side check at this boundary. Production currently refuses the
child verb; keep that refusal. Do not claim the grant-only case qualifies the whole lane.
[Linux socket timeout semantics](https://man7.org/linux/man-pages/man7/socket.7.html)

Once (c) has an approved implementation, P2 must use these facts for publication.
The accepted session retains a private read-only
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

The listed exception suffices to change how scope is observed. It stops before the child
reply is consumed. The enrollment reader and the authority probes need no exception.

## Owner decision required

**Clause (c) is parked.** The approved observer lines cannot deliver the complete handshake.
There is no Sol implementation handoff for (c). The following are alternatives for the
owner, outside the approved work. Neither a new root operation nor a source exception is
implied by listing one.

### 1. Final exec and common namespaces (S1, P1)

Keep the current launcher and separate sandbox setup and leave TEST closed, or authorize a
change to the private **launch contract** in ADR 0100:689–695, 697–739. The latter would
need a fixed role-launch attestor operated by the **system manager at launch**, outside
both workload processes. It would change the actor's exact `ExecStart=!…setpriv…` clause.
It would also change how the two unit invocations enter the sandbox. This is a deployment
and trusted-code decision even if it needs zero additional frozen Rust lines.

For that alternative the minimum contract for review is:

1. The manager establishes the supervisor's protected filesystem view once and retains its
   actual namespace descriptors. It places the two main tasks in the same four pinned
   namespaces before their final credential transitions, with their distinct protected
   units, cgroups and role-specific delegation intact. At launch and use compare actual
   namespace object type, device and inode. Never enlarge the actor's cgroup authority or
   relax the supervisor's filesystem sandbox to obtain a match. This requires manager-side
   launch integration; stock `setpriv` and `JoinsNamespaceOf=` cannot implement it.
2. For each fixed role the manager retains the original launch pidfd and creates a separate
   private registration channel before exec. Bind its dispatch to the immutable enrolled
   unit, invocation, main task, subgroup, argv and boot. In the prepared context the
   manager's trusted launch path must select and execute the held, verified final ELF by
   descriptor. For the actor it must perform the existing group/ID transitions and capability
   drop **before** executing that fd. Require the exec-success handoff and a fresh post-exec
   registration from that exact live task over its original channel before input. Verify the
   kernel sender against the launch handle; credentials on an inherited socketpair alone
   can name its creator. Reject death, launcher failure, unexpected inherited fds, wrong
   image/loader or role, and a registration from another task. Later join the actual three
   P2 peer pidfds to these independent registrations. The writer manager's start/stop and
   descriptor-transfer protocol does not supply or consume this evidence.
3. Capture the actual post-transition thread roster, four UID/GID slots, groups, NNP and all
   five capability sets. Pin the shared namespace objects and a policy that prevents role
   threads changing membership after enrollment or invalidates the result before use. A
   held namespace descriptor keeps an object alive even after a task leaves it. Require a
   generation guard covering the consuming operation and an absolute cutoff. Withdrawal
   must preclude new use and serialize with already-authorized effects. Never let a cached
   sample authorize a subsequent operation.
4. For exec continuity, qualify the proposed non-inheriting per-task perf
   `remove_on_exec` event under each role's shipped rights. Arm in verified single-threaded
   final-role entry before input, with custody of the original event bound to the initial
   registration. Refuse on removal, task exit, hangup, error, denial, loss of the manager or
   an unverifiable event source. Invalidation must latch through use for main-thread exec,
   same-image exec and secondary-thread exec that kills the monitored thread while the
   process pidfd stays live. Show that a legitimate child can still exec. The event cannot
   establish initial image, namespace continuity or live credentials.
   [Linux perf event attributes](https://man7.org/linux/man-pages/man2/perf_event_open.2.html)

This option adds trusted manager integration and qualification work. If it requires a
modified PID 1 or a new host profile, that changes the stock-Arch target and needs an
explicit owner decision before proceeding. If that integration,
synchronous invalidation, or namespace equality requires wider rights, leave (c) parked and
return the specific dependency to the owner. Keep Yama, the existing capability ceilings and
the four namespace comparisons. No actor, workload or supervisor ptrace grant.

### 2. Actor authority receiver (S2, P3)

Keep the approved freeze and leave the installed authority path closed, or review the
following **proposed additional** locations at the same base. The retained-wire option
changes local validation for both verbs. It grants no new proof constructor.

| Additional file under `crates/arxd/src/vm/linux_test_admission/owner_custody/` | Function or field and base lines | Why this location |
| --- | --- | --- |
| `native/installed.rs` | `Channel`, 60–63; `ServiceAuthority::connect`, 72–85 | Pin the authenticated evidence source and generation to the two original, distinct endpoints. Initialize kernel sender checks before authority traffic. |
| `native/installed.rs` | `ServiceAuthority::exchange`, 87–110 | For either verb take one monotonic cutoff before waiting for the mutex. Bind verb, argument and challenge to this session and generation locally. Use remaining time for every wait, receive with kernel sender credentials for every contributing span, and verify the same live sender, generation and absolute cutoff **after** the complete reply, before returning payload. Reject extra or truncated ancillary data, rights and ambiguous framing. |
| `native.rs` | `InstalledIssuer::child`, 149–160 | Bracket the complete child witness with the same still-live session and a single original cutoff. Revalidate after the provisional proof is built and before returning it. Bind success to the original non-renewable session; a fresh scope or new deadline cannot revive the old observation. |

The common receiver is the smallest shared check for queued **grant and child** replies.
The child return is a separate boundary: `ProcChildProducers::observe_independent` and the
remaining child checks run after `exchange` has returned. The proposed child bracket
covers them without editing `native/installed.rs:239–269` or `native/child.rs`. Preserve
the scope observer's grant-return check as well. At the non-frozen consumers
(`linux_test_admission/native/gates.rs:137–161` and `native/evidence.rs:419–452`), bind
proof use to the original operation deadline and live generation through the guarded
decision. A returned proof is no permission for a later effect after invalidation.
A successful wire challenge, socket timeout, sender recheck or server disconnect alone
cannot provide this property. The new attestor and these guards would both need proof
before implementation acceptance.

This option keeps the 33-byte request and 177-byte reply. If binding to the original
generation or enforcing exclusive custody requires a wire change, another frozen line or a
new host privilege, stop again. A versioned authority protocol would require a separate
owner decision, coordinated readers/writers and tests for incompatible versions. Adding a
generation field alone still leaves the receiver responsible for checking it at use.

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
- Launch through PID 1. Require the real listener, publisher, all three sockets, manager
  attestor, actor issuer, `attest_accepted` and `ServiceLedger::attested` to run. A stub
  for `InstalledTestEffects::bind_route`, the entire runtime or the attestor invalidates
  this test. While (c) is parked, record the missing positive path as blocked. For queued
  child-reply negatives, a protocol test may delay a scripted reply over a real socket.
  Record it separately from the installed case, which needs a real journal-backed child
  verb. Until that exists, assert the current service refuses child and leave the positive
  installed child case pending. After Step 3e repeat the journey with shipping producers.

| Case | Required result |
| --- | --- |
| Enabled startup, staged open, service crash | Start the actual generated units from an empty runtime. Verify ordinary READY, P1, then listener/three authenticated lanes, actor named re-read and P3 B2 before TEST opens. Separately start disabled, wait with no listener, then trigger one authenticated staged open after READY. Race opens and check single registration. Crash the service with a verified leftover; require PID 1 to restart it and start a fresh actor despite `Restart=no`. Old grants refuse. No manual actor start, readiness timeout or mock accept counts. |
| Listener ownership on restart | Retain the published pins and an expected crash leftover; only that leaf may be removed. Replace it with a different socket having the same basename, IDs, mode and full ACL; require refusal and the substitute's inode to survive. Exercise a live predecessor, lost/incomplete store, crash before registration and a concurrent start. Check the original parent remains pinned through unlink. |
| Queued authority reply | For each of grant and child, hold the actor after the real service queues a challenge-correct reply. Revoke the generation with both peers live, then resume. Repeat with only the absolute cutoff expired, including a reply delivered in fragments. Require refusal at receive and no scope, child proof, paused state or committed effect from that reply. Also revoke after receipt but before the consuming decision. |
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
