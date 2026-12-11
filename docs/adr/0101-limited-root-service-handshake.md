# 0101 Limited-root service and installing-owner handshake

Status: Accepted by the owner on 2026-12-11. D2 Option 1 keeps the limited-root service.
The owner approved A (use-time validity), B1 (the fixed root actor launch attestor) and
M1 (launch inside the service unit). The owner rejected relaxed namespace equality,
M2 (privileged namespace join), M3 (removing the service sandbox) and M4. The P3 B2
witness remains required. On the same date the owner approved S1, adding SETPCAP to
the service bound solely for the B1 credential drop. S2 and S3 were rejected. The
freeze exception is unchanged.

## Decision

For standalone Linux TEST,
**the installing owner's own user runs all workloads; only the arxd service runs as limited root; no extra accounts.**
The confined supervisor owns the release database, ledger and enrollment. The actor, QEMU,
writer and quota observer run with the installing owner's verified credentials. The
fixed launch transition, including the B1 actor attestor, ends before a role qualifies.
Keep the supervisor's UID/GID 0 and NNP. S1 sets its exact capability ceiling to
`0x1c1` (CHOWN, SETGID, SETUID, SETPCAP).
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

### Ownership of both listener names

The private profile uses two supervisor-created listeners. P2 uses the pathname and ACL
above. B1 uses a separate `SOCK_SEQPACKET` listener at
`/run/arxcovo/installed/registration/launch.sock` (root:root, directory `0700`, socket
`0600`, no extended/default ACL). B1 connects before the drop. The owner-role actor
retains only its authenticated registration connection. Include the fixed registration
name, installation, boot, unit revision, current invocation and supervisor identity in
the protected launch manifest. A successor never registers at its predecessor's endpoint.

Use one root-owned installation lock outside the service-cleaned subtree for all legitimate
mutations of **both** names and their ancestry. Hold it from before lookup until cleanup
and pin retirement. Use `RuntimeDirectoryPreserve=yes` and explicitly
`FileDescriptorStorePreserve=restart`. For each name, after bind and before serving,
register four role-named slots with PID 1: held parent, no-follow `O_PATH` pin of the
pathname inode, original supervisor pidfd and write-sealed manifest. The manifest binds
its slots to the listener role, parent/leaf identity, basename, installation, stage,
boot, unit revision and invocation. Use `NotifyAccess=main`, bounded
`FileDescriptorStoreMax=` sized for both sets plus storage, and `FDPOLL=0` for these
pins. Verify manager receipt and inventory. The listening descriptions stay close-on-exec
and out of the store, launch manifest and child fd transfers. Keep these slots distinct
from P0 storage activation. [systemd descriptor store](https://systemd.io/FILE_DESCRIPTOR_STORE/)

- **Completed stop or failed open.** Close admission, revoke and drain sessions, close both
  listeners, then under the lock revalidate each present parent/name against its retained
  inode, type, IDs, ACL and manifest. Unlink only the exact held leaf, sync its parent,
  then retire its slots and confirm manager removal. Finish before releasing the lock or
  reporting clean shutdown. An absent never-created listener needs no cleanup. Failed
  comparison or sync is an incomplete cleanup. A completed systemd stop can discard store
  entries while the directory survives. Never rely on those entries surviving a later start.
- **Crash restart.** Acquire the same lock and validate each returned slot set against
  the protected predecessor deployment, boot, revision and manager activation. Require
  exit on the original pidfd, retirement of old grants, drainage of the old actor and
  workload subgroups and no pending predecessor jobs. For each retained name a bounded
  probe with that listener's socket type must return `ECONNREFUSED`. Check the held parent against the anchored live
  directory, validate mounts in their own namespaces, and compare the no-follow named
  object with the **held** pathname inode and its exact metadata. Hold lock and pins
  through `unlinkat` and parent sync, then retire the slots. Bind and register fresh
  listeners for the new invocation. Never reuse a listening connection.
- **Ambiguous leaf.** A foreign same-shape socket, a live listener, an incomplete slot
  set, a surviving name after pin loss or a crash between bind and registration stays
  in place. An empty name with a complete retired predecessor can be reconciled only
  after the same drainage and parent checks. Fail TEST closed for either disputed name.
  Ordinary service readiness is independent of TEST listener creation and cleanup.
  [systemd store preservation](https://www.freedesktop.org/software/systemd/man/258/systemd.service.html#FileDescriptorStorePreserve=)

Change `crates/arxd/src/service/linux_test_installed/actor.rs` together at `ACTOR_SOCKET`
(356), `serve` (396–399) and `serve_on` (477–482). Connect every lane to the new listener and
explicitly give `HandoffStager` the pinned owner runtime. Deriving the handoff directory from
the listener's parent would put it in the service directory. Update the corresponding service
bind and restart setup (`authority.rs:188–200`, `actor.rs:548–574`). Authenticate every
accepted connection under (c), including the dedicated authority and control connections.

### Ordering service readiness and TEST admission

1. The supervisor is `Type=notify`. Capture trusted service-entry evidence before input.
   Complete ordinary service setup, register its shutdown-owned TEST control entry with
   admission closed and send `READY=1` for ordinary tools. No actor start job or P2
   accept may delay that notification.
2. After readiness, an enabled selection enqueues an open. Without one, only the
   authenticated stage-digest-bound control may open TEST lazily. Serialize eager and
   staged opens in one construction slot, revalidate selection and pins there and cancel
   pending waits on shutdown. Run P0, store opening/reconciliation and P1 before binding
   either listener. Register the B1 and P2 pins, then start one fixed attestor for this
   activation under M1. A P1 failure creates neither listener.
3. Authenticate the final actor, enroll the three P2 lanes and publish the record under
   (a). The service's control-lane `Enrolled` write (`authority.rs:323–337`) grants
   only a provisional session. Start servicing its bounded issuer-open grant reads
   immediately so the reverse witness can complete. No child or workload effects qualify.
4. The actor reads control `Enrolled`, opens the installed issuer through
   `actor.rs:458–494` and `vm/linux_installed.rs:244–255`, completes its anchored named
   read and live grant/scope comparison, then sends a one-shot **issuer-ready** acknowledgment
   on the authenticated registration channel. Bind it to a service challenge, original
   actor pidfd, both role identities, generation, published enrollment/epoch and cutoff.
   Acknowledge only successful issuer construction. The service checks the actual sender,
   same live session and current generation. Publish TEST, register tools and dispatch only
   when this acknowledgment **and** P3 B2, ledger and qualifier binding all succeed.
   A paused actor, timeout, bad record, lost ack or failed P3 retires provisional state.
5. A service stop or crash fences the whole activation including its actor subtree.
   On restart use fresh registration, actor launch, P2 session and issuer-ready ack after
   predecessor drainage. There is no independent actor unit to restart. An ambiguous
   cleanup or failed launch leaves ordinary tools available with TEST closed.
   [systemd service readiness](https://www.freedesktop.org/software/systemd/man/258/systemd.service.html#Type=)

## (c) Authenticate the process in both directions

**At connect and accept.** Before speaking the application protocol, each side reads
`SO_PEERCRED` and obtains the original peer pidfd from that connected socket with
`SO_PEERPIDFD`. Retain both the socket and the pidfd. Reject exit, hangup, unavailable peer
binding or a credential mismatch. Never reopen a numeric PID to recover a missing handle. For
each lane, match the live peer to the original registered role pidfd, boot and service activation.
A service-created listener and an actor connection made after its final credential transition
are essential to the meaning of those credentials.
[Linux socket implementation](https://github.com/torvalds/linux/blob/v6.18/net/core/sock.c)
and [UNIX peer credentials](https://man7.org/linux/man-pages/man7/unix.7.html)

**Independent evidence.** Query the protected system manager with each original process
handle (`GetUnitByPIDFD`). Both must belong to the same enrolled `arxd.service` unit,
effective definition, boot and manager invocation. Only the supervisor may match its
`MainPID`. For the actor, require the original **spawn-time child pidfd**, pinned actor
sub-cgroup, B1 registration and post-exec identity. Match these to the peer pidfd on
every lane. A sibling in the right unit, even in the right subgroup, fails. Bind the
supervisor and actor separately to birth ticks, image and final thread credentials.
Connect-time credentials and a pidfd alone survive re-exec and cannot establish these
facts. [systemd manager API](https://www.freedesktop.org/software/systemd/man/258/org.freedesktop.systemd1.html)

### M1. Placement and role identities

The owner approved M1 on 2026-12-11. The private generator must retain
`packaging/linux/arxd.service` as the single unit for this pair, keep its supervisor in
`DelegateSubgroup=supervisor`, and retain `ProtectSystem=full`, `ProtectHome=yes`
and `PrivateTmp=yes` from `packaging/linux/50-arxcovo-standard-rights.conf`. Replace
the separate actor-unit requirement in `packaging/linux/test-private/actors.md` with
a fixed child launch. Move the existing actor controller delegation (cpu, cpuset, memory,
pids) into a sibling actor subtree within the unit. Place the actor in its own process
leaf and give the owner only the delegation needed for workload leaves below that
subtree. Pin the cgroup2 root, subtree and process leaf. Keep the unit root, supervisor
subgroup, sibling placements and listener ancestry outside the owner's mutation rights.
These are private packaging requirements. The writer and quota observer keep their units.

The service launches the fixed B1 child directly into the pinned actor leaf and retains
the pidfd returned at birth (`CLONE_INTO_CGROUP | CLONE_PIDFD`). It inherits the
supervisor's PID, user, cgroup and mount namespace objects without namespace creation or
entry. Sub-cgroup membership changes the cgroup path, not its namespace. Check all four
held type/device/inode pairs before drop and at final entry, together with the two
distinct cgroup placements and the inherited sandbox's actual writable paths. No alias
of protected state may become writable by the owner. Mismatch refuses.

Use the real manager invocation for the service field. For the distinct 16-byte actor
invocation field, the supervisor mints a fresh nonzero launch ID before spawn, unequal to
the service ID and never reused. Bind it to the service activation, attestor challenge,
spawn pidfd, start time and pinned actor subgroup. Deliver it in protected registration
and verify it again after final exec. Use that registered role ID consistently in Hello,
grant, enrollment and both witnesses. The shared systemd `INVOCATION_ID` authenticates
neither the actor child nor this role ID. Preserve the frozen unequal-ID check and wire.

### B1. Witness the final actor exec

The small root B1 attestor replaces itself with the owner-role actor. PID 1 directly
starts only the enrolled `arxd service run`. The writer manager neither produces nor
consumes launch evidence.

1. Before application input the verified supervisor pins its own executable, boot,
   start time and namespace handles, installs the namespace policy below and arms its
   original exec monitor. At the M1 spawn it verifies the fixed attestor ELF from
   protected installation state, executes it by held descriptor in the child and retains
   the birth pidfd. No caller supplies a path, fd, argv, UID or command.
2. Over the root registration listener authenticate both directions before drop. Check
   peer credentials, socket-derived pidfds, boot, current service definition and invocation.
   The child requires the protected supervisor main process. The supervisor requires its
   original M1 child in the exact pinned leaf. Bind fresh challenges, the actor launch ID,
   expected argv, trusted loader and independently enrolled release identities to those
   tasks. Compare both roles' actual self-image and four namespace handles. Refuse a
   duplicate registration, unexpected sender, wrong manifest, stale listener or extra fd.
3. The attestor opens the fixed arxd ELF relative to protected directory handles without
   symlink traversal. Require a regular root-controlled file, immutable contents and loader
   dependencies, no set-ID bits or file capabilities, and exact release digest and inode.
   Authenticate that held image to the supervisor. Recheck the named release against it.
4. **Single-threaded credential transition.** First verify the exact B1 ceiling and the
   effective capabilities needed for each step. Set NNP, clear supplementary groups, then
   set real/effective/saved/filesystem GIDs to the owner while SETGID is effective. Drop
   every present bounding-set bit while SETPCAP is still effective. Set all four owner
   UIDs while SETUID remains effective. Clear any remaining effective, permitted,
   inheritable and ambient capabilities. Check all four UID/GID slots, empty groups,
   NNP and **all five** empty capability sets before executing the held arxd fd with
   `execveat(AT_EMPTY_PATH)` and the fixed `linux-test-actor` argv. Close unrelated fds.
   On any error exit before final exec. [Linux bounding-set drop](https://man7.org/linux/man-pages/man2/PR_CAPBSET_DROP.2const.html)
5. Preserve only the designated registration connection in addition to the documented
   ordinary fds. On single-threaded final entry restore close-on-exec before fork or input.
   Repeat the thread credential checks, arm the original actor exec monitor, and answer
   the outstanding challenge with kernel sender credentials, the actual self-image and
   four namespace handles. The supervisor requires the original launch pidfd now sending
   as the owner, the same held image still named by the release, the correct subgroup,
   and equality of all four namespace pairs. The actor reauthenticates the supervisor
   before P2. A positive response on the inherited endpoint alone proves no transition.
   [Linux descriptor-based exec](https://man7.org/linux/man-pages/man2/execveat.2.html)

#### S1. Capability custody for the B1 launch

On 2026-12-11 the owner approved S1 and rejected S2 and S3. Specify this exact setting
in `packaging/linux/50-arxcovo-standard-rights.conf`:

```ini
CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_CHOWN CAP_SETPCAP
```

SETPCAP is bit 8. The installed service bounding mask becomes `0x1c1` (449). Retain
NNP, the filesystem sandbox and the existing purposes of bits 0, 6 and 7. The **sole
permitted use** of bit 8 is the fixed B1 launcher's irreversible reduction of the
actor's capabilities before handover. The actor enters and runs with all five sets empty.

- **Supervisor lifetime.** At trusted single-threaded service entry clear bit 8 from
  effective before servicing any input. Its presence in the bounding set lasts for the
  service activation. Only the authenticated main thread that spawns B1 may retain it
  in permitted, and only while that activation can still launch B1 (including a staged
  open after READY). Discard it from permitted when launch is permanently closed. Start
  ordinary workers from a context that has already cleared it from permitted and
  effective. Keep inheritable and ambient empty everywhere. The supervisor never
  exercises SETPCAP. Requests, storage, enrollment, trim and unrelated child launches
  cannot raise it, borrow the launch thread or select an executable, capability or fd.
- **B1 lifetime.** Only this fixed, single-threaded child inherits the launch thread's
  permitted bit. At entry verify the inherited service bound `0x1c1` and activate
  SETPCAP from that child's permitted set for bounding-set drops only. As the first
  step toward zero, drop CHOWN from the child's bound and clear it from permitted and
  effective before registration traffic. The transition ceiling is now exactly
  `0x1c0` (SETGID, SETUID, SETPCAP). Clear ambient and inheritable and verify both zero.
  Finish the ordered credential drop above, including the SETPCAP bounding bit itself.
  Dropping a bounding bit does not clear effective or permitted. Clear those too,
  verify the five zero sets before fd-exec and verify again at final entry. An error
  terminates the child. No privileged launcher survives handover.
- **Kernel limit.** `PR_CAPBSET_DROP` can only remove bits from the calling thread's
  bound. `capset` cannot add to permitted, and effective must be a subset of permitted.
  Linux SETPCAP can also manipulate securebits and add a bounded bit to inheritable.
  S1 authorizes neither operation. The fixed launcher only clears inheritable and ambient,
  uses a non-set-ID ELF without file capabilities, and keeps `NoNewPrivileges=yes`.
  File capabilities on exec cannot add to permitted under NNP. These constraints keep
  authority inside the four named bits throughout the transition. [Linux capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html)
  and [kernel no-new-privileges rules](https://docs.kernel.org/userspace-api/no_new_privs.html)

#### Strict mask predicates

Source lines below refer to the pre-S1 head `577f25b6`. Rust paths are relative to
`crates/arxd/src/`. Apply the mask changes together when implementing S1. Keep exact
equality for bounding sets and keep subset checks where the predicate permits fewer
effective or permitted bits. Never accept either mask indiscriminately at a shared entry.

| Predicate or observation | Required disposition |
| --- | --- |
| Packaged standard service | `packaging/linux/50-arxcovo-standard-rights.conf:3`, `scripts/test-service-artifacts.py:236` and `exec/hierarchy/parse.rs:466–475` must agree on the four names and exact ABI value `0x1c1`. The installed check documented at `docs/host-onboarding.md:690,766–767` must verify the new line. |
| Standard-service hardening (R4) | `exec/hierarchy/parse.rs:175–202` requires one exact NNP line and one exact CapBnd line. For the installed service change the latter from `00000000000000c1` to `00000000000001c1`. Setup (`exec/hierarchy/setup.rs:230`), cleanup (`exec/hierarchy/a5.rs:40`) and installed owner readiness (`service/owner_linux/backend.rs:122`) must use this role's expected mask. Preserve the existing strict parser refusals and rights classification. Update service fixtures at `exec/hierarchy/parse.rs:421–475,673–676`, `exec/hierarchy/fake.rs:136,1274`, `service/unix_bridge/tests/a6.rs:42` and hosted checks at `exec/disposable.rs:517–552`. |
| Storage helper authenticating the supervisor | `vm/linux_storage/native/installed/custody/helper/peer.rs:59,102,159–178,261–273` checks each live thread. Exact CapBnd becomes `0x1c1`, Inh/Amb remain zero and NNP remains one. Eff stays within `0xc1` on all supervisor threads. Prm may be within `0x1c1` only on the pinned manager main TID, and stays within `0xc1` everywhere else. Match that TID against the original service identity. Reject any other bit or role. |
| Trim, P0 and installed launch attestation | ADR 0100 Decision 1's full thread census, P2 launch registration, issuer and P3 B2 use the **same** role-specific profiles. P0's supervisor bound becomes `0x1c1`; DAC bypass and SYS_ADMIN remain absent. A live transitional B1 is unqualified for trim or workload admission. Step 3e's `StockTrimPolicy` must apply the updated supervisor rule and the all-zero workload rule. `vm/linux_storage/native/provisioning/trim.rs:9–11,28–42` currently accepts revision/workspace-bound exclusion evidence; it has no literal capability mask to replace. |
| Actor, bootstrap, guest and QEMU | Actor `service/linux_test_installed/actor.rs:54–92,376` and bootstrap `vm/linux_bootstrap.rs:90,246–268` keep **CapBnd exactly zero**, as well as Inh/Prm/Eff/Amb zero. For child evidence `vm/linux_test_admission/owner_custody/native/child.rs:376,466–490` and the paused KVM observer `vm/linux_kvm_paused/native/process.rs:264–275,290–319` feed `vm/linux_test_admission/owner_custody.rs:123–130,189`, which still requires five zero masks. The former actor template's empty bound (`packaging/linux/test-private/actors.md:49`) is the final-role expectation under M1. |
| Writer and quota observer | Each final storage role retains NNP and five zero sets, including exact CapBnd zero. The separate storage-role transition ceiling in ADR 0100 remains `0x1c0`. Writer checks at `vm/linux_storage/native/installed/custody/helper/peer.rs:241–258,298–306` retain five zero masks. Frozen `vm/linux_storage/native/owner_authority.rs:537–565` requires Inh/Bnd zero and one claim group; `vm/linux_storage/native/provisioning.rs:354–366` checks the complementary Eff/Prm/Amb zeros. |
| Separate cluster-build broker and its CI roles | Keep broker CapBnd exactly `0xc1` (193) and its existing child bounds. Where hierarchy code is shared, choose the expected profile from the trusted entry for the installed service or the separately launched broker. The broker has no B1 launch. Under `tools/ci/m3-containers/` retain `executor-probe.py:64,227,331`, `delegated-build-probe.py:383,1028`, `bootstrap.c:49,195–203,559,690,899`, `isolation.py:821,856–864,993,1007,1385–1391` and the exact broker fixtures in `fixture.py:30`, `pins.json:55`, `test_executor_probe.py:64` and `test_isolation.py:160–168`. They attest that broker or its isolated roles. |

#### Continuity through use

Bind one non-renewable generation to both original role
pidfds, unit revision and manager invocation, actor launch ID, subgroup, image pins and
monitors. Recheck it at publication, issuer return, P3 and each use, including the live
thread roster, IDs, groups, five capability sets and NNP from the authenticated roles.

Install a seccomp filter in single-threaded supervisor entry under NNP before application
input, helper launches or worker threads. The M1 launcher, final actor, later threads and
children inherit it across fork/exec. Verify the protected filter installation and
inheritance at both registrations. Reject unsupported syscall ABIs (including compat
and x32 on this x86-64 profile), `setns` in all forms, `unshare`, and legacy `clone`
with namespace flags. Keep ordinary thread creation and child exec. For `clone3` the
flags are behind a user pointer. A classic seccomp filter cannot inspect that structure.
Preserve the real `CLONE_INTO_CGROUP | CLONE_PIDFD` birth path. On the pinned kernel,
`clone3` creates a new task and cannot move its caller. For an enrolled **thread**,
Linux forbids `CLONE_THREAD | CLONE_NEWUSER` and new PID namespaces with `CLONE_THREAD`.
A new mount or cgroup namespace in the existing user namespace requires SYS_ADMIN,
absent for both roles. Thus no new thread of either role can leave the four protected
namespaces. A separately created process, including one in a new user namespace, never
matches the enrolled role pidfd. Require the kernel checks, attach point, blocked
syscalls, thread cases and successful production child clone/exec in the specified guest.
Refuse if any supported ABI permits movement. Held nsfds and empty workload capabilities
alone do not enforce continuity.
[Linux clone rules](https://man7.org/linux/man-pages/man2/clone.2.html) and
[seccomp filter inheritance](https://man7.org/linux/man-pages/man2/seccomp.2.html)

Qualify a per-task, non-inheriting perf `remove_on_exec` event armed in each verified final
entry before input or fork. Pin the original event on the authenticated channel. Removal,
hangup, error, lost custody or death permanently invalidates the generation. Test same-image
exec and exec by a secondary thread that kills the monitored thread while the process
pidfd stays live. A permitted child exec must leave its parent's monitor live. Denied perf
or a monitor whose invalidation cannot be ordered before use closes TEST. The event covers
subsequent exec only. [Linux perf event attributes](https://man7.org/linux/man-pages/man2/perf_event_open.2.html)

The two actual process births and the M1 registration supply role identity throughout
the session. A peer in the same unit that lacks the original role pidfd always refuses.

### A. Check authority at receipt and use

| Traffic | Receiver contract |
| --- | --- |
| Request/control `Frame` | Each lane checks its challenge, expected verb/role, installation, boot, invocation, ordered sequence, request scope and absolute monotonic deadline (`service/linux_test_installed/protocol.rs:99–125`). `Session::accept` at line 275 enforces direction, binding, order and expiry. Compare the carried scope to the actual operation at dispatch. Match the sender to the original lane and live generation. Authenticate the initial peer before accepting any preamble. |
| Launch registration and validity evidence | The private channel authenticates each sender, challenge, role, bounded fd manifest, boot, original role pidfds, unit revision, manager invocation, actor launch ID, generation and cutoff. It supplies independent evidence for all three P2 lanes. |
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
3. **Carry the original binding.** Extend the non-frozen actor `RequestScope` with an
   operation-owned context, shared by the fence and issuer calls for this one operation.
   Bind issuer, original role handles, generation/revocation mapping, attempt, request
   ID and earliest absolute cutoff. Each exchange can only shorten it. Make the context
   available to the approved receive/child hunks for the duration of their synchronous
   calls. Explicitly propagate it across worker handoffs and later QMP polls. Keep it
   with the exact attempt's provisional `Held` and paused observation, through the
   journal intent and release. No global “latest” binding or change to frozen proof
   shapes. Before a guest request exists, issuer-open uses a bounded, enrollment-only
   context for the reverse witness. It cannot authorize a guest operation.
4. **Order revocation with the local effect.** Use a kernel file lock for this generation,
   on a protected regular inode. The supervisor and actor have separate open file
   descriptions for the same pinned inode. Authenticate the actor's read-only description
   on registration. The actor serializes its own effect sections and holds a shared lock
   only for one local transition or one nonblocking write/flush poll. The supervisor
   serializes its own transitions and takes the exclusive lock to finish revocation.
   Keep this lock out of RPC, QMP waits and journal I/O on behalf of a remote caller.
   On revoke first latch **closing** in the supervisor-written shared state so new actor
   entries refuse. Acquire exclusive, drain every prior shared section, publish retired,
   then acknowledge. Bound drainage; on timeout keep admission closed and fence/drain the
   whole activation before recovery. Never report completed revocation while a holder
   might still write. [Linux file-lock ownership](https://man7.org/linux/man-pages/man2/flock.2.html)
5. At `native/evidence.rs:419–452` retain the context across child and endpoint sampling.
   At `native/gates.rs:137–161` check it under the local shared section before installing
   paused state. At `gates.rs:117–130` and `native/fence.rs:243–266`, pass the same
   binding through fresh scope to the supervisor. Bind the journal transition to the
   expected revision and that generation's serialized, live authorization; charging
   the original cutoff includes waits. The affirmative journal result is intent only.
   No lock, reply or permit received over the network can stand in for the actor's
   actual write guard.
6. At `gates.rs:218–277,286–311` finish potentially blocking re-observations first.
   In the final local callback, try the shared lock; while held, recheck the original
   binding, live peer pidfd, evidence monitors, closing state, cancellation and earliest
   monotonic cutoff. Retain the guard **through** the one nonblocking GO `sendmsg` or
   each QMP write/flush poll. Release it before another poll or await. A new poll must
   reacquire and revalidate. A pause after an affirmative remote reply holds no shared
   lock and conveys no permission. A later grant never extends an earlier child cutoff.
   The same guard protects local publication of paused state. Order an admitted in-flight
   poll before acknowledged withdrawal; classify its outcome from the real I/O result.
   If the supervisor dies or a permit/ack is lost before local admission, refuse with
   zero new bytes. Close the session on lost registration or uncertain intent. If a
   write could already have occurred, record uncertain/quarantined
   on recovery, retain the spent marker and never replay. Distinguish a confirmed effect,
   a provably unwritten refusal and uncertain delivery. Keep the production child verb
   closed until its journal-backed producer exists.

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
any launch change beyond B1 and M1, stop and return the dependency to the owner.

## Prior decisions

Ranges use the same base as the unfreeze list.

| ADR and base lines | Effect of this amendment |
| --- | --- |
| [0091](0091-linux-owner-account-service-profile.md) 7, 21–24 | Retains the owner account, specifies the private TEST listener and enrolled-UID read grant, and changes the standard service bound to `0x1c1` for S1. |
| [0094](0094-installing-owner-execution-accounts.md) 45–52, 57–63 | Makes the separate Linux service identity explicit and specifies the single readable enrollment record. The service retains protected operational state and authenticated client access. |
| [0099](0099-installing-owner-linux-test-custody.md) 8–19, 50–59 | Extends the two witnesses' peer evidence and replaces the blanket observer freeze only as listed. M1 refines the manager launch to the service and its attested actor child. Preserve child proof and all role credential checks. Its Proposed status continues. |
| [0100](0100-linux-test-v1-composition-and-userspace-producers.md) 286–300, 689–739 | S1 changes the supervisor trim profile and authorizes the bounded credential drop. B1 and M1 replace the separate actor unit and path-based launch. The fixed child inherits the service namespaces. |
| [0100](0100-linux-test-v1-composition-and-userspace-producers.md) 916–922, 958–963, 969–999 | Replaces the P2 listener/observation and publication rules, the blanket freeze, and B2's record-plus-socket-only construction and `0400` check. Add the published inode pin and protected evidence to the accepted session. Keep `ActorSession` as B2's only input. |
| [0100](0100-linux-test-v1-composition-and-userspace-producers.md) 1020–1057, 1804–1807 | Replaces cross-UID observation and specifies repeated independent live evidence. Extends hosted execution to the real handshake and its refusals. Hardware qualification remains separate. |

ADR 0100 lines 286–300 govern final-role rights as amended by S1. Lines 450–457
still govern root database custody.
Within 689–748 retain the supervisor, storage-role launches, owner-only Sentinel setup
and every role's final credential and placement checks. Lines 1059–1065 and 1126–1156 still govern probes,
census and independent B2 reviews.

## Acceptance

Execute the Linux tests in **hosted CI before implementation review**. Use a disposable
systemd environment, the shipped umask, real ACLs, distinct credentials and production
observer paths. Capture assertions and refusal results. Cross-compilation, test discovery,
skipped privileged cases and same-UID mocks cannot pass this gate.

**Hosted boundary before Step 3e.** Use a GitHub-hosted Ubuntu 24.04 x64 **larger
runner, 16 vCPU / 64 GB**, with QEMU system emulation. Provisioning that runner class
and permitting this repository to use its configured label is an infrastructure dependency.
Stock `ubuntu-24.04` is too small. Pin the Arch guest to **8 vCPU and 32 GiB RAM**
(`-smp 8 -m 32G`), Linux 6.18 and systemd v258 as PID 1. Set the staged fixture demand
to 2 vCPU, 2 GiB guest RAM and 1 GiB overhead. In the Arch guest record actual
`available_parallelism` and `MemAvailable`; assert the real deployment check sees
at least 2 CPUs after halving and at least 3 GiB after subtracting 16 GiB. Fail on
lower effective capacity. Do not stub or override `native/deployment.rs:138–168`.
[GitHub larger-runner specifications](https://docs.github.com/en/actions/reference/runners/larger-runners)

Run the generated M1 service profile, cgroup v2, real UIDs and shared-GID negative
fixture in that guest. Qualify ACLs, fd-store handback, socket pidfds, manager lookups,
sender credentials, immutable image custody, original perf events, namespace filter,
child clone/exec and guarded effects under the shipped rights. Record release, kernel,
systemd, effective unit and actual per-thread capability fields. Run the positive S1
launch with the generated drop-in and the negative cases with missing or extra bits.
The fixture cannot supply launch privileges. [QEMU system emulation](https://www.qemu.org/docs/master/system/introduction.html)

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
  this test. Assert M1 namespace equality and the S1 credential transition independently.
  A launcher with test-only privilege cannot qualify the installed journey. For queued
  child-reply negatives, use the real actor receiver and validity source. A protocol
  fixture may delay a challenge-correct child reply on a real socket.
  Record it separately from the installed case, which needs a real journal-backed child
  verb. Until that exists, assert the current service refuses child and leave the positive
  installed child case pending. After Step 3e repeat the journey with shipping producers.

| Case | Required result |
| --- | --- |
| Enabled startup, staged open, service crash | Start the real private service with empty runtime. Verify ordinary READY, P1, B1 launch in the same unit, three authenticated P2 lanes, issuer-ready and P3 before TEST publication. Start disabled, verify no listener, then race authenticated staged and eager opens. Crash the service and verify the old actor drains, the new invocation launches a distinct child and old grants refuse. |
| Actor readiness | Pause the actor after control `Enrolled` and independently make its anchored named read or grant comparison refuse. Even if service B2 has passed, no TEST publication, dispatch or guest effect. Test stale, duplicate and wrong-sender issuer-ready acknowledgments and the bounded timeout. |
| Listener ownership on stop and restart | Complete a clean stop/start with both names removed, parent syncs complete and no retained slots needed. Crash with both names live and recover from both verified pin sets. For each name in turn substitute a foreign same-shape inode, lose its pins or crash before registration. Keep the disputed leaf and TEST closed while ordinary READY succeeds. Test an old B1 manifest against the successor. |
| B1 launcher and final entry | At the real M1 boundary verify the service bound `0x1c1`, the child's transition to `0x1c0` and then five zero sets before and after fd-exec. Refuse missing SETPCAP, an extra bit or failed drop. Reject wrong/replaced/writable ELF, wrong loader, bad groups/IDs, failed fd-exec and missing or wrong-task post-exec registration. |
| S1 capability predicates | Check stable rosters at startup, staged open, trim, enrollment and restart. Refuse the old `0xc1` service bound, any superset, bit 8 effective on a serving thread, or permitted on a request worker. Exercise a request worker's inability to enable the bit. Refuse even an otherwise empty actor, guest or storage-role profile with only bit 8 in CapBnd. Verify the separate build broker still accepts its exact old mask and rejects the service mask. |
| Four-namespace comparison | Compare the supervisor and B1 child before drop and assert **four actual equal pairs**, distinct pinned cgroups, one manager unit/invocation and distinct registered role IDs. Test different mount objects with identical paths, substitute each namespace handle and try a sibling in the right leaf. Each refuses. |

| Queued authority reply | For each of grant and child, hold the actual receiver after the sender queues a challenge-correct reply (use the child fixture above until its installed producer exists). Revoke the generation with both peers live, then resume. Repeat with only the absolute cutoff expired, including a reply delivered in fragments. Require refusal at receive and no scope, child proof, paused state or committed effect from that reply. Also revoke after receipt but before grant return, during the provisional child witness, and between proof return and the consuming decision. Each must refuse. Include mutex wait in the cutoff and reject a wrong sender on a later fragment in both directions. |
| Revocation at the local effect | Pause after remote journal intent/affirmative reply and before the first GO send or QMP write. Complete revocation, resume and assert zero bytes and no new paused state. Let a later endpoint sample succeed after the original child cutoff. Both writes must still refuse. Interrupt between QMP polls, kill the supervisor before admission and during an admitted poll, and lose the commit acknowledgment. Verify confirmed, refused and uncertain/spent outcomes and no replay. |
| Exec and namespace continuity | In both roles test denied setns, unshare and namespace-changing thread creation through clone and clone3 (including a user namespace); check actual namespace pairs before and after. Verify a separate process cannot use the role's registration. Separately exec the same and different image from the original and a secondary thread. Deny perf in a negative case and require closure. Positively exercise the enrolled actor forking its legitimate child, the child's permitted bootstrap/QEMU exec, and a fresh successful actor witness afterward. Verify the child receives no authority socket or registration handle. |
| Enrollment access | Under `0077`, verify all five ACL entries by fd and stat `0440`. U reads and cannot write or replace. A different UID with the same primary GID cannot read. Same UID, wrong process may read but cannot enroll, get a grant or use the ledger. |
| ACL shape and publication failure | Refuse bare `0440`, `0400`, wrong/missing named UID, extra named reader or group (even masked), nonempty group/other, wrong mask, owner or group. Exercise unsupported ACLs, readback failure and failed file/parent sync. Verify no usable session. |
| Record substitution | Refuse symlink, extra link, wrong size, mount, changed bytes and replacement by a new inode with identical bytes. Keep the old fd open across rename. The actor's continuing named check and B2 must each detect stale identity. |
| Socket permissions | Verify exact directory and pathname ACLs. U can connect but cannot list, create, unlink, rename or replace in the listener directory. Deny shared-GID foreign UID and reject extra/default ACLs. Stage a bootstrap handoff and resolve QMP only in the owner-private runtime. Refuse a foreign stale leaf without removing it. |
| Process and unit substitution, both directions | Refuse a sibling with the same UID and even the same ELF/unit membership, a forged invocation, wrong image, namespace or thread profile, a swapped lane, a transferred endpoint, PID reuse and a dead original peer. Re-exec to a different image and to the same inode, including from a secondary thread. The old session must refuse even with a live pidfd. Reject a replaced unit/drop-in or manager incarnation between pin and use. |
| Interrupted authentication and fences | Kill a peer between enrollment and P3, withdraw a live grant and lose the evidence producer. No ledger, qualify, create or guest birth may proceed. Refuse wrong principal/installation or missing/mismatched P1 epoch. Run the strict compiler probes, masked caller census and frozen-source diff. Require independent product/code and separate security reviews for B2. |

Installed stock-Arch cold start, restart, namespace layout, peer attestation and the full
Linux TEST/Sentinel journey are **unverified on real hardware**. Only the owner can qualify
the installed route through the existing Path A procedure.
