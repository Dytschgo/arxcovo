# 0101 Limited-root service and installing-owner handshake

Status: Accepted by the owner on 2026-12-11. D2 Option 1 keeps the limited-root service.
The owner approved A (use-time validity), B1 (the fixed root actor launch attestor) and
M1 (launch inside the service unit). The owner rejected relaxed namespace equality,
M2 (privileged namespace join), M3 (removing the service sandbox) and M4. The P3 B2
witness remains required. On the same date the owner approved S1, adding SETPCAP to
the service bound solely for the B1 credential drop. S2 and S3 were rejected. S1 did
not change the freeze. On 2026-12-12 the owner approved [packaging option A](#owner-decision-2026-12-12-d2-2-packaging-option-a)
and then [environment option C](#owner-decision-2026-12-12-d2-2-environment-option-c).
The owner separately approved [three Step 3e changes](#step-3e-quota-view-exception-2026-12-12)
to recognize the enrolled read-only quota view. The owner also approved
[account lookup option A](#owner-decision-2026-12-12-d2-2-account-lookup-option-a)
on 2026-12-12. On 2026-12-13 the owner approved
[lookup identity option 1](#owner-decision-2026-12-13-d2-2-lookup-identity-option-1).
The lookup service uses a dedicated static locked non-login system identity
instead of a transient one. The owner rejected options 2 and 3. Also on 2026-12-13
the owner approved the [Proof 3 entry grounding](#owner-decision-2026-12-13-d2-2-proof-3-entry-grounding-a1-and-b1):
A1 (refuse post-stop when `MAINPID` or `MAINPIDFDID` is present), B1 (a bounded
pre-relocation client of PID 1's `/run/systemd/private` D-Bus endpoint), the closed
per-role environment allowlist pinned to `systemd v259.5`, and the minimal Proof 3
scope for the static B1 attestor and actor re-entry `argv`. The owner rejected
options A2, A3 and B2 of that decision. On 2026-12-14 the owner approved the
[pre-D2-2 amendment](#owner-decision-2026-12-14-pre-d2-2-amendment): a closed
two-profile systemd table, no listener descriptor store in v1, an explicit D2-3 check
list, and fixed paths with matched-generation upgrade and release pins. The owner
rejected per-build single profiles, `FileDescriptorStoreMax >= 8`, keeping the shipping
credential history row in D2-3, and versioned generation directories. Later on
2026-12-14 the owner settled the
[PR #985 P1/B2 security gate](#owner-decision-2026-12-14-pr-985-p1b2-security-gate-resolution):
options 1A, 2A and 3A, rejecting 1B, 2B and 3B. Then, also on 2026-12-14, the owner
extended 3A to the CLI start preflight and ordered Linux `start` before `enable`
([start preflight option S1](#owner-decision-2026-12-14-startpreflight-option-s1-and-start-before-enable)),
rejecting start preflight option S2. These two labels are unrelated to the 2026-12-11
capability options S1 and S2 above. On 2026-12-16 the owner approved
[Option B03-1](#early-retirement-of-launchsock-after-record-9--option-b03-1-2026-12-16):
the single-use `launch.sock` is retired right after record 9, so a crash after P3 leaves
`actor.sock` behind, and also `facts.sock` if
[ADR 0103](0103-installed-guest-observation-publisher-and-handoff.md#endpoint)'s export
was already bound. Also on 2026-12-16 the owner approved
[D2 Option 2-A](#sentinel-guest-sizing--option-2-a-2026-12-16): the Sentinel guests are
pinned at 4 vCPU / 8 GiB, replacing 8 vCPU / 32 GiB. Also on 2026-12-16 the owner approved
[E10](#one-time-legacy-pre-d2-2-retirement--e10-2026-12-16): a one-time retirement of the
single legacy pre-D2-2 installation on Sentinel, with no general bypass of the
matched-generation upgrade rule. Later on 2026-12-16 the owner approved
[Option E11-A](#sentinel-test-vm-capacity--option-e11-a-2026-12-16), which sizes the
`LH-07`/`LH-08` TEST VM at 4 vCPU / 4 GiB and keeps the 16 GiB owner reserve, and
[E10-Backup](#legacy-retirement-backup--e10-backup-2026-12-16), which settles how the legacy
installation is backed up, cleared and rolled back. On 2026-12-17 the owner approved
[Decision 1A](#decision-1a-addendum-2026-12-17-owner-approved-split-pre-p3-readiness-from-live-test-vm-admission),
which splits pre-P3 readiness from live TEST VM admission, and
[Decision B03 → 3A](#sentinel-test-vm-capacity--option-e11-a-2026-12-16), which sizes the
shipping-trace guest at 1 vCPU / 8 GiB. Later on 2026-12-17 Dylan's
[M2 decision](#sentinel-test-vm-capacity--option-e11-a-2026-12-16) reduced that guest to
1 vCPU / 4 GiB.

## Decision

For standalone Linux TEST,
**the installing owner's own user runs all workloads. Only the arxd service runs as limited root.**
No extra login or build account. The sole D2-2 exception for a dedicated locked
non-login system identity is the [account lookup service](#owner-decision-2026-12-12-d2-2-account-lookup-option-a)
([option 1](#owner-decision-2026-12-13-d2-2-lookup-identity-option-1)).
The confined supervisor owns the release database, ledger and enrollment. The actor, QEMU,
writer and quota observer run with the installing owner's verified credentials. The
fixed launch transition, including the B1 actor attestor, ends before a role qualifies.
Keep the supervisor's UID/GID 0 and NNP. S1 sets its exact capability ceiling to
`0x1c1` (CHOWN, SETGID, SETUID, SETPCAP) [in D2-2](#owner-decision-2026-12-11-d2-sequencing-option-a).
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
`launch.sock` is single-use: the supervisor
[retires it right after record 9](#early-retirement-of-launchsock-after-record-9--option-b03-1-2026-12-16),
while `actor.sock` stays until the activation stops.

Use one root-owned installation lock outside the service-cleaned subtree for all legitimate
mutations of **both** names and their ancestry. Hold it from before lookup until cleanup
and pin retirement. Use `RuntimeDirectoryPreserve=yes`.

**v1 stores no listener descriptor in PID 1**
([2026-12-14 decision 2](#no-listener-descriptor-store-in-v1-2026-12-14)). Keep
`FileDescriptorStoreMax=0` and the inherited descriptor set exactly `{0, 1, 2}`, as
[entry](#owner-decision-2026-12-13-d2-2-proof-3-entry-grounding-a1-and-b1) checks.
For each name, after bind and before serving, the supervisor itself holds the parent, a
no-follow `O_PATH` pin of the pathname inode and a record that binds them to the
listener role, parent/leaf identity, basename, installation, stage, boot, unit revision
and invocation. These in-process pins end with the activation, except that the
`launch.sock` pin ends when that name is retired after record 9. The listening
descriptions stay close-on-exec and out of the launch manifest and child fd transfers.
*Superseded for v1 on 2026-12-14:* the earlier design registered four role-named slots
per name with PID 1 (held parent, pathname pin, original supervisor pidfd and
write-sealed manifest) under `FileDescriptorStorePreserve=restart` and a bounded
`FileDescriptorStoreMax=`. A listener store needs a future ADR-approved unit revision
with its own entry grounding. [systemd descriptor store](https://systemd.io/FILE_DESCRIPTOR_STORE/)

- **Completed stop or failed open.** Close admission, revoke and drain sessions, close both
  listeners, then under the lock revalidate each present parent/name against its retained
  inode, type, IDs, ACL and record. Unlink only the exact held leaf and sync its parent.
  Finish before releasing the lock or reporting clean shutdown. An absent never-created
  listener needs no cleanup, and neither does a `launch.sock` already retired after
  record 9. Failed comparison or sync is an incomplete cleanup. Cold start and clean stop
  do not depend on a descriptor store.
- **Crash restart.** After an uncleaned stop (a crash, SIGKILL or incomplete cleanup), no
  held pin survives to compare a remaining private name against. The successor never
  reclaims such a name. It is a disputed leaf below. Ordinary READY still starts
  cleanly, and TEST stays closed until `/run` clears on reboot. When neither private
  name survives, acquire the same lock and require retirement of old grants, drainage of
  the old actor and workload subgroups and no pending predecessor jobs. Check the parent
  against the anchored live directory and validate mounts in their own namespaces. How
  the successor establishes predecessor exit without a stored pidfd belongs to the D2-2
  implementation and its independent review. If it cannot, TEST stays closed. Bind fresh
  listeners only after the successor independently passes its stage and P1 checks.
  Never reuse a listening connection.
- **Ambiguous leaf.** A foreign same-shape socket, a live listener, any private name that
  survives an uncleaned stop and a crash between bind and cleanup stay in place. Fail
  TEST closed for either disputed name until `/run` clears on reboot. Ordinary service
  readiness is independent of TEST listener creation and cleanup.

Change `crates/arxd/src/service/linux_test_installed/actor.rs` together at `ACTOR_SOCKET`
(356), `serve` (396–399) and `serve_on` (477–482). Connect every lane to the new listener and
explicitly give `HandoffStager` the pinned owner runtime. Deriving the handoff directory from
the listener's parent would put it in the service directory. Update the corresponding service
bind and restart setup (`authority.rs:188–200`, `actor.rs:548–574`). Authenticate every
accepted connection under (c), including the dedicated authority and control connections.

### Ordinary endpoint lifetime

Under [unit ABI option A](#owner-decision-2026-12-11-unit-abi-option-a), the manager
confines crash cleanup to the ordinary endpoint `/run/arxcovo/arxd.sock`. After a
crash or SIGKILL the successor must reach ordinary READY even with TEST closed.
[ADR 0009](0009-service-lifecycle-and-dedicated-execution.md#lifecycle-contract)
still fixes the public path and forbids `arxd` from reclaiming an occupied name.

Listing two runtime directories in one unit gives both the same preservation
policy. Removing their common parent `/run/arxcovo` risks deleting the private
subtree. Preserve `/run/arxcovo/installed` across restarts. A disputed TEST leaf
must retain its identity. Only the [installation-lock procedure](#ownership-of-both-listener-names)
may remove a verified private leaf after comparison, with parent sync before
pin retirement.

### Ordering service readiness and TEST admission

1. The supervisor is `Type=notify`. Capture trusted service-entry evidence before input.
   Complete ordinary service setup, register its shutdown-owned TEST control entry with
   admission closed and send `READY=1` for ordinary tools. No actor start job or P2
   accept may delay that notification.
2. After readiness, an enabled selection enqueues an open. Without one, only the
   authenticated stage-digest-bound control may open TEST lazily. Serialize eager and
   staged opens in one construction slot, revalidate selection and pins there and cancel
   pending waits on shutdown. Run P0, store opening/reconciliation and P1 before binding
   either listener. Hold the B1 and P2 pins locally in the supervisor process (the
   in-process pins under [v1](#ownership-of-both-listener-names), never a PID 1 store
   entry), then start one fixed attestor for this activation under M1. A P1 failure
   creates neither listener.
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
   After predecessor drainage a successor needs its own preparation before it can launch
   B1, enroll new lanes or accept issuer-ready. There is no independent actor unit to
   restart. Ordinary tools can become ready with TEST closed.
   [systemd service readiness](https://www.freedesktop.org/software/systemd/man/258/systemd.service.html#Type=)

#### Restart requires a successor-bound stage

Ordinary READY waits only for ordinary startup and its credential handoff. It never waits
for cleanup evidence, a stage, restaging, P0, or actor launch. An enabled selection can
schedule a post-READY check; it cannot authorize it. Both eager and staged paths call
`current_stage` (`native/compose.rs:50–102`). The strict reader requires the actual
inactive public preimage (absent or exact disabled bytes), current boot **and successor
manager invocation**, and an unspent nonce (`linux_test_selection/stage.rs:438–489`).
A predecessor stage, an enabled preimage or a spent nonce leaves TEST closed before P0.
Do not rewrite an enabled selection, reset a spend, or copy the predecessor's preparation.

For positive recovery use **explicit re-staging**. With an authorized inactive selection,
the existing protected private U installer reads the successor's manager invocation and
boot. It publishes the complete coherent stage with fresh transaction and nonce, correct
owner/principal, current inactive preimage, matching release/candidate/host digests and
fresh UTC and monotonic deadlines. Under the protected parent lock it syncs and verifies
the files and publishes the preparation last. The daemon cannot mint that preparation.
If a predecessor release remains publicly enabled, its existing authorized withdrawal
and recovery to a verified inactive preimage must finish first. An unavailable recovery
keeps TEST closed. Under [v1 Option B](#no-listener-descriptor-store-in-v1-2026-12-14)
`launch.sock` is
[retired after record 9](#early-retirement-of-launchsock-after-record-9--option-b03-1-2026-12-16),
so what a crash after P3 leaves depends on whether
[ADR 0103](0103-installed-guest-observation-publisher-and-handoff.md#endpoint)'s
`facts.sock` was bound, which happens only after P3 and the publication step. A crash before
that bind leaves only `actor.sock`; a crash after it leaves both `actor.sock` and
`facts.sock`. Neither case can yield the positive restart: require ordinary READY, TEST
closed and every surviving leaf unchanged until `/run` clears on reboot.
The positive restart fixture therefore crashes the predecessor at a separate
**no-name crash point**, after READY while the selection is still inactive and before either private name is
bound. The positive journey also requires verified predecessor exit. A separate negative case makes that exit evidence unavailable and requires ordinary
READY up and TEST closed, even after explicit re-staging.

After READY, submit the authenticated staged qualify to that **same successor**.
`stage_peer` pins the new digest at ACK. `open_staged_effects` rereads it under the
construction slot and compares it before P0. Preserve the release DB's insert-unique
spend and the single-run authority of its confirmed commit at ADR 0100's LH-03 gate.
A spent-row readback cannot revive a run. Re-staging reopens neither a spent B1 slot
nor an earlier activation. On a successor still eligible for its first launch, require
P1, actual M1 birth/registration, issuer-ready and P3. Public selection or dispatch
also requires its existing release gates. Only the still-pinned activation that bound a
leaf may remove it, in its own cleanup (for `launch.sock`, including the
[retirement after record 9](#early-retirement-of-launchsock-after-record-9--option-b03-1-2026-12-16))
under the [installation lock](#ownership-of-both-listener-names). A successor never removes a
predecessor's leaf, and that cleanup grants no permission for any of these steps.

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

#### Private stage and verified actor role

For M1 the private U generator publishes host, release and preparation **version 3**
together. Amend the private packaging contract in `packaging/linux/test-private/stage-manifest.md:31–44,61–94`.
In the host identity object keep `owner_uid`, `owner_gid`, the five exact roles and one
`service_unit: "arxd.service"`. Remove `actor_unit`. Require `actor_leaf: "actor/process"`,
two fixed components beneath the manager's unit cgroup. Its sibling supervisor leaf is
`supervisor`. Require `assets.b1_attestor` (the existing AssetPin shape) and
`assets.launch_closure` (Hex<32> over the two static PIE images, including their linked
initialization code, fixed role argv and environment policy). Match it to the ordinary
pre-start pin. Release still pins the actual arxd ELF. Never persist a
future pidfd, TID, inode guessed from another boot, or actor launch ID as stage authority.

Change the generator, `stage.rs:57,127–139,200–229,447–498` and
`HostPins::coherent` together. Require the three versions to match, the exact unit,
exact relative leaf and complete closure pins. Retain strict deserialization, identity,
role, hash-chain and preimage checks. Refuse legacy/mixed sets, duplicate or unknown
fields, aliases, absolute paths, parent components, a different leaf and the retired
actor unit. The installer must restage. Preserve candidate/distribution formats.

Carry that typed tuple through `PrivateStage` (`linux_test_selection.rs:349`),
`DeploymentRecord` (`linux_test_installed/witness.rs:54`), `native/deployment.rs:260`
and `native/compose.rs:187`. During launch resolve the unit's protected manager
`ControlGroup` against the pinned cgroup2 root, then pin the exact actor leaf, without
following links. Replace the string `RouteConfig.unit_cgroup` and the old
`verify_actor_peer` unit-prefix check (`authority.rs:146,244–247`, `actor.rs:270–291`)
with equality to that held leaf **and** the registered original child pidfd, birth and
launch ID. Match measured membership and held filesystem identity. An arbitrary
descendant or a unit name passed as an absolute cgroup path cannot qualify.

Replace the actor entry's `INVOCATION_ID` lookup at `actor.rs:379–385`. After the
final owner-credentialed challenge response, the verified supervisor confirms the
fresh actor role ID on the private registration connection, bound to the original task,
leaf, manager invocation, challenge and image. The actor authenticates that confirmation
before using it in the first P2 Hello. The manager environment may identify the service
activation only. Reject that value as the actor ID. Keep enrollment and ARXAUTH1 framing.

### B1. Witness the final actor exec

The small root B1 attestor replaces itself with the owner-role actor. For this launch
pair, PID 1 starts only the enrolled `arxd` with the [versioned Linux service command](#owner-decision-2026-12-11-unit-abi-option-a).
The writer manager neither produces nor consumes launch evidence.

1. Before application input the verified supervisor pins its own executable, boot,
   start time and namespace handles, installs the namespace policy below and arms its
   original exec monitor. At the M1 spawn it verifies the fixed attestor ELF from
   protected installation state, executes it by held descriptor in the child and retains
   the birth pidfd. No caller supplies a path, fd, argv, UID or command.
2. Over the root registration listener authenticate both directions before drop. Check
   peer credentials, socket-derived pidfds, boot, current service definition and invocation.
   The child requires the protected supervisor main process. The supervisor requires its
   original M1 child in the exact pinned leaf. Bind fresh challenges, the actor launch ID,
   expected argv, approved environment policy and independently enrolled release identities to those
   tasks. Compare both roles' actual self-image and four namespace handles. Refuse a
   duplicate registration, unexpected sender, wrong manifest, stale listener or extra fd.
3. The attestor opens the fixed arxd ELF relative to protected directory handles without
   symlink traversal. Require the enrolled static PIE, a regular root-controlled file with
   immutable contents, no set-ID bits or file capabilities, and exact release digest and inode.
   Authenticate that held image to the supervisor. Recheck the named release against it.
4. **Single-threaded credential transition.** First verify the exact B1 ceiling and the
   effective capabilities needed for each step. Set NNP, clear supplementary groups, then
   set real/effective/saved/filesystem GIDs to the owner while SETGID is effective. Drop
   every present bounding-set bit while SETPCAP is still effective. Set all four owner
   UIDs while SETUID remains effective. Clear any remaining effective, permitted,
   inheritable and ambient capabilities. Check all four UID/GID slots, empty groups,
   NNP and **all five** empty capability sets before executing the held arxd fd with
   `execveat(AT_EMPTY_PATH)` and the fixed `linux-test-actor` argv. For D2-2 the Role 4
   `b1-actor` argv and empty environment replace it, under the
   [Proof 3 entry grounding](#owner-decision-2026-12-13-d2-2-proof-3-entry-grounding-a1-and-b1)
   roles. Close unrelated fds. On any error exit before final exec. [Linux bounding-set drop](https://man7.org/linux/man-pages/man2/PR_CAPBSET_DROP.2const.html)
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

SETPCAP is bit 8. In D2-2 the installed service bounding mask becomes `0x1c1` (449). Retain
NNP, the filesystem sandbox and the existing purposes of bits 0, 6 and 7. The **sole
permitted use** of bit 8 is the fixed B1 launcher's irreversible reduction of the
actor's capabilities before handover. The actor enters and runs with all five sets empty.

##### Owner decision 2026-12-11 (D2 sequencing, option A)

S1 remains the approved end state. The owner chose sequencing option A and rejected
sequencing options B, C and D.

**D2-1.** Ship the installed standard service with CapBnd exactly `0xc1`
(CHOWN, SETGID, SETUID) and stock TEST closed. Bit 8 (CAP_SETPCAP) is absent.
Require that exact bound at service entry, on every TID in the live census, and
in R4 setup, cleanup and installed owner readiness. The separately launched build
broker keeps its own exact `0xc1` bound in both releases. The final actor keeps
all five sets at zero. Before any worker thread starts, refuse a mixed installation
or a standard-service bound that differs from the installed release's exact mask.
Test upgrade and rollback between D2-1 and D2-2, including interruption followed
by restart in each direction.

##### Owner decision 2026-12-12 (D2-2 packaging, option A)

**Before any D2-2 proof or build**, obtain independent PASS verdicts from Astra
(security) and Sol (product/code) on the environment amendment below and merge it.

The owner approved fully static position-independent executables (PIEs) for the installed
Linux standard service and B1 attestor. Qualify exactly two self-contained x86-64
images for the privileged launch chain. PID 1 executes the enrolled `arxd` directly.
The service executes the held B1 image. B1 executes that same
release `arxd` by held descriptor as the installing owner. Neither
image may use a host loader or load external plugins, including NSS modules.
Embedded library fixes require rebuilding and requalifying the affected
release. The libc and toolchain remain unproven.

**After merge**, complete and record the SQLite and Name Service Switch (NSS) proofs
first, then the entry proof. All three must pass before further implementation,
with only the [proof 2 resolver exception](#owner-decision-2026-12-12-d2-2-account-lookup-option-a) below.

1. Build the actual static daemon under the pinned bundled SQLite build contract. Preserve
   its exact features, flag restrictions, bound-object identity, store behavior and failures
   under [ADR 0035](0035-bound-sqlite-object-identity.md). Prove privileged entry cannot
   load mutable SQLite extension code.
2. Prove live [account agreement and refusal](#paired-nss-proof) in the actual
   static candidate using the production lookup service and both owner paths.
3. Prove [first-instruction validation](#owner-decision-2026-12-12-d2-2-environment-option-c)
   in both final static PIEs. Independently inspect the machine code from each ELF entry
   through every success and refusal path. Exercise the actual entries with controlled
   vectors for cold start without a stage, failed start, stop, crash, automatic restart
   and spawns after manager reload. Independently verify ordering and effects. A parser
   test, source audit or self-report alone cannot pass. The [deferred guest runs](#acceptance)
   remain separate and **unverified on real hardware**.

If any proof fails, stop D2-2 and send the evidence to the owner through oversight.
Option B (an immutable glibc release tree) has no approval. Any fallback requires a new
owner decision. Report a cold static build near or over 15 minutes on stock CI to oversight.
This approval excludes paid or larger runners, changes to live privileges, admin and
Sentinel operations, edits to frozen code and any wider scope.

**D2-2.** Switch the installed standard service to exactly `0x1c1` only in the
release that delivers all three controls together. Require the pre-start pin of the
ordinary entry closure (measured static image, linked initialization code and input
policy) with final environment validation at entry, validation of zero initial securebits,
and the inherited NNP seccomp filter specified under
[Privileged interval and independent evidence](#privileged-interval-and-independent-evidence).
TEST stays closed until B1 and all [D2-3 checks](#d2-3-check-list-2026-12-14) pass.

Enroll the exact images independently of the files they authenticate. Before PID 1 can
execute a D2-2 start or post-stop command, protect the bytes and their names against
replacement through any ancestor or writable alias. Bind both commands, unit/drop-ins,
rights, ABI, argv and environment policy to that release. Complete the old post-stop with
the old generation and retain it until its activations drain. Test interrupted upgrade and
rollback in both directions. Resume only with a matched generation or refuse before exec.
The [2026-12-14 upgrade sequence](#matched-generation-upgrade-and-release-pins-2026-12-14)
fixes the order. A private stage cannot supply ordinary startup protection.

##### Owner decision 2026-12-12 (D2-2 environment, option C)

Only the earlier pre-exec environment guarantee changes. Stock systemd v258 [merges](https://github.com/systemd/systemd/blob/781d9d0789379d1ea1f2ecefb804d41e9c8b6c38/man/systemd.exec.xml#L4002-L4040)
global defaults separately for each command. The [final bytes](https://github.com/systemd/systemd/blob/781d9d0789379d1ea1f2ecefb804d41e9c8b6c38/src/core/exec-invoke.c#L6304-L6388)
cannot identify an
overwritten or identical contribution. Trust the root-controlled host service manager
environment as root-equivalent. **Accepted residual risk.** A root-level actor can
supply a value that passes the allowlist. Treat that as equivalent to root compromise.
Keep direct exec and packaging option A. This decision adds no patched systemd,
additional launcher or new host gate.

The 2026-12-12 assessment at `D:\Temp\arx-v3-d22-env\assessment.md`
documents the stock counterexample. `D:\Temp\arx-v3-d22-boundary\memo.md` explains
why provenance is lost. This decision supersedes the memo's account of C as declined.
The proposed manager change has no approval.

**First instruction.** On every direct `ExecStart` and `ExecStopPost`, the first
instruction of `arxd` must begin exact validation of the final raw `envp`. B1 must
do the same at its own ELF entry. Until success permit only bounded validation and
immediate failure exit. No earlier or interleaved relocation, resolver, constructor,
libc or Rust startup, logging, credential change or application work. A check in
`main` is too late. Bind the role to the pinned command and exact argv. The same
`arxd` re-entered as actor must enforce its own minimal environment. Construct
both child vectors afresh. Environment data cannot select the role.

**Exact match.** Pin a closed allowlist per role and generation. Specify every key's
producer, canonical bytes or derivation, bounds and exact presence condition. Reject
unknown, duplicate, malformed, oversized, missing or inapplicable entries and every
unexpected value, including well-formed stale values. Never strip and continue.
Derive expectations independently of the submitted vector from the pinned release
or authoritative facts for this invocation available during validation.

- Match `INVOCATION_ID` to the actual manager activation and main-only `NOTIFY_SOCKET`
  to the protected endpoint. Match `LISTEN_PID` to the kernel PID and `LISTEN_FDS`
  and `LISTEN_FDNAMES` to the actual descriptor inventory, including
  activation and returned store entries, origins, roles and order. Check `FDSTORE`
  against configured capacity independently of the returned count.
  Require each field exactly when applicable.
- For post-stop reject start-only data. Match `SERVICE_RESULT` to the actual outcome
  and check conditional main PID and pidfd identity against manager records
  ([decision A1](#owner-decision-2026-12-13-d2-2-proof-3-entry-grounding-a1-and-b1):
  refuse whenever either is present on `systemd v259.5`). Require
  `EXIT_CODE` and `EXIT_STATUS` together exactly when a main exit was recorded.
  Match its class and decimal status or signal name.

Proof 3 must demonstrate how entry obtains each independent fact, including whether
a record exists. Syntax, enum membership, another environment field, a stale snapshot
or later confirmation cannot establish it. If a required fact cannot be established,
refuse the invocation. Failure to ground any required case fails proof 3.
Availability at entry remains unproven. A refused post-stop leaves cleanup incomplete
and blocks the generation transition.

**Resolved 2026-12-13.** The [Proof 3 entry grounding](#owner-decision-2026-12-13-d2-2-proof-3-entry-grounding-a1-and-b1)
grounds all six required lifecycle cases on `systemd v259.5` from kernel facts and
PID 1's `/run/systemd/private` D-Bus endpoint under decision B1. Under decision A1,
`MAINPID` and `MAINPIDFDID` have no independent ground at entry, so their presence
refuses. Whether entry obtains every fact in the pinned guest remains for Proof 3 to show.

##### Owner decision 2026-12-12 (D2-2 account lookup, option A)

**Decision and risk.** A static libc can agree with protected files while missing
a different answer from the host. For proof 2 and production, PID 1 separately
manages **one unprivileged account lookup service** using the host's system glibc
and default NSS dispatch. It reports live facts only. Static `arxd` decides.
**Dylan accepts that a compromised service could conceal disagreement even on
an authenticated connection.** This adds trust in a third executable and its
dependencies beyond [option C](#owner-decision-2026-12-12-d2-2-environment-option-c).
C's manager-environment decision and first-instruction rules stand.

The service has its own fixed unit, dedicated static locked non-login system
identity ([option 1](#owner-decision-2026-12-13-d2-2-lookup-identity-option-1)), NNP,
five empty capability sets, no administrative or workload rights, no access to secrets
and no command execution. It never launches or joins the privileged pair. Keep
`assets.launch_closure` unchanged. No extra privileged fork, launcher, stage role
or entry hook. Keep direct PID 1 → static `arxd` and held B1 → same static `arxd`.
No account lookup during entry validation, privileged initialization, the
credential handoff or B1.
Run the check only in normal account resolution after applicable entry and
bootstrap checks. A successful lookup grants no workload authority. Preserve
ordinary readiness without a prepared TEST stage. A required owner check
must still refuse if the lookup service is unavailable.

**Live comparison.** Apply this to every native `linux_owner_account` call in
D2-2, including `from_linux_owner_request`, bound configuration revalidation
and each `linux_owner_preflight`. Repeat even within one request. Keep unrelated
client and dedicated lookups unchanged. A legacy UID-only configuration still
cannot pass bound preflight. Keep [ADR 0091](0091-linux-owner-account-service-profile.md)
and [ADR 0094](0094-installing-owner-execution-accounts.md) eligibility and execution fences.

*Amended 2026-12-14 for v1
([PR #985 gate](#owner-decision-2026-12-14-pr-985-p1b2-security-gate-resolution)):*
two standalone owner CLI flows are exempt from this comparison: the owner binding write
in `install` and `configure`, with its associated CLI validation (3A), and
`Operation::StartPreflight` under `service start`
([start preflight option S1](#owner-decision-2026-12-14-startpreflight-option-s1-and-start-before-enable)).
`arxd.service` is not exempt. Where `/etc/nsswitch.conf` names `systemd`,
`arx-lookup` also queries the userdb multiplexer (2A). The steps and release rules
below are read with 1A's custody boundary.

1. Validate the login and hold protected local passwd and group records. Require
   unique, eligible local identity, unambiguous group mappings and the production
   custody checks below. Resolve independently with the candidate's linked libc.
2. Use a fresh connection to a fixed, protected, service-owned local listener.
   Authenticate the actual sender throughout against kernel credentials, original
   socket peer pidfd, live manager main task, unit and invocation, and enrolled
   image and dependency pins. A UID, path or peer claim alone never suffices.
   Bind one bounded exchange to a fresh challenge, operation, login, local IDs,
   boot, release generation and absolute monotonic deadline. Accept no
   caller-selected endpoint or provider.
   Reject substituted tasks, re-exec and ambiguous or extra data.
   Verify the same protected account and policy view and caller-independent NSS
   semantics. Obtain a fresh system glibc answer for this request. Each libc must
   resolve groups using its own returned primary GID. No dispatch override,
   replay, cached answer or fallback.
3. Compare all three views before reducing to an account or administrative flag.
   Require matching forward login and reverse UID records, exact usable shell,
   UID, primary GID, primary group by GID, complete membership including the
   primary group (1–1024 entries before set normalization), `sudo` and `wheel`
   name-to-GID mappings including confirmed absence, and GID 0 classification.
   Preserve permitted membership. Refuse disagreement, ambiguity, unqualified
   providers, drift or missing, stale, malformed, incomplete, oversized or
   unverifiable evidence before binding or returning credentials. Then enforce
   the stored UID and primary GID on every bound check. Before return, recheck
   peer identity, generation, view, deadline and the held files against their
   protected names and original contents. Refuse any change or loss of evidence.

**Release and rollback.** Enroll and qualify the service separately under the
same protected release generation, including its unit, identity policy, endpoint,
protocol, environment, executable, system loader, glibc, NSS modules, dependencies
and dispatch policy. Require immutable code and protected names without writable
aliases. Verify the separate pins before service start and at use. Requalify
changes. Preserve the two-image pre-start pin and old-generation
post-stop and drainage rules. Test interrupted upgrades and rollbacks both ways.
Reject mixed generations and stale responders. Roll back as a complete matched
release, never by disabling agreement in D2-2. D2-1 stays at `0xc1` with TEST closed.

*Amended 2026-12-14 for v1
([decision 1A](#owner-decision-2026-12-14-pr-985-p1b2-security-gate-resolution)):* for
the sender's image, dependency and re-exec requirements in step 2, and for the pin,
immutability and verification-time rules above, `arxd` enforces the 1A evidence on
`arx-lookup`. Root-owned filesystem custody covers its executable and the system
glibc and NSS libraries. Proof 2's checks are unchanged.

**Sequencing.** Only after independent Astra security and Sol product/code PASS
reviews and merge of this amendment may the resolver work strictly needed for
proof 2 proceed, including its service, static comparison and proof harness.
No other early product wiring, packaging activation or deployment. Keep the
SQLite and NSS proofs ahead of entry proof and all three ahead of remaining
D2-2 implementation. Preserve S1, M1, B1, B2, all freezes, wire formats,
review gates and stop rules. Stop and return any wider dependency to the owner.

###### Paired NSS proof

Use two boots of one disposable software-emulated Linux host in **one free
standard x64 `ubuntu-latest` job limited to 15 minutes**. Keep the normal Rust
job on Ubuntu 24.04. Before execution reconcile that pin with the standalone
stock Ubuntu 26.04.1 image, verify actual runner identity and qualify the exact
inputs for each role. Stop on unresolved drift. Require independent review of
the candidate and tested standalone workflow, one-use authorization at a fixed
head, trusted pinned inputs, confirmed free capacity and a demonstrated time
budget with an internal stop before timeout. No existing job changes, paid or
larger runner, host elevation, privileged daemon, host installation, KVM,
passthrough, host shares, guest networking, untrusted code or Sentinel access.

- Keep the base, kernel, manager, default policy, synthetic eligible local login,
  passwd and group bytes, static candidate and service identical. Verify immutable
  backing and digests before both boots. In each boot require real production
  no-follow traversal on accepted local filesystems, 0:0 ancestry and files,
  safe modes, absent access ACLs, single-link regular files and bounded reads
  (passwd at most 1 MiB). Run the candidate, service and independent observer
  unprivileged. Independently observe successful default glibc answers and actual
  production calls in each case, including forward, reverse and group lookups.
  No mocks or interception.
- With agreement, require in-memory binding and its preflight to succeed. Carry
  that exact synthetic binding privately across boots and verify its bytes.
  Change only the independent host account source to yield a different valid
  answer. Confirm unchanged local and candidate-libc answers and the same changed
  answer from the independent observer and service. Require both fresh binding
  (`Identity`) and preflight of the prior binding (`PreflightFailed`) to refuse
  **at the comparison** before effects. Prove the cause independently for each.
  Public errors, earlier parse refusal, outage or permission failure earn no credit.
- Test wrong peer, replay, timeout and membership-only drift separately. Record
  sanitized input, image, ELF and dependency digests, equality and custody results,
  decision points, timing and first failure. Omit account values. Distinguish
  test-linked from shipping bytes. No installed configure or hardware credit.

**Resolved 2026-12-13.** The `DynamicUser` candidate is disqualified by
[offline divergence evidence](#owner-decision-2026-12-13-d2-2-lookup-identity-option-1).
The lookup service uses the dedicated static locked non-login system identity.

**Still to qualify.** Remaining candidate mechanisms include
job-local QEMU TCG using held descriptors for write/grow/shrink-sealed
memory-backed read-only ext4 images, and systemd v258 userdb before files
for passwd with groups from files. A separate read-only input could vary the
primary GID to another valid local group while preserving name, UID and shell
in both lookup directions. Prove peer and view continuity, default provider
behavior, immutable custody, exact binding transfer, runner pins and fit
before relying on these choices. No run is scheduled by this
decision. The [deferred qualification](#acceptance) remains **unverified on real hardware**.

##### Owner decision 2026-12-13 (D2-2 lookup identity, option 1)

**Decision.** Dylan approved option 1 on 2026-12-13. The account lookup service
runs under a **dedicated static locked non-login system identity**. Its UID and
primary GID have a statically allocated account record. The password is locked
and the shell is `/usr/sbin/nologin`. The owner rejected option 2 (switching the
guest bus to `dbus-broker`). The owner also rejected option 3 (dropping the
service's `dbus-daemon` client role in a Varlink redesign).

**Evidence.** A `DynamicUser=yes` lookup service cannot complete its system bus
connection when it is a `dbus-daemon` client.

- Pinned `systemd 259.5` PID 1 (`src/core/service.c:1942`,
  `src/core/exec-invoke.c:2104`) exports `SYSTEMD_NSS_DYNAMIC_BYPASS=1` only for
  `dbus.service` to prevent a deadlock.
- Pinned `libnss_systemd.so.2` (`d2923cb4…`) honors that variable. It excludes PID 1's
  `io.systemd.DynamicUser` endpoint and has no `direct:` symlink fallback.
- The proof guest uses `passwd: systemd` (`tools/ci/paired_nss/account_images.py:65`)
  and `DynamicUser=yes` (`tools/ci/paired_nss/guest_units.py:63`). The allocated
  UID (`61184..=65519`) has no static record. Pinned `dbus-daemon 1.16.2` (`bd0a019f…`)
  accepts `AUTH EXTERNAL` and `NEGOTIATE_UNIX_FD`. On `BEGIN` it calls
  `getpwuid_r(<dynamic uid>)` from `bus/policy.c:455` and gets not-found. It then
  disconnects without sending any bytes after `AGREE_UNIX_FD`.
- `arx-lookup` has already sent `Hello`. It sees `POLLHUP`/`POLLERR` and exits 164
  (`hello-reply`, errno class `none`). That matches diagnostic run `49126802408`.
- An offline user-namespace replay used the exact SHA-256-verified `base_stage.lock`
  binaries (58/58 matched). It used no QEMU, TCG or root. With the bypass set,
  static UIDs 980 and 981 each passed 10/10. Dynamic UID 61184 exited 164 in 30/30
  runs, and in 20/20 runs with `direct:` symlinks. With the bypass removed, UID 61184
  passed 10/10.

Therefore `DynamicUser=yes` is disqualified whenever the lookup service is a
`dbus-daemon` client.

**Unchanged.** Only the identity's allocation changes from transient to static.
Keep NNP (`NoNewPrivileges=yes`), all five capability sets empty,
`RestrictNamespaces=yes`, `RestrictSUIDSGID=yes` and the locked
`/usr/sbin/nologin` shell. The identity gets no administrative, workload or secret
rights and no command execution. It is not a login or build account. No other
extra account is added. Enroll the identity policy under the
[account lookup release rules](#owner-decision-2026-12-12-d2-2-account-lookup-option-a).
Keep the rest of the pinned stack, S1, M1, B1, B2, all freezes, wire formats,
`assets.launch_closure`, review gates and stop rules unchanged. Re-measure only the
proof pins this change alters.

**Sequencing.** This amendment needs an independent security/ADR PASS review from a
model family other than its author's, and it must merge first. The code PR then
needs its own independent review and offline replay/regression tests. Those tests
must include the inverted 30/30 offline pass for the static identity. Then run
exactly **one** pre-approved Proof 2 run on the merged SHA. Any retry or wider
change returns to the owner.

##### Owner decision 2026-12-13 (D2-2 proof 3 entry grounding, A1 and B1)

**Decision.** Dylan approved A1 and B1 on 2026-12-13. The owner also approved the closed
per-role environment allowlist below, pinned to `systemd v259.5`, and the minimal
Proof 3 scope for the static B1 attestor and actor re-entry `argv`. The owner rejected
options A2, A3 and B2. A1, A2, A3, B1 and B2 label the options of this decision only.
Elsewhere in this ADR, B1 still names the root actor launch attestor and B2 the service
witness. Source lines below refer to stock `systemd v259.5` under `src/`. The guest
keeps the pinned `systemd=259.5-0ubuntu3` package (`tools/ci/paired_nss/base_stage.lock:1`).

**Decision A1 (post-stop `MAINPID` and `MAINPIDFDID`).** Fail closed. A1 is
unconditional. Role 2 (the direct `ExecStopPost` entry) refuses whenever `MAINPID` or
`MAINPIDFDID` is present, whatever path led PID 1 to the post-stop. PID 1 adds `MAINPID`
while it still holds a main process. It adds `MAINPIDFDID` with it only when it can
acquire that process's pidfd ID (`core/service.c:1806–1813`). Either key alone refuses.

- `systemd v259.5` exposes PID 1's stored main pidfd ID over neither D-Bus nor
  Varlink, so entry cannot ground `MAINPIDFDID` independently. `systemd v261` is the
  first release whose Varlink service runtime serializes `MainPID` with its `pidfdId`
  (`core/varlink-service.c:155–162` and `libsystemd/sd-json/json-util.c:396–423` in
  `v261`). This ADR keeps the approved `v259.5` pin.
- In the six required lifecycle cases, PID 1 clears the main process at its exit
  (`core/service.c:4144–4145`) before it spawns the post-stop, so both keys are absent.
  PID 1 can also reach `ExecStopPost` with the main process still held. Examples are a
  main process that survives the `SIGKILL` timeout (`core/service.c:4599–4600`) and a
  failed kill pass that takes the resource-error path (`core/service.c:2277–2315`).
  Entry does not enumerate these paths. It refuses on the keys.
- Option A2 (a kernel-only pidfd check) and option A3 (upgrading the guest to
  `systemd >= 262`) are rejected.

A post-stop that PID 1 spawns while it still holds a main process therefore refuses.
Cleanup stays incomplete and the generation transition stays blocked, as
[option C](#owner-decision-2026-12-12-d2-2-environment-option-c) already requires for a
refused post-stop.

**Decision B1 (PID 1 IPC before relocation).** On `systemd v259.5`, a bounded client
of PID 1's private D-Bus endpoint counts as bounded validation inside
[first-instruction entry](#owner-decision-2026-12-12-d2-2-environment-option-c). The client:

- connects to `/run/systemd/private` by raw syscalls and requires the peer to be
  PID 1 with UID 0 by `SO_PEERCRED` and `SO_PEERPIDFD`;
- uses SASL `EXTERNAL` with descriptor passing, and sends only fixed method calls
  with fixed arguments;
- applies strict wire and reply parsing with fixed size limits, and bounded monotonic
  timeouts well within `TimeoutStartSec=30s` and `TimeoutStopSec=30s`;
- executes no relocation, libc, allocator, TLS, constructor or Rust startup before
  validation succeeds;
- calls `exit_group` immediately on refusal or timeout, followed by `ud2`.

**B1 evidence.**

- On `v259.5`, only D-Bus exposes the service runtime data. That data is `Result`, the
  `ExecMain*` record, `MainPID`, `ControlPID`, `NotifyAccess`, `FileDescriptorStoreMax`
  and the per-command `ExecStart` and `ExecStopPost` records
  (`core/dbus-service.c:331–391`), plus `RestartMode` (`core/dbus-service.c:329`).
  D-Bus also carries `InvocationID`, `SubState` and `InactiveExitTimestampMonotonic`
  (`core/dbus-unit.c:992`, `core/dbus-unit.c:940` and `core/dbus-unit.c:947`). `v259.5` Varlink carries the invocation ID but no service
  runtime data (`core/varlink-unit.c:307`).
- PID 1 serves `/run/systemd/private` itself (`core/dbus.c:895–954`). The endpoint
  does not depend on `dbus.service`, including at shutdown.
- `bus_check_peercred` admits a peer with UID 0 and performs no capability check
  (`shared/bus-util.c:236`, called at `core/dbus.c:658`).
- PID 1 handles one event at a time. It commits the main PID and `start` state
  (`core/service.c:2544–2578`), `Result` (`core/service.c:2224–2250`) and the main
  exit record (`core/service.c:4144–4145`) before it can serve a query from the child.
  The exit record survives a manager reload (`core/service.c:3364–3377`).
- Option B2 (Varlink on `systemd >= 262`) is rejected.

**Refusal status.** Every entry refusal calls `exit_group(3)` and has no other effect.
Status 3 is already in `RestartPreventExitStatus=2 3 4 5 7 10`
(`packaging/linux/arxd.service:13`). PID 1 therefore does not restart a refused
Role 1 invocation, and the unit needs no change. PID 1 tests restart prevention against
the main exit status only (`core/service.c:2043`). A refused Role 2 does not affect
it. The supervisor observes a refused Role 3 or Role 4 through the original birth
pidfd and fails the launch.

Status 3 is not unique to entry. `ExitCode::Config` is also 3
(`crates/arxd/src/service/mod.rs:43` and `crates/arxd/src/service/mod.rs:56`), and the
foreground `server-config` failure exits with 3 (`crates/arxd/src/main.rs:103–104`).
Exit status 3 alone therefore cannot prove an early pre-relocation refusal. Proof 3
relies on the `verify_entry` machine-code audit and on independently observed ordering
and effects, as [proof 3](#owner-decision-2026-12-12-d2-2-packaging-option-a) already
requires. The exit status is only a consistency check.

**Roles.** Only the exact `argv` selects a role. Environment data never selects
one. In the table below, `<tag>` is the release's compiled unit ABI tag. For D2-1 it
is `d2-1` (`crates/arxd/src/service/owner_cli.rs:388`). The D2-2 release bumps it to
`d2-2` under [unit ABI option A](#owner-decision-2026-12-11-unit-abi-option-a) and the
[2026-12-14 upgrade sequence](#matched-generation-upgrade-and-release-pins-2026-12-14). Proof 3 exercises
the candidate's compiled tag and does not change the installed unit.

| Role | Image and caller | Exact `argv` | Environment |
| --- | --- | --- | --- |
| 1 | `arxd`, direct `ExecStart` from PID 1 | `/usr/local/libexec/arxcovo/arxd`, `service`, `run`, `--unit-abi=<tag>` | Per-key table below |
| 2 | `arxd`, direct `ExecStopPost` from PID 1 | `/usr/local/libexec/arxcovo/arxd`, `service`, `stop-cleanup`, `--unit-abi=<tag>` | Per-key table below |
| 3 | Static B1 attestor PIE, held-fd exec by the fixed service child | `arxcovo-b1`, `--unit-abi=<tag>` | Empty (`envp[0] == NULL`). Any entry refuses. |
| 4 | Same release `arxd` re-entered as the owner-role actor, held-fd exec by Role 3 | `arxd`, `b1-actor`, `--unit-abi=<tag>` | Empty (`envp[0] == NULL`). Any entry refuses. |

The parent constructs the Role 3 and Role 4 vectors afresh. For the D2-2 held-fd exec,
the Role 4 `argv` replaces the fixed `linux-test-actor` `argv` in
[B1 step 4](#b1-witness-the-final-actor-exec).

**Reserved near misses refuse at ELF entry.** Post-`main` routing cannot catch a
reserved near miss. `main` discards `argv[0]` (`crates/arxd/src/main.rs:4`) before it
routes `service` (`crates/arxd/src/main.rs:59–60`). `route_service` then matches only
the remaining words (`crates/arxd/src/service/owner_cli.rs:398–426`). An exact Role 1
or Role 2 vector with a different `argv[0]` would therefore still reach `service run` or
`stop-cleanup`. Entry classifies every vector before relocation:

- In `arxd`, a vector is reserved when `argv[1]` is `service` and `argv[2]` is `run` or
  `stop-cleanup`, or when `argv[1]` is `b1-actor`. A reserved vector must equal the full
  Role 1, 2 or 4 `argv`, including the exact `argv[0]` and `--unit-abi=<tag>`, and must
  pass that role's environment validation. Every other reserved vector calls
  `exit_group(3)` at entry, before ordinary dispatch. Examples are a wrong or empty
  `argv[0]`, a missing, extra or wrong-tag argument, and a `b1-actor` vector with any
  environment entry.
- The `arxcovo-b1` image has only Role 3. Every other vector refuses at its entry.
- `linux-test-actor` and `--linux-test-bootstrap` stay reserved for
  `service::linux_test_private_entry` (`crates/arxd/src/service/mod.rs:347`) and select
  no Proof 3 role. A vector that mixes either word with a Role 1, 2 or 4 word refuses at
  entry. A Role 4 vector never reaches the legacy TEST route. A TEST vector never
  passes Role 1, 2 or 4 validation.
- Every vector that does not match the reserved-vector predicate in the first bullet,
  and contains neither TEST word, continues to ordinary unprivileged dispatch. Only an
  `argv[2]` of `run` or `stop-cleanup` after `service` is reserved. Ordinary owner
  commands such as `arxd service status` and `arxd service install` (parsed at
  `crates/arxd/src/service/owner_cli.rs:168–172` and dispatched by `owner_cli::main`,
  `crates/arxd/src/service/owner_cli.rs:434–450`) therefore stay on ordinary dispatch
  and are not refused at entry. That dispatch cannot reach the service, cleanup or actor
  paths.

Successful full-vector entry validation is a mandatory prerequisite of the
`service run`, `service stop-cleanup` and `b1-actor` paths. Each path is reachable only
from the entry success edge of its own role, and `verify_entry` must show that no other
edge reaches it. The existing router refusals remain defense in depth, never the
refusal that Proof 3 relies on.

**Unit facts for Roles 1 and 2.** These facts come from `packaging/linux/arxd.service`.
The unit sets `Type=notify`, `NotifyAccess=main`, `Delegate=cpu cpuset memory pids`
(M1 packaging, D2-2 PR C1, within the unreleased `d2-2` unit ABI; formerly
`memory pids`), `DelegateSubgroup=supervisor` and `RuntimeDirectory=arxcovo`. It has no `User=`,
`Sockets=`, `FileDescriptorStoreMax=`, `PIDFile=`, `Environment=`, `EnvironmentFile=`,
`PassEnvironment=`, `ExecSearchPath=`, `LogNamespace=`, `PAMName=`, `RootDirectory=`,
TTY or watchdog setting. The standard-rights drop-in
(`packaging/linux/50-arxcovo-standard-rights.conf`) adds `PrivateTmp=yes` for both `/tmp`
and `/var/tmp`, so PID 1 sets no `TMPDIR` (`core/exec-invoke.c:2262–2272`).

Roles 1 and 2 accept only the keys below, each at most once. Role 1 accepts at most
ten entries: seven always required (`INVOCATION_ID`, `NOTIFY_SOCKET`, `USER`,
`RUNTIME_DIRECTORY`, `SYSTEMD_EXEC_PID`, `PATH` and `LANG`) plus the conditional
`JOURNAL_STREAM`, `MEMORY_PRESSURE_WATCH` and `MEMORY_PRESSURE_WRITE`. Role 2 accepts at
most twelve: seven always required (`INVOCATION_ID`, `USER`, `RUNTIME_DIRECTORY`,
`SYSTEMD_EXEC_PID`, `PATH`, `LANG` and `SERVICE_RESULT`) plus the same three conditional
keys and the conditional pair `EXIT_CODE` and `EXIT_STATUS`. Validation stops at the
first unknown, duplicate, empty, malformed or excess entry. The main process runs in the
`supervisor` subgroup and the post-stop in `.control` (`core/execute.c:428–433`).
In the table, `<unit cgroup>` is the unit's cgroup path without that last component.

| Key | Role(s) | Producer | Canonical bytes and bounds | Exact presence condition | Independent grounding at ELF entry |
| --- | --- | --- | --- | --- | --- |
| `INVOCATION_ID` | 1, 2 | `core/exec-invoke.c:2166–2171` | 32 lowercase hex characters | Always required | D-Bus `GetUnitByPIDFD` on `pidfd_open(getpid())` returns the pinned unit object and ID and a 16-byte invocation ID equal to the decoded value |
| `NOTIFY_SOCKET` | 1 only | `core/exec-invoke.c:2253–2258` | Exactly `/run/systemd/notify` (`core/manager.c:1068`; no root directory, so no private path under `core/execute.c:349–363`) | Required in Role 1 because `NotifyAccess=main` admits the main process. Forbidden in Role 2, a control process (`core/service.c:1633–1645`). | Unit pin, D-Bus `NotifyAccess == "main"`, and an `lstat` of `/run/systemd/notify` showing a socket owned by 0:0 |
| `USER` | 1, 2 | `core/exec-invoke.c:2111–2131` | Exactly `root` | Required: system unit with no `User=` and no `DynamicUser=` | `getuid() == 0`, `geteuid() == 0`, and D-Bus `User == ""` |
| `RUNTIME_DIRECTORY` | 1, 2 | `core/exec-invoke.c:2186–2213` | Exactly `/run/arxcovo` | Required, because `RuntimeDirectory=arxcovo` is configured | Unit pin, D-Bus `RuntimeDirectory == ["arxcovo"]`, and an `lstat` of `/run/arxcovo` showing a non-symlink directory owned by 0:0 with mode `0755` |
| `SYSTEMD_EXEC_PID` | 1, 2 | `core/exec-invoke.c:2225` | Canonical unsigned decimal, no sign or leading zero | Always required. There is no PID namespace, so the value is the real PID. | `getpid()` |
| `JOURNAL_STREAM` | 1, 2 | `core/exec-invoke.c:2174–2177`, stored at `core/exec-invoke.c:610–615` | `<dev>:<ino>`, both canonical unsigned decimals | Present exactly when fd 2 or fd 1 is a journal stream. The value is fd 2's if fd 2 is connected, else fd 1's. | For each of fd 2 and fd 1: `fstat` for the device and inode, a separate socket type check (`getsockopt` `SO_DOMAIN == AF_UNIX` and `SO_TYPE == SOCK_STREAM`), and a separate `getpeername` check that the peer address is exactly `/run/systemd/journal/stdout`. A peer address alone does not establish the type. A missing key with a connected fd refuses. A present key with neither fd connected also refuses. |
| `MEMORY_PRESSURE_WATCH` | 1, 2 | `core/exec-invoke.c:2229–2232`, path from `core/exec-invoke.c:5613–5646` | Exactly `/sys/fs/cgroup<unit cgroup>/memory.pressure` | Present exactly when the kernel supports PSI, PID 1 wants memory pressure (`core/cgroup.h:355–360`) and PID 1 adjusted the file's ownership. Required in the pinned guest. `/dev/null` refuses. | `/proc/self/cgroup` (removing the trailing `supervisor` or `.control`), D-Bus `ControlGroup`, `MemoryAccounting`, `MemoryPressureWatch` and `MemoryPressureThresholdUSec`. PSI support needs successful reads of `/proc/pressure/cpu`, `/proc/pressure/io` and `/proc/pressure/memory`, as PID 1 itself decides (`basic/psi-util.c:107–125`). The files exist even with PSI disabled, so their existence does not establish support. Entry also checks the `memory.pressure` file's metadata by `lstat`: a regular non-symlink file in the expected cgroup, owned by 0:0 with mode `0644` as PID 1 set it (`core/exec-invoke.c:5621`). |
| `MEMORY_PRESSURE_WRITE` | 1, 2 | `core/exec-invoke.c:2234–2251` | With the default threshold: exactly `c29tZSAyMDAwMDAgMjAwMDAwMAA=`, the base64 encoding of `some 200000 2000000` plus a NUL (`basic/psi-util.h:31–33`) | Present together with `MEMORY_PRESSURE_WATCH` only when that value is not `/dev/null` | The same facts as `MEMORY_PRESSURE_WATCH`, with D-Bus `MemoryPressureThresholdUSec` showing the default |
| `PATH` | 1, 2 | Manager default environment (`core/manager.c:669`) | `default_PATH()` (`basic/path-util.c:1535–1558`) has three variants that depend on the `/usr/sbin` layout. Pin the one variant Proof 3 measures in the qualified guest. A split `/usr/sbin` gives `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin`. No empty, relative or duplicate segment. | Always required | D-Bus Manager `Environment` (`core/dbus-manager.c:2902`, served from the effective environment at `core/dbus-manager.c:214–235`) is exactly `["LANG=C.UTF-8", "PATH=<pinned>"]`, in that order, and nothing else. PID 1 adds `PATH` (`core/manager.c:669`) before the locale (`core/manager.c:677`), but `manager_default_environment` ends with `sanitize_environment` (`core/manager.c:704`, defined at `core/manager.c:612–656`), which sorts the vector alphabetically (`core/manager.c:654–655`). `manager_get_effective_environment` keeps that order (`core/manager.c:4230–4241`, `basic/env-util.c:145–184`), and D-Bus appends the vector unchanged (`core/dbus-manager.c:230–234`). `LANG` therefore precedes `PATH`. Any other order refuses. The unit `Environment`, `EnvironmentFiles` and `PassEnvironment` are empty. The value equals the release pin. |
| `LANG` | 1, 2 | Manager default environment: `locale_setup` (`core/manager.c:677`, `shared/locale-setup.c:266–299`) adds the compile-time `LANG=` default when neither the kernel command line nor `/etc/locale.conf` configures a locale | Exactly `C.UTF-8`, the release default of the qualified `systemd=259.5-0ubuntu3`. The pinned `libsystemd-shared-259.so` (`tools/ci/paired_nss/base_stage.lock:76–78`) contains exactly one `LANG=` string, `LANG=C.UTF-8`. | Always required. PID 1 passes its effective environment to every command (`core/unit.c:5497`). | The same D-Bus Manager `Environment` read as `PATH`: exactly `["LANG=C.UTF-8", "PATH=<pinned>"]`, in that sorted order. A missing, altered or additional locale entry in either the manager environment or `envp` refuses. |
| `SERVICE_RESULT` | 2 only | `core/service.c:1878–1890` | One systemd service result token | Always required in Role 2. Forbidden in Role 1. | D-Bus `Result` equals the value |
| `EXIT_CODE`, `EXIT_STATUS` | 2 only | `core/service.c:1892–1902` | `EXIT_CODE` is `exited`, `killed` or `dumped`. `EXIT_STATUS` is a canonical decimal after `exited`, otherwise a signal name without `SIG`. | Required together exactly when PID 1 recorded a main exit (main PID set and exit timestamp set). Both are absent otherwise. Forbidden in Role 1. | D-Bus `ExecMainPID > 0`, `ExecMainStartTimestampMonotonic > 0` and `ExecMainExitTimestampMonotonic > 0`, with `ExecMainCode` and `ExecMainStatus` matching the class and value, under the freshness bounds in the role and freshness grounding below, including the `InactiveExitTimestampMonotonic` activation floor. A stale, boundary-equal or inconsistent record refuses. |

**Forbidden keys.** These keys must be absent, and entry verifies their absence:

- socket activation and the descriptor store: `LISTEN_PID`, `LISTEN_FDS`, `LISTEN_FDNAMES`,
  `LISTEN_PIDFDID` and `FDSTORE`. Entry checks the kernel fd inventory is exactly
  `{0, 1, 2}` and D-Bus `FileDescriptorStoreMax == 0`. `LISTEN_PIDFDID` stays forbidden
  in this unit. PID 1 emits the `LISTEN_*` keys only for delivered socket or stashed
  descriptors (`core/exec-invoke.c:2064–2088`), so a configured store capacity alone
  would not establish that any descriptor was delivered. `LISTEN_PIDFDID` can join the
  socket-activation allowlist only through a future ADR-approved unit revision that
  adds `Sockets=` or `FileDescriptorStoreMax > 0` and grounds the delivered descriptors;
- `MAINPID` and `MAINPIDFDID` (decision A1);
- `MANAGERPID`, `MANAGERPIDFDID`, `PIDFILE`, `WATCHDOG_*`, `TMPDIR`,
  `CREDENTIALS_DIRECTORY` and `LOG_NAMESPACE`;
- `REMOTE_ADDR`, `REMOTE_PORT`, `SO_COOKIE`, `MONITOR_*`, `TRIGGER_*` and
  `DEBUG_INVOCATION`;
- `LOGNAME`, `HOME` and `SHELL`. PID 1 omits all three for root without `User=`, `DynamicUser=` or
  `PAMName=` (`core/execute.c:1895–1902`). Proof 3 confirms their absence in the guest;
- the terminal variables `TERM`, `COLORTERM` and `NO_COLOR`. PID 1 adds them only for
  a unit with a TTY (`setup_term_environment`, `core/exec-invoke.c:4939–5024`, gated at
  `core/exec-invoke.c:4950`). This unit has no TTY setting, so none may appear;
- the locale imports `LANGUAGE` and every `LC_*` key. `locale_setup` can import them,
  and a non-default `LANG`, from the kernel command line or `/etc/locale.conf`
  (`shared/locale-setup.c:266–299`). The qualified guest must configure neither, and
  Proof 3 confirms that. Then only the compile-time `LANG=C.UTF-8` default reaches the
  manager environment. `LANG` is allowed only with that exact value;
- `CPU_PRESSURE_*` and `IO_PRESSURE_*`, added after `v259.5`;
- `LD_*`, `NSS_*`, `GLIBC_TUNABLES`, and `SYSTEMD_*` other than `SYSTEMD_EXEC_PID`;
- any unknown, duplicate, empty, malformed or over-limit entry.

**Per-profile values (2026-12-14).** The `PATH`, `LANG` and Manager `Environment`
values above, and the locale bullet, are row 1 (`259.5-0ubuntu3`) of the
[two-profile systemd table](#two-profile-systemd-table-2026-12-14). Row 2
(`262.1-1-arch`) pins `PATH=/usr/local/sbin:/usr/local/bin:/usr/bin` from Arch's
`10-arch` environment generator and `LANG=en_US.UTF-8` from `/etc/locale.conf`, with no
`LANGUAGE` or `LC_*` key. Every other key, presence condition, forbidden key and
grounding above applies to both rows. Entry selects exactly one row from Manager
`Version` and never mixes values across rows.

[Option C](#owner-decision-2026-12-12-d2-2-environment-option-c) still treats the
manager environment as root-equivalent. The `PATH` and locale checks therefore establish
consistency, not provenance. A root-level change to the manager environment that alters
an observed value refuses entry and blocks the transition.

**Role and freshness grounding for Roles 1 and 2.** `GetUnitByPIDFD` establishes unit membership and the invocation. It does not show
which command is running, `ExecStart` or `ExecStopPost`. Entry therefore grounds the
role and the exit record separately. It uses fixed `org.freedesktop.DBus.Properties.Get`
calls on the returned unit object over the same `/run/systemd/private` connection.

**Invocation binding.** Entry calls `GetUnitByPIDFD` and reads `InvocationID` before
any other property read and again after the last one. Both rounds must return the same
unit object and an invocation ID equal to `INVOCATION_ID`. Any change refuses. In Role 2
the last property read is `ExecStopPost`, immediately before the closing round (see
**Manager reload** below). PID 1
acquires the invocation ID (`core/service.c:3026`) in the same `service_start` event
that resets the main record and every command record (`core/service.c:3054–3055`).

**Role grounding.** Entry compares `MainPID` and `ControlPID`
(`core/dbus-service.c:352–353`) with `getpid()` and checks the phase and subgroup:

| Fact | Role 1 (`ExecStart`) | Role 2 (`ExecStopPost`) |
| --- | --- | --- |
| `MainPID` | `getpid()` (`core/service.c:2577`) | `0`. This reinforces decision A1: PID 1 holds no main process. |
| `ControlPID` | `0` | `getpid()` (`core/service.c:2237–2241`) |
| `SubState` (`core/dbus-unit.c:940`) | `start`, before `READY=1` | `stop-post` (`core/service.c:2248`) |
| `/proc/self/cgroup` leaf | `supervisor` | `.control` (`core/execute.c:428–433`) |
| Command record | `ExecMainPID == getpid()`, `ExecMainStartTimestampMonotonic > 0` and `ExecMainExitTimestampMonotonic == 0` | Exactly one `ExecStopPost` entry. It has the pinned path and `argv`, PID `getpid()`, a start monotonic timestamp above zero and an exit monotonic timestamp of zero. |

`ExecStopPost` (`core/dbus-service.c:391`) has D-Bus type `a(sasbttttuii)`. Its fields
are the path, `argv`, the ignore-failure flag, start realtime and monotonic, exit
realtime and monotonic, PID, code and status (`core/dbus-execute.h:20–21`,
`core/dbus-execute.c:1481–1515`). Entry does not read `ExecStopPostEx`
(`a(sasasttttuii)`, `core/dbus-service.c:392`). The `ExecMain*` names come from
`BUS_EXEC_STATUS_VTABLE` (`core/dbus-execute.h:9–15`, used at `core/dbus-service.c:376`).
Each timestamp has a realtime property and a `Monotonic` property. Entry compares
monotonic values only.

**Exit-record freshness (Role 2).** Let `U` be the start monotonic timestamp of this
PID's `ExecStopPost` entry. PID 1 takes it before it forks the post-stop
(`core/execute.c:583`, recorded at `core/execute.c:616`). Let `I` be
`InactiveExitTimestampMonotonic`, read from the `org.freedesktop.systemd1.Unit`
interface of the same unit object (`core/dbus-unit.c:947`). Entry accepts exactly two
shapes:

- **Main exit recorded.** `ExecMainPID > 0`, `ExecMainStartTimestampMonotonic > 0` and
  `ExecMainExitTimestampMonotonic > 0`. Let `L` be `ExecMainStartTimestampMonotonic`
  and `X` be `ExecMainExitTimestampMonotonic`. Require both `0 < I < X < U` and
  `0 < L < X < U`, with strict inequality throughout. `EXIT_CODE` and `EXIT_STATUS` must
  be present and match `ExecMainCode` and `ExecMainStatus`. PID 1 sets `L` from the main
  command's spawn timestamp (`core/service.c:2577`, `core/service.c:257`) and `X` when
  the main process exits (`core/service.c:4145`, `core/execute.c:2091–2106`). Entry
  does **not** require `I < L`. On an ordinary `Type=notify` start PID 1 spawns the main
  process (`core/service.c:2544`) before it enters `SERVICE_START`
  (`core/service.c:2577–2578`), and that state transition is what refreshes `I`
  (`core/unit.c:2744–2745`). `L` can therefore precede `I`.
- **No main record.** `ExecMainPID == 0`, `ExecMainStartTimestampMonotonic == 0`,
  `ExecMainExitTimestampMonotonic == 0`, `ExecMainCode == 0` and `ExecMainStatus == 0`,
  with `U > 0` and a `SERVICE_RESULT` other than `success` that equals D-Bus `Result`.
  This is a legitimate failed start in which PID 1 never acquired a main process. An
  example is a failed `ExecStart` spawn (`core/service.c:2549–2551`), which reaches the
  post-stop with result `resources` through `core/service.c:2584–2585` and
  `core/service.c:2303–2304`. `EXIT_CODE` and `EXIT_STATUS` must be absent. If `envp`
  supplies either, entry refuses.

Everything else refuses. That includes a main PID without an exit timestamp, an exit
without a PID, `L` or `I` of zero with an exit, `L >= X`, `I >= X`, `X >= U` (boundary
equality included), `U` of zero, a no-main record with any nonzero `ExecMain` field or a
`success` result, and an `ExecStopPost` entry count other than one.

**Activation floor.** The `ExecMain*` fields are one record. A whole stale record from a
prior activation therefore carries its own consistent `PID`, `L` and `X`, and it passes
`0 < L < X < U` when the current `InvocationID`, `ControlPID` and `U` are fresh. `I` is
an independent unit timestamp that every activation of this unit refreshes after the
previous main exit:

- A start from `inactive` or `failed` refreshes `I` when the unit leaves that state
  (`core/unit.c:2741–2752`).
- An automatic restart refreshes it too. `packaging/linux/arxd.service` sets
  `Restart=on-failure` and no `RestartMode=`, so `v259.5` uses the default `normal`.
  In that mode PID 1 first enters `dead-before-auto-restart` or
  `failed-before-auto-restart` (`core/service.c:2159–2160`), which translate to
  `inactive` and `failed` (`core/service.c:86–87`). It then enters `auto-restart`
  (`core/service.c:2184`), which translates to `activating` (`core/service.c:89`). That
  second transition refreshes `I`. `RestartMode=direct` skips the intermediate state
  (`core/service.c:2159`) and would leave `I` stale. The pinned `normal` mode is
  therefore what guarantees the refresh. Entry reads D-Bus `RestartMode`
  (`core/dbus-service.c:329`) and refuses any value other than `normal`. A unit revision
  that sets `RestartMode=` needs a new audit.
- `daemon-reload` keeps `I`. PID 1 serializes it (`core/unit-serialize.c:92`), restores
  it (`core/unit-serialize.c:239–241`) and updates no state timestamp while reloading
  (`core/unit.c:2741`).

A prior record's `X` precedes this activation's `I`, so that record fails `I < X`.
`ActiveEnterTimestamp` stays unused. It changes only when the unit becomes active
(`core/unit.c:2749–2750`), so it is zero or the previous run's value for a main process
that fails before `READY=1`. `ConditionTimestamp` is not used either. The invocation
binding and the reset at `core/service.c:3054–3055` remain defense in depth.

**Clock resolution.** `L` and `U` come from the pre-fork read at `core/execute.c:583`
(`core/execute.c:581–586`), `X` from `exec_status_exit` (`core/execute.c:2098`) and `I`
from the state change (`core/unit.c:2742`). Each is a separate `CLOCK_MONOTONIC` read
(`basic/time-util.c:47–53` and `basic/time-util.c:63–69`) truncated to microseconds
(`basic/time-util.c:224–236`). Causal order therefore guarantees only `I <= X`,
`L <= X` and `X <= U`. Equality is representable, and the kernel guarantees no minimum
interval between the reads. After a crash, PID 1 can take `X` and `U` in the same event,
with its kill pass between them (`core/service.c:2286`). Strict `<` is an intentional
fail-closed acceptance rule, not a claim that equality is impossible. If equality
occurs, entry refuses and Proof 3 records that case as failed.

**Manager reload.** The `ExecMain*` record survives `daemon-reload`
(`core/service.c:3364–3377`, restored at `core/service.c:3657–3677`), and so do `I` and
the invocation ID (`core/unit-serialize.c:321–330`). Command records do not.
Serialization keeps only each command's index, path and `argv`
(`core/service.c:3207–3273`). The reload detection boundary is:

- A reload before the post-stop spawn leaves `U` fresh, and entry can accept.
- A reload after the spawn and before entry reads `ExecStopPost` drops `U`. Entry
  refuses fail-closed, and cleanup stays incomplete, as for any refused post-stop.
- A reload after entry has read `ExecStopPost` is **not** detected. The bracketing
  `InvocationID` check cannot see it, because PID 1 restores the same invocation ID.
  Entry therefore reads `ExecStopPost` last, immediately before the closing
  `GetUnitByPIDFD` and `InvocationID` round. Every value entry checks was read before
  such a reload, so the reload cannot change what entry accepted.

**Proof 3 vectors for this grounding.** Besides the six lifecycle cases, Proof 3 must
show each outcome below. Cases the live guest cannot produce run as offline vector tests
against recorded or synthetic PID 1 replies.

- Locale: unchanged `LANG=C.UTF-8` with a manager `Environment` of exactly
  `["LANG=C.UTF-8", "PATH=<pinned>"]` (`LANG` first) is accepted. A missing `LANG`, an
  altered `LANG`, an injected `LANGUAGE` or `LC_*` key, an injected `TERM`, `COLORTERM`
  or `NO_COLOR` key, the reversed manager order `["PATH=<pinned>", "LANG=C.UTF-8"]`, and
  a manager `Environment` with a missing, extra or unexpected entry each refuse.
- Reserved near misses: a mismatched `argv[0]` for `service run` and for
  `service stop-cleanup`, malformed `b1-actor` and `arxcovo-b1` vectors, and vectors that
  mix in `linux-test-actor` or `--linux-test-bootstrap` each refuse at entry, before
  ordinary dispatch. The legacy TEST route stays separate from Roles 1, 2 and 4.
- Role grounding: a Role 1 vector in a post-stop, a Role 2 vector in a main process,
  and each `MainPID`, `ControlPID`, `SubState` or subgroup mismatch refuse.
- Freshness:
  - A whole old `ExecMain*` tuple (`PID`, `L`, `X`) from a prior activation, with an
    identical exit class and status, returned alongside a current `InvocationID` in
    both rounds, a current `ControlPID`, a current `I` and a current `U`, refuses
    because `X < I`.
  - A main process that fails before `READY=1` is accepted when `I < X < U` and
    `L < X < U`, including the ordinary case `L < I`. A failed start with no main
    record is accepted when `EXIT_CODE` and `EXIT_STATUS` are absent and every
    `ExecMain` field is zero. It refuses when `envp` supplies either key, when any
    `ExecMain` field is nonzero, or when the result is `success`.
  - An automatic restart under `RestartMode=normal` is accepted with the refreshed `I`.
    A `RestartMode` other than `normal` refuses.
  - Boundary equality (`L == X`, `I == X` or `X == U`) refuses, as do `I == 0` and
    `L == 0` with an exit.
  - `daemon-reload`: a reload before the post-stop spawn is accepted. A reload after
    the spawn and before the `ExecStopPost` read refuses because `U` is dropped. An
    offline vector shows the read order, with `ExecStopPost` read last before the
    closing `InvocationID` round.

**Version pin.** The allowlist applies only to `systemd v259.5`. Later releases add
keys, including CPU and IO pressure keys. Any systemd version change requires a fresh
audit of every producer above and a new allowlist pin before entry accepts that version.
**Amended 2026-12-14.** The audited `262.1-1-arch` row of the
[two-profile systemd table](#two-profile-systemd-table-2026-12-14) is that new pin for
Sentinel. Row 1 keeps `259.5-0ubuntu3` for the Proof 3 guest. Every other `Version`
refuses.

**Proof 3 scope (bounded exception).** This decision authorizes only:

- the pre-relocation entry validator in `arxd` for Roles 1, 2 and 4;
- the minimal static B1 attestor PIE for Role 3;
- the `verify_entry` ELF and machine-code verifier with four negative fixtures. The
  fixtures place a relocation or constructor before validation, call libc, the allocator
  or TLS before validation, add `PT_INTERP` or `DT_NEEDED`, and let a refusal branch
  fall through to application code;
- the Proof 3 lifecycle harness on the pinned `systemd 259.5` QEMU guest.

**Unchanged.** This decision activates no live privilege. D2-1 stays at exactly `0xc1`
and TEST stays closed. Keep S1, M1, the B2 service witness, all freezes, wire formats,
`assets.launch_closure`, `tools/ci/paired_nss/base_stage.lock` and `BUDGET_NS = 780s`
(`tools/ci/paired_nss/boots.py:56`) unchanged. Installed Linux host paths and LH-07
and LH-08 remain **unverified on real hardware**.

**Sequencing.** This amendment needs an independent security/ADR review from a model
family other than its author's (Astra if available, otherwise Neon or Opus). It also
needs an independent code/spec review. It must merge before any Proof 3 code PR. Then
land three independently reviewed PRs in order:

1. the `verify_entry` verifier and its negative fixtures in CI;
2. the pre-relocation entry validator for `arxd`, the minimal static B1 attestor PIE
   and the static build wiring;
3. the Proof 3 lifecycle harness, which reuses the pinned `systemd 259.5` QEMU guest.

The owner's standing auto-continue rule applies to Proof 3 live runs after this
amendment merges. Proof 2 and Proof 3 share one cap of three additional live runs,
counted from 2026-12-13 21:19 in [`docs/PROGRESS.md`](../PROGRESS.md) (standing owner
decisions, 2026-12-13). Merging this ADR starts no new allowance. Each retry needs an exact
cause proven offline, a fix inside this ADR, and an independent cross-family review.
Anything beyond this ADR or that shared cap returns to the owner.

##### Owner decision 2026-12-14 (pre-D2-2 amendment)

**Decision.** Dylan himself approved four pre-D2-2 decisions on 2026-12-14, relayed
by the babysitter. They settle the systemd profile, the listener descriptor store, the
D2-3 check list and release upgrade before any D2-2 switch code. The owner rejected one
alternative in each: a single compile-time profile per build, `FileDescriptorStoreMax >= 8`,
keeping the shipping credential history row in D2-3, and versioned generation
directories. Everything else in this ADR stands, including S1, M1, B1, B2, decision A1,
all freezes, wire formats, `assets.launch_closure`, review gates and stop rules. D2-1
stays at exactly `0xc1` with TEST closed until the D2-2 release ships.

###### Two-profile systemd table (2026-12-14)

**Table.** `arx-entry` pins a closed table of exactly two rows. The key is the exact
D-Bus `org.freedesktop.systemd1.Manager` `Version` string. Each row fixes `PATH`,
`LANG` and the exact Manager `Environment`. There is no fallback, prefix or range match
and no mixing of values across rows. Any other `Version` refuses.

| Row | Host | `Version` | `PATH` | `LANG` | Manager `Environment`, exact and in this order |
| --- | --- | --- | --- | --- | --- |
| 1 | Proof 3 guest | `259.5-0ubuntu3` | `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin` | `C.UTF-8` | `["LANG=C.UTF-8", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"]` |
| 2 | Sentinel | `262.1-1-arch` | `/usr/local/sbin:/usr/local/bin:/usr/bin` | `en_US.UTF-8` | `["LANG=en_US.UTF-8", "PATH=/usr/local/sbin:/usr/local/bin:/usr/bin"]` |

Row 1 is the [per-key allowlist](#owner-decision-2026-12-13-d2-2-proof-3-entry-grounding-a1-and-b1)
and its Proof 3 evidence, unchanged. Row 2 uses the same keys, presence conditions,
forbidden keys, descriptor inventory and grounding. Only its `PATH`, `LANG` and Manager
`Environment` differ.

**Audit of row 2.** A read-only source and package audit on 2026-12-14 compared upstream
`v262.1` (commit `73612ea502d53baf9b0df4336cfc296a7ee0d524`) with `v259.5`
(`b3d8fc43e9cb531d958c17ef2cd93b374bc14e8a`). It built and ran nothing and touched
nothing on Sentinel. Upstream lines below are in `v262.1` under `src/`. The upstream tag
signature was not verified.

- Arch `systemd 262.1-1` (packaging tag `262.1-1`,
  `83e49870f69d70cce91321b165a69ef788c869be`) builds upstream `v262.1` with exactly one
  patch, which renames device access groups. No Arch patch, backport or revert changes
  the audited producers: `core/exec-invoke.c`, `core/service.c`, `core/cgroup.h`,
  `core/main.c`, and the server side of `sd-bus` SASL, `GetUnitByPIDFD` and Manager
  `Environment`.
- `arxd.service` gains no environment key. `service_spawn_internal` is byte-identical
  between the two releases. The only key names new to `v262.1` are `CPU_PRESSURE_*` and
  `IO_PRESSURE_*`. Under `DefaultCPUPressureWatch=auto` and `DefaultIOPressureWatch=auto`,
  PID 1 emits them only for a unit with an explicit CPU weight or quota or an IO setting
  (`core/cgroup.h:369`, gated at `core/exec-invoke.c:5801–5838`). `Delegate=` sets
  neither (`core/load-fragment.c:3949`). This also holds under the future M1
  `Delegate=cpu cpuset memory pids`. Both families stay forbidden in both rows.
- `ManagerEnvironment=` affects PID 1's own environment only (`core/main.c:2972`), not
  the service Manager `Environment`. The system manager builds the child environment
  from a clean list (`core/manager.c:666–686`). Sentinel's manager-only
  `SYSTEMD_DEFAULT_MOUNT_RATE_LIMIT_BURST=30` is therefore absent from
  `systemctl show-environment`.
- Arch compiles `systemd` with merged `/usr/sbin -> bin`, so the compiled `PATH` is
  `/usr/local/bin:/usr/bin`. Sentinel's `PATH=/usr/local/sbin:/usr/local/bin:/usr/bin`
  comes from the sole system environment generator,
  `/usr/lib/systemd/system-environment-generators/10-arch`, shipped by Arch
  `filesystem 2025.10.12-1` (SHA-256
  `ed0cb4f1db4021f8c3b5ce78fdf91d2c0624708f58f36c9cf867f4d93c3bc6da`). `LANG` comes
  from `/etc/locale.conf`.
- Descriptors stay `{0, 1, 2}`. Private bus server authentication is byte-identical
  (`libsystemd/sd-bus/bus-socket.c:359`). Header field codes, `GetUnitByPIDFD`,
  Manager `Environment`, `Version` and every service property that entry reads keep
  their types. The `v259.5` citations behind the freshness and reload grounding were
  **not** re-verified line by line in `v262.1`.

Read-only non-root Sentinel observations on 2026-12-14 match row 2: Manager `Version`,
`pacman -Q systemd` (`262.1-1`) and `pacman -Q filesystem`, the generator's bytes and
digest, `/etc/locale.conf` and `systemctl show-environment`. Row 2 is source-audited
and checked only against those observations. Live Arch boot and service execution under
row 2 remain **unverified on real hardware**.

**Implementation contract.** Over `/run/systemd/private`, `arx-entry` reads Manager
`Version` and selects exactly one row before it matches any profile-specific `PATH`,
`LANG` or Manager `Environment` value. It accepts `PATH` and `LANG` only as a pair from
that row and confirms the pair against the bus. Encode the row values as RIP-relative
`match` arms, never as a static slice table in `.data.rel.ro`, so `.text.arx_entry`
stays relocation-free. Today the values are single literals
(`crates/arx-entry/src/ground.rs:285–290`, duplicated at `:710–711`), and the `envp`
check (`pinned_values`, `:111`) runs before the bus phase (`:125`). The D2-2 code must
bind that early check to the row it reads later.

**Host operation.** Arch has already published `262.1-2` and `262.2-1`. A rebuild bumps
`pkgrel` and so changes `Version`. Holding `systemd`, `systemd-libs` and `filesystem` on
Sentinel is a root operation. It needs a Path A one-use secret card that Dylan himself
authorizes in the sentinel thread.

*Operational rule.* Treat any upgrade of `systemd`, `systemd-libs` or `filesystem` (and
so the `10-arch` generator), a new system environment generator, `DefaultEnvironment=`,
`systemctl set-environment`, a `/etc/locale.conf` change, or a kernel `locale.*` or
`systemd.setenv=` argument as out of profile. Each needs a fresh audit and a newly
pinned row before the service runs on that host again.

*Runtime refusal.* `arx-entry` detects at runtime only a changed Manager `Version`, or an
observed Manager `Environment`, service `PATH` or `LANG` value that fails the selected
row. It still reads `Version` inside the invocation bracket (**Invocation binding** under
[Proof 3 entry grounding](#owner-decision-2026-12-13-d2-2-proof-3-entry-grounding-a1-and-b1)).
A generator or configuration change that produces identical bytes is not detected at
runtime and adds no provenance check. It stays under the root-equivalent host trust of
[option C](#owner-decision-2026-12-12-d2-2-environment-option-c) and the Dylan-authorized
Path A package hold above.

###### No listener descriptor store in v1 (2026-12-14)

**Option B.** v1 stores no listener descriptor in PID 1. Keep `FileDescriptorStoreMax=0`
and the inherited set exactly `{0, 1, 2}` for `arxd.service`. Entry already checks both
(`crates/arx-entry/src/ground.rs:155–171,779–781`), and Proof 3 exercised them. The
[listener ownership rules](#ownership-of-both-listener-names) and the listener row in
[Acceptance](#acceptance) are amended to match.

- Cold start and clean stop are unaffected.
- After an uncleaned crash that leaves a private socket name behind, ordinary READY still
  starts cleanly. TEST stays closed until `/run` clears on reboot.
- Option A (`FileDescriptorStoreMax >= 8`, with entry grounding for every `LISTEN_*`
  and `FDSTORE` descriptor and new live proofs) is rejected.

The M1 move to `Delegate=cpu cpuset memory pids` belongs to M1 packaging
(`packaging/linux/arxd.service:17`, `crates/arxd/src/exec/hierarchy/setup.rs:181` and
`crates/arxd/src/exec/hierarchy/a4.rs:86`). The D2-2 ordinary switch does not need it,
and it emits no CPU or IO pressure key (decision 1).

###### D2-3 check list (2026-12-14)

D2-3 passes only when all seven items pass on **one frozen commit**:

1. Prerequisite Proofs 1–3 pass.
2. Both static PIEs, `arxd` and `arxcovo-b1`, are packaged, pass `verify_entry` and
   match the [closure pin](#privileged-interval-and-independent-evidence).
3. The zero initial securebits check and the inherited NNP supervisor seccomp filter are
   active.
4. The D2-2 entry vectors, the `0x1c1` [strict mask predicates](#strict-mask-predicates),
   the mixed-generation pairs and the interrupted upgrade and rollback tests pass in CI
   ([Acceptance](#acceptance) rows "D2-2 entry proof" and "S1 capability predicates").
5. The hosted-runnable B1 launcher refusal tests pass (row "B1 launcher and final entry").
6. On the frozen commit, both parts below must pass (Dylan, 2026-12-15, Option P2-A). For D2-3 this clarifies prerequisite 2 above and extends Proof 3 only as follows.

   - **Proof 2** retains the complete [paired NSS proof](#paired-nss-proof) with unprivileged test-linked roles and `Rotation::Never`, including private binding transfer and independent proof of both comparison refusals. Refresh only independently reviewed, measured executable sizes and hashes. Run wrong-peer, replay, timeout and membership-only negatives separately on this commit.
   - **Proof 3** also exercises the exact shipping `arx-lookup.service` and enrolled `arxd.service` in two boots with identical sealed kernel, initrd, root and bound owner configuration. Only the userdb image differs. An independent unprivileged observer verifies both successful default NSS views. Lookup reaches READY before daemon start and stays healthy without replacement in each boot. Agreement requires daemon READY. Disagreement requires a fresh daemon invocation that passed entry, exited 3 before READY and never restarted. Require successful activation-bound cleanup, no endpoint publication and no application-store changes. Allow only the expected activation receipt and manager-owned runtime directory. This differential establishes the shipping startup outcome. Proof 2 alone establishes the comparison points.
7. An independent cross-family security review (Codex `gpt-6.3-astra` high) and an
   independent product/code review pass.

Outside D2-3:

- The "D2-2 lifecycle qualification" row (the full Arch guest lifecycle) and the other
  hardware rows stay in the deferred Sentinel hardware qualification
  ([option C](#acceptance)).
- The "Shipping credential history before deployment" row moves to the Step 5 /
  TEST-open gate. This breaks its circular dependency on the Step 3e P0/P1 producers.
- Step 3c-2 (B2) and the real-KVM rows stay in their own steps.

###### D2-3 amendment: Option 1 (2026-12-15, supersedes Option A)

Dylan decided on 2026-12-15 (Option 1) after the Proof 3 failure on `f04717580`
(run `49546323061`, `boot B exchange lost`) and a non-root Sentinel 2×2 real-Linux
diagnosis (mock D-Bus and systemd, zero root operations):

- **Product bug.** A peer that exits after the initial liveness probe and before either
  `GetUnitByPIDFD` send leaves its pidfd readable. `native_transport.rs:106` returned
  `Missing` before any write, `bus_production.rs:151` propagated it, and
  `manager_production.rs:689-695` set `self.systemd = None` and `LOST`. `Watched::healthy()`
  then stayed false and the lookup service stopped permanently with exit `92`
  (`Stopped::Credentials`). The diagnosis reproduced it `15/15` untraced and `4/4` traced,
  including the agreement-exit `0` control. PR #1004 fixes it with a per-observation
  refusal that keeps the stream and serial until a write succeeds, and scopes post-reply
  draining (`account_exchange.rs:994-997`).
- **`CHECK_BUDGET` 10 s → 30 s** (`agreed_resolver.rs:411`, `evidence.py:108`). Native
  Sentinel tracing measured 12,500–13,600 `ptrace` stops per exchange; under
  `accel=tcg,thread=single -smp 1`, the estimated TCG per-stop slowdown can cross 10 s
  and trigger `Watchdog::kill_self()`. The budget stays watchdog-enforced and strictly
  half of `WINDOW = 60 s`. After `not-timeout`, Boot B lookup loss is classified as
  `lost-exit`, `lost-signal` or `lost` (while other `evidence.py` diagnostics remain).
- **Option A is superseded and void.** Its Proof 2 carry-forward from `94a58b866` no longer
  applies because PR #1004 changed `crates/`. Both proofs run fresh on the frozen commit.

###### Step 5 shipping credential-history gate: Option 2 (2026-12-16)

Dylan decided on 2026-12-16 (**Option 2: keep the check**). The "Shipping credential
history before deployment" [acceptance row](#acceptance) is neither weakened nor deferred.

- **Step 5 (code and tests).** Add the deployment-side shipping-record pin verifier.
  Deployment refuses, failing closed, unless a matching protected shipping record exists
  that is bound to the exact **image, closure, environment and policy digests**. It also
  refuses any **CI-only fixture record**. Tests cover the missing, mismatched and
  fixture-record refusals. Wiring `require_actor_launch()`, `registered_pair()` and
  `join_issuer_ready()` proceeds in Step 5. TEST stays effectively closed until a valid
  shipping record exists.
- **Step 6 (Sentinel trace before TEST opens).** Produce the shipping trace on Sentinel:
  boot the exact shipping service and launch artifacts through PID 1 with real shipping
  P0/P1 producers, and trace the kernel from outside the guest through P3, as the
  acceptance row requires. Every root operation goes through an explicit
  [Path A](0088-homelab-agent-sudo-via-secret-cards.md) one-use secret card that Dylan
  authorizes (`"Authorized"`), planned card by card in the Step 6 runbook.
- **Trace before record (design note).** The shipping-record pin verifier gates TEST
  publication right after P3, in `publication_gate()` (`native/compose.rs`), before
  actor-slot binding, heartbeat, listener publication or TEST admission. Booting the
  exact shipping service without a shipping record therefore runs PID 1 → entry → P0 →
  P1 → B1 → P2 → `issuer-ready` → P3 and then deterministically refuses TEST publication.
  No separate non-deploying binary or CLI mode is needed, so none can drift from the
  shipping bytes. If implementation shows that any further non-deploying state is needed
  before P3, stop and bring that design to the owner first. This is the intended Step 5
  behaviour; the sequence has not been executed.

All installed Linux, Sentinel, KVM, `LH-07` and `LH-08` paths remain **unverified on real
hardware**. This decision grants no authority to run anything on Sentinel and no root
authority.

###### Early retirement of `launch.sock` after record 9 — Option B03-1 (2026-12-16)

Dylan decided on 2026-12-16 (**Option B03-1**, Step 5 finding B03) to keep the early
retirement of the single-use B1 listener name,
`/run/arxcovo/installed/registration/launch.sock`.

- **When.** Immediately after record 9 completes and its custody checks pass, and before
  records 10–11 and P3, the supervisor closes the listener and retires the name under the
  custodian's installation lock: it revalidates the leaf, unlinks it only on an exact
  match and syncs its parents (`Side::retire_listener`, called in
  `crates/arxd/src/service/launch/registration.rs` and implemented in
  `crates/arxd/src/service/linux_test_installed/launch.rs`). The registered connection
  stays open for records 10–11. A failed comparison, unlink or sync refuses the
  registration. The test
  `a_registered_pairs_cleanup_retires_launch_sock_and_the_next_bind_succeeds` protects
  the retirement and a later clean bind.
- **`facts.sock` (ADR 0103).** The
  [supervisor export endpoint](0103-installed-guest-observation-publisher-and-handoff.md#endpoint),
  implemented in [#1030](https://github.com/Dytschgo/arxcovo/pull/1030), adds a third private
  name, bound only after P3 and the publication step. A clean stop or failed open removes
  it. A bind failure keeps TEST closed and leaves ordinary readiness alone.
- **Crash after P3, before the `facts.sock` bind.** Only `actor.sock` remains.
- **Crash after the `facts.sock` bind.** Both `actor.sock` and `facts.sock` remain.
- **Restart after either crash.** Require ordinary READY, TEST closed and every surviving
  leaf unchanged (same device and inode) until `/run` clears on reboot. Neither case yields
  the positive restart. These installed cases are **unverified on real hardware**.
- **Crash before record 9.** A crash between the `launch.sock` bind and its retirement
  after record 9 leaves `launch.sock` behind, and `actor.sock` too if already bound. On
  restart, require ordinary READY, TEST closed and each surviving leaf unchanged (same
  device and inode) until `/run` clears on reboot.
- **Unchanged.** A clean stop/start still removes every active private listener name with
  parent syncs complete: `launch.sock` after record 9 (or by failed-open cleanup if the
  registration fails first), and `actor.sock` and the `facts.sock` export, if bound, on
  clean stop. `FileDescriptorStoreMax=0` and
  the inherited descriptor set `{0, 1, 2}` stay. The disputed-leaf tests for each private
  name in turn (foreign same-shape inode, uncleaned stop, or crash between bind and
  cleanup) stay required.

This amends the [listener ownership rules](#ownership-of-both-listener-names) and the
cold-start and listener-ownership rows in [Acceptance](#acceptance). The
[Option 2 shipping gate](#step-5-shipping-credential-history-gate-option-2-2026-12-16) is
unaffected. The installed crash and restart cases remain **unverified on real hardware**,
and this decision grants no authority to run anything on Sentinel and no root authority.

###### Sentinel guest sizing — Option 2-A (2026-12-16)

Dylan decided on 2026-12-16 (**D2, Option 2-A**) that the Sentinel shipping-trace and
qualification Arch guest and the `LH-07`/`LH-08` test VM use **4 vCPU / 8 GiB**, to fit
Sentinel's host memory while preserving the owner reserve. This replaces the earlier
8 vCPU / 32 GiB pin in [Acceptance](#acceptance). It is unrelated to the
[Step 5 gate's Option 2](#step-5-shipping-credential-history-gate-option-2-2026-12-16).
*Amended 2026-12-16:* [Option E11-A](#sentinel-test-vm-capacity--option-e11-a-2026-12-16)
resizes the `LH-07`/`LH-08` TEST VM to 4 vCPU / 4 GiB.
*Amended 2026-12-17:* [Decision B03 → 3A](#sentinel-test-vm-capacity--option-e11-a-2026-12-16),
then Dylan's M2 decision recorded in the same section,
size the shipping-trace guest at **1 vCPU / 4 GiB**. The qualification guest of
[Acceptance](#acceptance) stays at 4 vCPU / 8 GiB.

- **Unchanged.** Linux 6.18, `systemd 262.1-1-arch`, `filesystem 2025.10.12-1`,
  `LANG=en_US.UTF-8`, the closed
  [two-profile systemd table](#two-profile-systemd-table-2026-12-14), the two builds in
  separate boots, the outside-guest QEMU trace, the Option 2 shipping credential-history
  gate, the [Path A](0088-homelab-agent-sudo-via-secret-cards.md) rules and the owner's
  RAM and CPU reserve.
- **Unresolved capacity assertion.** The real deployment check subtracts its 16 GiB owner
  reserve from the `MemAvailable` it reads inside the guest
  (`crates/arxd/src/service/linux_test_installed/native/deployment.rs`). An 8 GiB guest
  therefore has no spare RAM. The [Acceptance](#acceptance) requirement of at least 3 GiB
  after that subtraction cannot pass, and checks that need spare RAM, such as VM create
  and start admission, refuse. The CPU requirement still passes, with exactly 2 CPUs after
  halving. This decision does not waive, lower, stub or override the RAM requirement. Rows
  that depend on it stay unpassed until the owner decides how to resolve the conflict.

All installed Linux, Sentinel, KVM, `LH-07` and `LH-08` paths remain **unverified on real
hardware**. This decision grants no authority to run anything on Sentinel and no root
authority.

###### Sentinel TEST VM capacity — Option E11-A (2026-12-16)

Dylan decided on 2026-12-16 (**Option E11-A**):

- **Keep the 16 GiB owner RAM reserve intact everywhere.**
- **Size the live Sentinel `LH-07`/`LH-08` TEST VM at 4 vCPU / 4 GiB RAM.** This replaces
  the TEST VM half of [Option 2-A](#sentinel-guest-sizing--option-2-a-2026-12-16).
- **The outside-guest shipping trace guest of the
  [Step 5 gate's Option 2](#step-5-shipping-credential-history-gate-option-2-2026-12-16) is
  1 vCPU / 4 GiB.** It runs before TEST opens and stops at P3. *Amended 2026-12-17
  (Dylan, **Decision B03 → 3A**):* 1 vCPU / 8 GiB replaced 4 vCPU / 8 GiB, to match the
  single-vCPU TCG and gdbstub observer in
  [`tools/shipping_trace`](../../tools/shipping_trace/README.md). *Amended again 2026-12-17
  (Dylan, **M2**):* the trace guest is **1 vCPU / 4 GiB**. The full 16 GiB owner reserve is
  unchanged, the qualification guest stays 4 vCPU / 8 GiB and the live TEST VM remains
  **4 vCPU / 4 GiB**.
- **M2: how 4 GiB is checked (2026-12-17).** 4 GiB is verified during the non-root
  `N-trace` run on Sentinel. No new hosted Arch-guest pipeline is added. `N-trace`
  **fails closed**: on an out-of-memory event, a boot timeout or guest memory pressure,
  abort the run and send a memo. Never go back to 8 GiB and never use any of the 16 GiB
  reserve without the owner's approval. That 4 GiB is enough is **unverified on real
  hardware**.
- **Pre-card check, without root.** Before the Step 6 card sequence starts, verify
  `MemAvailable >= 4 GiB + host and VM overhead + 16 GiB`. If it is not met, abort.

The finding behind E11 was that installed `arxd` applied the 16 GiB reserve and the CPU
halving twice. [#1030](https://github.com/Dytschgo/arxcovo/pull/1030) (`166139c8e`)
implements three fixes, in
[`deployment.rs`](../../crates/arxd/src/service/linux_test_installed/native/deployment.rs) and,
for the second,
[`descriptors.rs`](../../crates/arxd/src/vm/linux_storage/native/installed/custody/descriptors.rs):

1. The host observation passes raw `MemAvailable` and CPU count. The single 16 GiB reserve
   and the single CPU halving are applied only by
   [`VmPolicy`](../../crates/arxd/src/vm/policy.rs) admission.
2. `Capacity.managed_bytes` is the bytes actually used on the workspace, not its quota.
3. `owner_idle` comes from the real
   [E3 signal](0103-installed-guest-observation-publisher-and-handoff.md#pre-boot-sampling-e3-preboot-a)
   and fails closed when it is unavailable.

E11-A does not change the [Acceptance](#acceptance) assertion that the qualification guest
has at least 3 GiB after subtracting 16 GiB. An 8 GiB guest still cannot meet it, so rows
that need VM admission inside that guest stay unpassed. The live sizes, the pre-card check
and the fixed admission path are **unverified on real hardware**. This decision grants no
authority to run anything on Sentinel and no root authority.

###### Decision 1A Addendum (2026-12-17, owner-approved): Split pre-P3 readiness from live TEST VM admission

Dylan approved **Decision 1A** on 2026-12-17. It is unrelated to decision 1A of the
[2026-12-14 security gate](#owner-decision-2026-12-14-pr-985-p1b2-security-gate-resolution).
It resolves two Step 5 findings: the pre-P3 capacity conflict under the
*trace before record* note of the
[Step 5 gate](#step-5-shipping-credential-history-gate-option-2-2026-12-16), and a
cold-start deadlock between the single-use P0 activation connection and the 10-minute
idle requirement.

- **Split readiness.** Pre-P3 storage and golden readiness is decoupled from live TEST VM
  admission. Pre-P3 readiness admits no VM.
- **Sampler before P0.** The logind inactivity sampler starts **before** P0 is consumed,
  so no single-use P0 activation connection is spent before idle matures.
- **Admission is unchanged.** The full [`VmPolicy`](../../crates/arxd/src/vm/policy.rs)
  (16 GiB owner RAM reserve, CPU halving and 10-minute logind idle) is enforced on every
  TEST VM create and start. There is no trace-only weakening.
- **No new privilege.** The decision grants no privilege and changes no security boundary.
  `arxd`'s effective capabilities stay within `0xc1` and its bounding set is unchanged, it
  gains no `CAP_DAC_*`, and the fix for Step 5 finding B08 reuses only the existing
  authenticated writer grant.

A fix that needs more than this, such as a new privilege, a new grant path or a changed
security boundary, stops and returns to Dylan. This addendum records the decision and is
not evidence that the code implements it. It does not change the
[Acceptance](#acceptance) RAM assertion inside the 8 GiB qualification guest. All installed
Linux, Sentinel, KVM, fs-verity, cgroup v2, systemd, logind, `LH-07` and `LH-08` paths
remain **unverified on real hardware**. This decision grants no authority to run anything
on Sentinel and no root authority.

###### One-time legacy pre-D2-2 retirement — E10 (2026-12-16)

Dylan approved this exception on 2026-12-16 (**E10**). It applies **only** to retiring the
single existing legacy pre-D2-2 `arxd.service` installation on Sentinel. That unit has no
`ExecStopPost`, so it cannot produce the activation-bound post-stop completion evidence
that the [matched-generation upgrade](#matched-generation-upgrade-and-release-pins-2026-12-14)
requires. This is **not** a general bypass: every other upgrade and rollback, including
every stop or removal of a D2-2 generation, follows that rule unchanged. *2026-12-24:* a
second, separate exception, for the combined undo card, is recorded
[at that rule](#matched-generation-upgrade-and-release-pins-2026-12-14).

For this one retirement, run in order:

1. Before stopping, record exactly what exists (paths, sizes and digests), without root
   where possible.
2. Stop and disable the legacy `arxd.service`.
3. Reboot Sentinel to clear `/run`. This card must state plainly that it reboots Sentinel.
4. Install D2-2.

Each root step has its own [Path A](0088-homelab-agent-sudo-via-secret-cards.md) one-use
card, and Dylan types `Authorized` for each one. Steps 2, 3 and 4 are three separate cards.

**Preserve the legacy persistent state and data.** Do not delete its state directory,
database or logs. Rollback re-enables the legacy unit.

**Conflict E10 left open.** As the code stands, the D2-2 installer refuses an
`arxd.service` file whose bytes differ from its own unit
(`crates/arxd/src/service/owner_query.rs`), and stopping and disabling the legacy unit
leaves its file in place. D2-2 also uses the same unit name and fixed installed paths, so
rollback needs the legacy unit file and binaries to survive the install or be restorable.
E10 named no step for either.
[E10-Backup](#legacy-retirement-backup--e10-backup-2026-12-16) below settles both and
replaces the four-step order above.

This exception has not been run; it is **unverified on real hardware**. Merging this record
runs nothing and is not a card authorization.

###### Legacy retirement backup — E10-Backup (2026-12-16)

Dylan settled the conflict on 2026-12-16 (**E10-Backup**). For the same one-time legacy
pre-D2-2 installation, and nothing else, run in order:

1. **Inventory, without root, before anything stops:** paths, sizes and SHA-256.
2. **Stop and disable** the legacy `arxd.service` (Path A card).
3. **Back up and relocate** (its own explicit Path A card). Move the legacy unit, any
   colliding drop-ins and the legacy binary into a timestamped, root-owned backup directory.
   Record the exact paths and SHA-256 values before and after the move. Persistent state,
   the database and logs are not touched.
4. **Reboot Sentinel** (its own explicit card).
5. **Install D2-2.**

**Rollback** restores the exact backed-up files to their recorded paths, then runs
`systemctl daemon-reload` and `systemctl enable --now` for the legacy unit. *2026-12-24:*
this way back exists only while the new `arxd` service has never been started, and only until
the stage installer in `S6-10` has made its first change. At its first ordinary start the new
service changes `activity.sqlite3` from schema 5 to 6. The legacy release cannot open that
file, and there is no prepared way back.

Each root step keeps its own [Path A](0088-homelab-agent-sudo-via-secret-cards.md) one-use
card with Dylan typing `Authorized`. *2026-12-24:* for the rollback once step 5 has begun, the
[combined undo card](0088-homelab-agent-sudo-via-secret-cards.md#amendment-2026-12-24-one-combined-undo-card)
is the one exception; it is itself one Path A card. The flow has not been run and is
**unverified on real hardware**. Merging this record is not a card authorization.

###### D2-3 qualification record (2026-12-15)

All seven items passed on **one frozen commit**, `a4cc2b8ca7ba0209d4cd122a907ffb0f8c5c2317`
(tree `fc0949af6f5b4e972a61261c1f545248b73871fc`):

- Main CI `49604508922` (13 of 13 jobs; `rust (ubuntu-latest)` 4,496 of 4,496 tests, 27 of 27
  B1 refusals), Ratchet `49604508770` (`800 / 7 / 0 / 72`) and Paired inputs `49604508709`
  (150 tests): items 4 and 5.
- Proof 1 `49612256777` (static SQLite, `libsqlite3.a` `610f6f844879f197dc1ff38d00a4390a28d3bca7f60a2925ccade853fc8a0370`), Proof 2
  `49608060771` (Boot A agreed, Boot B disagreed) and Proof 3 `49608068776` (closure v3
  `14d96b95169e8450adaebcfe4e5ee12e123eb65c82b66495492dd72b14d0a37c`, item 3 `serving-threads-filtered-and-bounded`): items 1, 2, 3 and 6.
- Item 7: Codex `gpt-6.3-astra` high security review (R1 flagged the missing frozen-SHA
  Proof 1, R2 passed after `49612256777`) and a Claude `claude-opus-5-5` high product/code
  review (passed, 0 blockers).

Live-run accounting: the separate D2-3 2-run allowance was used on `94a58b866` (2 of 2);
the shared auto-continue cap stands at 2 of 3 used; Option 1's one-off 2-run grant is
separate and fully used. The details are in [PROGRESS](../PROGRESS.md).

Both QEMU proofs ran under TCG (`kvm_rw_access=no`). The installed Linux host paths, real
Arch `systemd 262.1` and D-Bus, M1 cgroup placement and `Delegate=`, KVM, Sentinel and
`LH-07` and `LH-08` remain **unverified on real hardware**. The production `TEST` launch
gate stays closed until Steps 3d, 3e, 4, 5 and 6.

###### Matched-generation upgrade and release pins (2026-12-14)

Keep the fixed installed paths under `/usr/local/libexec/arxcovo/` and a matched
generation. Versioned generation directories with an atomic switch are rejected; they
conflict with the pinned Role 1 and Role 2 `argv[0]`.

Upgrade in this order. For rollback, repeat steps 1–5 with source and target swapped,
so the new binary is the outgoing generation and the old binary the incoming one. The
safety checks keep the same order. One exception (2026-12-16) is the
[one-time E10 retirement](#one-time-legacy-pre-d2-2-retirement--e10-2026-12-16) of the
single legacy pre-D2-2 installation on Sentinel, with its own sequence and rollback.

**Second exception, accepted by Dylan on 2026-12-24 (relayed by the coordinator):** a new
generation that was never started may be taken back by the reviewed
[combined undo card](0088-homelab-agent-sudo-via-secret-cards.md#amendment-2026-12-24-one-combined-undo-card)
instead of `service uninstall`; once it has been started, this rule stands unchanged. "Never
started" means that the new `arxd` service has never been started. `S6-04` runs the `arxd`
program for `service install`; that is no start of the service. The card also works only until
the stage installer in `S6-10` has made its first change. The card proves
"never started" itself from evidence on the host and refuses if that evidence is missing or
unclear; the order of the cards alone is not enough. No card is approved, and this is
**unverified on real hardware**.

1. Stop the service with the outgoing binary.
2. Verify a successful post-stop. The owner status query must require
   `ActiveState=inactive` and `Result=success`, and must refuse `failed`. Today it reads
   no `Result` (`crates/arxd/src/service/owner_query.rs:6–10`), and `expect` accepts a
   `failed` unit (`crates/arxd/src/service/owner_query.rs:113,120`). Those two fields
   are necessary but not sufficient. systemd discards execution results when it unloads
   a unit or on `reset-failed`, so an unloaded or reset unit can report `inactive` and
   `success` without proving cleanup
   ([unit garbage collection](https://man7.org/linux/man-pages/man5/systemd.unit.5.html#UNIT_GARBAGE_COLLECTION)).
   Also require completion evidence bound to the outgoing generation and to the
   activation being stopped, showing that its pinned post-stop completed successfully.
   Refuse if that evidence is missing, lost or ambiguous, including after an
   interruption. How D2-2 produces and retains that evidence belongs to its
   implementation and independent review.
3. Uninstall with the outgoing binary.
4. Replace the root-owned files.
5. Install and start with the incoming binary.

Bump the unit ABI tag from `d2-1` (`crates/arxd/src/service/owner_cli.rs:388`,
`packaging/linux/arxd.service:9–10`) to `d2-2`. Compile the `arxcovo-b1` digest into
`arxd`. At install, verify the release SHA-256 list: extend
`crates/arxd/src/service/owner_plan.rs` to verify `arxd`, `arxcovo-b1` and `arx-lookup`.
An interrupted upgrade or rollback in either direction must refuse a mismatched
generation before exec or worker threads. This refines the old-generation post-stop
rule of [packaging option A](#owner-decision-2026-12-12-d2-2-packaging-option-a) and the
[account lookup release rules](#owner-decision-2026-12-12-d2-2-account-lookup-option-a).

**Left open here.** This amendment did not decide the `arx-lookup` ledger cap and
eviction, its `Restart=` policy or its UID-0 peer policy. Dylan later decided the ledger
cap, eviction and UID-0 peer policy directly ([activation
addendum](#arx-lookup-activation-and-d2-3-run-budget-addendum-2026-12-14), item 1).
`Restart=no` is not part of that decision; it is a P1/B2 review-gated note (item 3),
since reviewed under the
[PR #985 gate](#owner-decision-2026-12-14-pr-985-p1b2-security-gate-resolution).

**Sequencing.** This amendment needs an independent cross-family security/ADR review and
must merge before any D2-2 switch code. The auto-continue live-run cap continues
unchanged: **1 of 3** used, by Proof 3 (see [`docs/PROGRESS.md`](../PROGRESS.md),
standing owner decisions). Merging this amendment started no new allowance and did not
raise that cap. The separate two-run D2-3 qualification allowance comes from Dylan's
later decision in [item 2 of the activation
addendum](#arx-lookup-activation-and-d2-3-run-budget-addendum-2026-12-14). Anything
beyond this amended ADR escalates to Dylan through the babysitter. Sentinel, KVM,
installed Linux service paths and LH-07 and LH-08 remain **unverified on real hardware**.

###### `arx-lookup` activation and D2-3 run budget addendum (2026-12-14)

Items 1 and 2 are Dylan's direct follow-up decisions of 2026-12-14, relayed by the
babysitter. Item 3 is different: its notes were pre-approved through the babysitter
under Dylan's 2026-12-12 standing rule on recommendations, except note 3a, which was
then an unapproved proposal. Dylan has since settled 3a, 3c and 3d directly in the
[PR #985 gate decision](#owner-decision-2026-12-14-pr-985-p1b2-security-gate-resolution).

**1. `arx-lookup` production activation, approved inside D2-2.** Proof 2's guarantees
stay unweakened.

- Role-aware enrollment accepts UID 0 only for an explicitly enrolled
  `Role::Candidate` end, including when the `Service` side checks it as its peer. That
  end must be exactly 0:0. `Role::Service` is never root. Proof 2 keeps non-root
  enrollment and its original non-evicting ledger (`Rotation::Never`).
- An unauthorized peer is refused before it consumes a challenge-ledger slot, and
  `arx-lookup` keeps running. A fatal self-custody, enrollment, listener or
  self-credential failure stops it cleanly.
- Production `arx-lookup` rotates only completed records, oldest eligible first (FIFO),
  and only after a record's own deadline has passed. Active and aborted records never
  rotate. Ordinary use therefore recovers at 256 once a completed record is eligible.
  While all 256 slots hold unexpired completions, connections still get transient
  capacity refusals (see `service_loop_recovers_after_completed_deadlines_pass` in
  [`exchange_production_tests.rs`](../../crates/arxd/src/service/owner_agreement/exchange_production_tests.rs)).
  Slots held by aborted lookups are never freed.
- `arx-lookup` signals readiness with `READY=1`, on the root-owned
  `/run/systemd/notify` only. `arx-lookup.service` is `Type=notify`, and its readiness
  precedes the start of the dependent `arxd.service`.

[#981](https://github.com/Dytschgo/arxcovo/pull/981) implements the role, peer, rotation
and readiness-datagram behavior, dormant at `d2-1` / `0xc1` (its B0 slice). Its [Astra
security review](https://github.com/Dytschgo/arxcovo/pull/981#issuecomment-7694659526)
answered yes to both owner gates for that dormant B0 scope only: Proof 2 is unweakened,
and B0 fits the amended ADR 0101 without a further amendment. It approves no activation,
production adapter or pin. The `Type=notify` unit and ordering changes belong to the D2-2
switch. A ledger filled by aborted records is still exhausted.

**2. D2-3 frozen-commit run budget.** The two planned qualification runs on the frozen
D2-3 commit (one Proof 2 run and one Proof 3 run at `d2-2` / `0x1c1`, including both
shipping boots under one 780 s job deadline) have a **separate allowance**. They do not
count against the shared auto-continue retry cap. That cap stays at **1 of 3 used**,
leaving 2 retries for failures those runs find, under the existing conditions: a cause
proven offline, a fix inside this ADR and an independent cross-family review.

**3. P1/B2 production adapter implementation notes.** Each note was gated on an
independent Codex `gpt-6.3-astra` security review of P1/B2 covering it item by item.
Astra's [R1 review of #985](https://github.com/Dytschgo/arxcovo/pull/985#issuecomment-7696333233)
ran that gate and returned FAIL. The notes below record where each one stands after the
[2026-12-14 security gate resolution](#owner-decision-2026-12-14-pr-985-p1b2-security-gate-resolution).
They are not evidence of an implementation.

**3a. CLI lookups.** Settled by decision 3A. R1 passed the dormant P1 behavior, which
keeps the every-call comparison, and failed a B2 advisory exception without an ADR
change. Decision 3A is that change, later extended to the CLI start preflight by
[start preflight option S1](#owner-decision-2026-12-14-startpreflight-option-s1-and-start-before-enable).

**3b. Restart policy.** `arx-lookup.service` keeps `Restart=no` for v1: a fatal custody
or credential change stops it and it stays stopped (fail closed). This is within this
ADR. R1 found the policy fits but P1 did not verify it on the live unit. PR #985 Fix 1/3
still owes the live `Restart=no` and `NRestarts=0` checks and the lock check
(independent enrollment evidence that the installed account's password is locked).

**3c. Local NSS allowlist.** Production `Qualification` validates `/etc/nsswitch.conf`.
It permits only the local `files` and `systemd` providers, with `[SUCCESS=merge]`
permitted on `group`. It refuses `nscd`, `sssd`, remote and unknown providers. The
allowlist alone does not prove that a provider answered; decision 2A adds that check.

**3d. Lookup service pin.** Settled by decision 1A, which replaces the earlier proposed
pin and its open verification-to-use requirement.

##### Owner decision 2026-12-14 (PR #985 P1/B2 security gate resolution)

**Decision.** Dylan answered the escalation from that R1 review directly on 2026-12-14,
relayed by the babysitter. Dylan chose **1A** (note 3d), **2A** (note 3c) and **3A**
(note 3a) and rejected 1B, 2B and 3B. This records the design only. Nothing here is
implemented or qualified, and host behavior remains **unverified on real hardware**.

**1A. Lookup image and re-exec continuity (note 3d, scoped v1 amendment).**

- Before it sends `READY=1`, `arx-lookup` installs a small cBPF seccomp filter that
  blocks `execve` and `execveat`. Its unit also sets `NoNewPrivileges=yes` and
  `MemoryDenyWriteExecute=yes`.
- On every sample, `arxd` verifies `NoNewPrivs: 1` and `Seccomp: 2` in
  `/proc/<pid>/status` of `arx-lookup`'s `MainPID`. This needs no `CAP_SYS_PTRACE`.
- `arxd` enforces all of the following together:
  - `COMPILED_LOOKUP_SHA256` and the root-owned `release.sha256`;
  - the `arx-lookup.service` unit pin, including `Type=notify`, `Restart=no`,
    `NoNewPrivileges=yes`, `MemoryDenyWriteExecute=yes` and `ProtectSystem=strict`, and
    keeping `ExecStart`, `User=arx-lookup`, zero drop-ins and empty capability sets;
  - live `Restart=no`, `NRestarts=0`, `MainPID`, `InvocationID` and pidfd bracketing;
  - kernel `NoNewPrivs=1` and `Seccomp=2`, the continuity check against re-exec.
- `Seccomp: 2` reports filter mode, not which filter is attached, and systemd's own unit
  hardening can attach one. It corroborates the `execve`/`execveat` block, which rests on
  the pinned image installing it before `READY=1`.
- For v1, the
  [account lookup rules](#owner-decision-2026-12-12-d2-2-account-lookup-option-a) accept
  root-owned filesystem custody for `/usr/local/libexec/arxcovo/arx-lookup` and the
  system glibc and NSS libraries. A root compromise able to replace root-owned
  `/usr/local/libexec/arxcovo` or system `/usr/lib` glibc or NSS libraries is **outside
  v1's threat model**. This is the trust boundary already relied on for PID 1
  (`/usr/lib/systemd/systemd`) and `/usr/local/libexec/arxcovo/arxd`.
- Proof 2's stronger guest and test-harness checks are unchanged.
- **Rejected for v1 (1B):** a pre-start launcher, `fs-verity`, a read-only mount, or
  `CAP_SYS_PTRACE` with `/proc/<pid>/maps` glibc pinning.

**2A. NSS completeness (note 3c, no relaxation).**

- This ADR's completeness and definitive-negative guarantees are unchanged.
- The decision rests on Sentinel's verified `/etc/nsswitch.conf` (`passwd: files
  systemd`, `group: files [SUCCESS=merge] systemd`) and its active `systemd-userdbd`
  with `/run/systemd/userdb/io.systemd.Multiplexer`.
- Whenever `systemd` appears in `/etc/nsswitch.conf`, `arx-lookup` **also** queries that
  multiplexer directly over Varlink on every call, under `#![forbid(unsafe_code)]`.
- It **refuses** on `UNAVAIL`, transport error or disagreement. This removes silent
  userdb fallthrough and keeps negative answers definitive.
- **Rejected (2B):** accepting a silent `userdbd` `UNAVAIL` fallthrough.

**3A. Standalone owner CLI (note 3a, scoped v1 amendment).**

- This amends the
  [Live comparison](#owner-decision-2026-12-12-d2-2-account-lookup-option-a) every-call
  rule for the owner binding write in standalone owner CLI `install` and `configure`,
  with its associated CLI validation (`from_linux_owner_request` and
  `ServiceConfig::parse` in that flow). That flow runs in the interactive owner session
  before `arx-lookup.service` is installed or running. It reads and binds the owner
  account from `/etc/passwd` and `/etc/group` through static musl. No loading of host
  glibc NSS plugins is claimed, and no agreement is claimed for these calls.
- *Extended later on 2026-12-14
  ([start preflight option S1](#owner-decision-2026-12-14-startpreflight-option-s1-and-start-before-enable)):*
  CLI `Operation::StartPreflight`, which runs under `arxd service start`
  (`Action::Start`), is part of this exception too. The
  [PR #986 R1 review](https://github.com/Dytschgo/arxcovo/pull/986#issuecomment-7699196227)
  held that 3A alone did not cover it, so Dylan was asked and extended it explicitly.
- `arxd.service` **always** enforces live `arx-lookup` agreement, at every start and
  revalidation, before it sends `READY=1`, opens any runtime surface or accepts requests.
  That is the authoritative security boundary. A binding written by the CLI, or a passed
  CLI start preflight, does not satisfy it.
- `ExecStopPost` (`arxd service stop-cleanup`) stays lookup-free.
- [Proof 2's](#paired-nss-proof) requirement that both decisions refuse at the comparison
  before effects is unchanged and unweakened. It already grants no installed `configure`
  credit.
- **Rejected for v1 (3B):** having `install` deploy and start `arx-lookup` first, then
  enrolling the CLI or a helper before it writes `AtomicConfig`.

**Gate.** The ADR change that records this decision requires an independent Astra
security review and a Neon spec review. PR #985 Fix 1/3 requires an Astra R2 review
confirming, item by item, that the implementation matches these exact decisions. These
decisions are not a PASS for any code.

##### Owner decision 2026-12-14 (StartPreflight, option S1 and start before enable)

**Decision.** Dylan answered the pre-B2 `Operation::StartPreflight` question directly on
2026-12-14, relayed by the babysitter. Dylan chose start preflight **option S1** with
**`start` before `enable`**, and rejected start preflight option S2. These labels are
unrelated to the [2026-12-11 capability options](#s1-capability-custody-for-the-b1-launch).
This records the design only. Nothing here is implemented or qualified, and host behavior
remains **unverified on real hardware**.

**S1. CLI start preflight (extension of 3A, scoped v1 amendment).**

- Standalone owner CLI `Operation::StartPreflight` (`arxd service start`,
  `Action::Start`, reading the configuration through `ServiceConfig::parse_inventory`)
  **also** reads the owner account from `/etc/passwd` and `/etc/group` through static
  musl. No loading of host glibc NSS plugins and no agreement is claimed for this call.
- The CLI gets no `arx-lookup` peer enrollment. 3B stays rejected.
- The exception follows the CLI flow, not the function. `ServiceConfig::parse_inventory`
  in `arxd.service`, and every other caller outside the two exempt CLI flows, keeps the
  [live comparison](#owner-decision-2026-12-12-d2-2-account-lookup-option-a).
- `arxd.service` (`Type=notify`) **still** enforces live `arx-lookup` agreement on every
  start and revalidation, including the 2A `io.systemd.Multiplexer` Varlink cross-check
  when `systemd` is in `/etc/nsswitch.conf`. It does so before it sends `READY=1`, opens
  any runtime surface or accepts requests, and fails closed otherwise.

**Linux start order: `start`, then `enable`.**

- Linux `Action::Start` (`crates/arxd/src/service/owner_plan.rs`) runs
  `systemctl start arxd.service` **before** `systemctl enable arxd.service`.
- `arxd.service` is `Type=notify`, so a `start` that activates the unit blocks until
  `READY=1`, which requires live agreement. If agreement fails, `start` fails, the plan
  stops and `enable` does not run. This addresses the
  [PR #986 R1](https://github.com/Dytschgo/arxcovo/pull/986#issuecomment-7699196227)
  concern that daemon enforcement did not precede `enable`.
- `start` on an already active unit does not restart it, so that call runs no new
  agreement check; the `enable` after it rests on the unit's earlier `READY=1`.
- A failed `start` does not disable the unit: an earlier enablement stays as it was. A
  failed `enable` after a successful `start` reports the error and leaves the service
  running. The plan adds no rollback.
- This supersedes the Linux `Action::Start` order (`enable`, then `start`) in
  [ADR 0014](0014-unix-owner-lifecycle-corrections.md), including its Linux start
  transition and failure rows and its `enable`-before-`start` test assertion. The macOS
  and Windows `Action::Start` behavior is unchanged.

**B2 test requirement.** PR B2 must add tests for **both** the Linux plan order, `start`
before `enable`, **and** the fail-closed path: when `start` fails, `enable` does not run.

**Unchanged.** `ExecStopPost` (`arxd service stop-cleanup`) stays lookup-free.
[Proof 2's](#paired-nss-proof) requirement that both decisions refuse at the comparison
before effects is completely unchanged. Decisions 1A and 2A, restart note 3b, the
[D2-3 check list](#d2-3-check-list-2026-12-14), the `0x1c1` capability mask and Sentinel
Path A are untouched.

**Gate.** This docs-only amendment requires an independent Astra security review and a
Neon review. It is not a PASS for any code.

##### Owner decision 2026-12-11 (unit ABI, option A)

Version the actual [Linux `ExecStart`](0009-service-lifecycle-and-dedicated-execution.md#linux-systemd-unit-constant-packaginglinuxarxdservice).
The [reserved service router](0018-owner-cli-wiring.md#decisions) in D2-1 accepts
only `service run --unit-abi=d2-1` for service entry. It refuses bare `service run`
and any other unit ABI before creating any worker thread. A match still requires
all live credential checks. Bump the tag with each later unit ABI, including the
D2-2 switch to `0x1c1` (tag `d2-2`,
[2026-12-14](#matched-generation-upgrade-and-release-pins-2026-12-14)), and require the
same exact match.

The legacy and D2-1 standard units both use `0xc1`. The D2-1 binary rejects the
legacy unit's bare command. Conversely, the pre-D2-1 binary at `f57df46b` routes
the tagged command to the owner parser, which exits 2 synchronously before Tokio
(under `crates/arxd/src/` see `main.rs:59–83,165–174` and
`service/owner_cli.rs:176–183,393–412`). An additional fixture against the old argv
parser is added where feasible; the production-entry matrix in the acceptance rows is
unconditional. Both mixed pairs must refuse before
workers on every start, including restart after an interrupted upgrade or rollback.
The manager also owns [ordinary endpoint cleanup](#ordinary-endpoint-lifetime).

##### First ordinary thread and READY

Before the Tokio builder in `service/unix.rs:94–105`, the original manager main TID
verifies the initial single-thread roster, pins its identity and clears effective bit 8
(E8). Verify both words of effective, permitted, inheritable, bounding and ambient.
Use capability ABI v3 `capget` for both E/P/I words, and kernel bounding/ambient
queries for every supported bit. Reject nonzero high words and missing fields.
If this protected activation can never launch B1, clear permitted bit 8 (P8) and
verify permanent closure now. Otherwise the main TID retains P8 for its fixed launch
slot. It never constructs a runtime, runs application callbacks or serves requests.

The main thread starts exactly one ordinary bootstrap thread at a fixed audited entry.
Linux copies its creator's credentials: E8 is clear, and this new TID transiently has
P8 in a launch-eligible activation. Hold admission and READY closed. The first thread
performs only its irreversible self-drop of E8/P8 and full two-word readback, including
NNP=1, B=`0x1c1` ([D2-1: exactly `0xc1`](#owner-decision-2026-12-11-d2-sequencing-option-a)), I=A=0. It acknowledges its pinned TID, activation and result over
a one-use in-process barrier. Confirm the stable two-TID roster and each thread's
status before releasing it. Until that release it cannot clone, call user/application
code, register a listener or notify readiness. On timeout, error or surprise TID, fail
ordinary startup and exit. The stripped thread now constructs Tokio, drives
`run_application` and owns every ordinary, blocking, storage and authority worker and
non-B1 child launch. Their creators have already lost P8. Only the original main TID
handles the fixed B1 launch or close transition. These threads share one trusted
address space; the handoff constrains thread creation and entry points.

##### Activation-bound launch eligibility

The protected main-thread controller owns one B1 launch slot per manager activation.
Bind its state to boot, unit revision, invocation and original main-task pidfd/start.
Only a launch-capable private deployment may be **eligible**. It may wait after READY
for an authorized staged open. A service that cannot launch starts **closed**. A
missing predecessor stage alone does not consume the successor's slot. Serialize the
eager request, staged request, cancellation, stop and permanent closure on this slot.

After the bootstrap barrier, only the eligible main TID may have P8; E8 is clear.
Atomically claim the one launch
and block competing admissions. Once the fixed child has inherited its credentials,
or the launch fails terminally, cancel/stop wins, or launch becomes permanently
unavailable, enter **closing** under the same exclusion. Issue no second launch. On
the original main TID clear P8, read back both words of E/P/I plus B/A and verify the
live roster. **Only then publish closed.** A pending child may finish its independently
checked transition; no parent retry is possible. A failed readback or lost controller
leaves the activation unqualified. A permanently closed slot never reopens on restage.

Publish an activation-bound, monotonically versioned eligibility snapshot from that
controller. Give observers a read-only view (a pinned anonymous status object with
the controller's sole writable mapping) through authenticated role setup, available
to P0/storage before P2 and joined to the same source at launch registration. This
adds no ARXAUTH1 field. For P0, helper/trim, P2, issuer and service B2, bracket the
complete live thread census by the same stable revision and verify main-task identity.
Unknown, in-transition, changed or lost evidence refuses. When eligible, P outside
`0xc1` is allowed only on that original TID, within `0x1c1`. Once closed, P must
be within `0xc1` on **every** TID, including main. In either observable state B is
exactly `0x1c1` ([D2-1: exactly `0xc1`](#owner-decision-2026-12-11-d2-sequencing-option-a)), E is within `0xc1`, I=A=0 and NNP=1. Keep ordinary READY independent
of TEST staging; only the initial ordinary credential barrier gates ordinary startup.

##### B1 lifetime and kernel limit

- After the ordinary bootstrap handoff, B1 is the only child allowed to inherit P8.
  At first root exec the kernel may already make P8 effective before B1 static initialization,
  even though E8 was cleared on the parent. Verify the inherited bound `0x1c1` and
  use effective SETPCAP solely for the approved drops. As the first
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

##### Privileged interval and independent evidence

The trusted interval begins at PID 1’s direct exec of either pinned service command,
including [entry validation](#owner-decision-2026-12-12-d2-2-environment-option-c)
before static initialization and Rust entry. It covers both bootstrap TIDs, the fixed child
before exec, B1’s **first root exec** including initialization, and the final held-fd
exec into the verified zero-set actor. Inspect both final ELF files for the approved
machine and PIE type, absent `PT_INTERP` and `DT_NEEDED`, and no external code lookup during privileged initialization.
Account for linked startup objects, self-relocations, resolvers, constructors and runtime
paths in the enrolled bytes. Use fixed argv and an explicit environment allowlist at
each exec. Validate PID 1's final vector at each service entry. Construct a minimal
environment for B1 and the actor. Exclude loader injection/search variables, inherited tunables and caller-supplied
environment, paths, preloads or executable fds. Pin the ordinary service entry closure
in the protected installed unit/release before PID 1 starts it. Later compare the
stage's launch-closure pin to that installed pin. Ordinary startup does not depend
on a preparation. An external loader or unapproved environment in either launch
image invalidates the profile.

The release must have an independently reviewed, bounded credential-changing path
through those exact images. For each call bind the role and original task, exact
syscall and arguments, order, result, pre/post IDs, groups, securebits and both words
of each capability mask. Permit only the following transitions:

1. Supervisor entry clears E8; the fixed ordinary bootstrap clears E8/P8. The main
   thread may clone that bootstrap once and B1 at most once, then clear P8 as specified
   above. No supervisor branch exercises SETPCAP. Already-closed startup drops P8
   before cloning the ordinary bootstrap.
2. The child inherits the pinned state. Account explicitly for the kernel's UID-0
   effective-set fixup on the first exec. B1 drops CHOWN from B and clears it from
   E/P, verifies the transition bound, and clears I/A. It clears groups, sets the
   four owner GIDs, drops each remaining bounding bit, sets the owner UIDs and clears
   residual E/P/I/A. Specify self-only capability ABI v3 calls with both words read
   back, zero upper word and zero inheritable throughout. Bound/ambient queries, NNP=1
   and idempotent clears may be used. There is no permitted securebits or KEEP_CAPS
   mutation during this interval, inheritable addition, ambient raise, different
   credential target or extra privileged fork. Only the two pinned child execs qualify.
   Preserve normal UID fixups. Check all five sets before and after the final exec.

In the verified supervisor bootstrap install an inherited NNP seccomp rule denying
`PR_SET_SECUREBITS`, enabling `PR_SET_KEEPCAPS` and `PR_CAP_AMBIENT_RAISE`, across
all supported syscall ABIs. Cover B1 from its first instruction and through the final exec.
Keep the ordinary runner's existing KEEP_CAPS clear after its stripped handoff.
Classic seccomp cannot inspect the capset user buffer. Validate that call by audited
immutable code and the independent kernel-argument check below.

Qualify the pinned release independently of its self-report. Audit all reachable
credential-changing call sites, syscall arguments and initialization paths for these fixed
entries, including errors and conditional branches. Reject an unaccounted call path.
In the [deferred Linux qualification](#acceptance) use an observer **outside the guest** in the QEMU system emulator with
the pinned kernel's symbols. Start before PID 1 launches the service. Follow task births
and both child execs, recording the credential arguments actually copied by the kernel
(including both capset words), syscall results, credential commits and exec fixups.
Compare the ordered records per original TID and image against the approved transitions.
Mark trace loss, unknown ABI, unexpected call, unverified branch or extra thread as a
qualification failure. This observer requires no product tracing capability or actor
ptrace. At deployment admit only the qualified image, closure, environment and policy
digests; runtime still independently checks live registrations, closure state and the
final owner profile. A CI build's trace qualifies only its measured artifacts.
[QEMU system-emulation instrumentation](https://www.qemu.org/docs/master/devel/tcg-plugins.html)

In separate negative runs insert a securebits mutation, legacy KEEP_CAPS operation,
transient inheritable addition and ambient raise in the privileged path. The independent
checker must reject the prohibited sequence even if the fixture clears all five sets
before the final exec. Also introduce a `PT_INTERP` or inject an environment key and
require rejection. A final capget snapshot or a launcher-written event log alone cannot
pass this test. [Linux root exec and NNP handling](https://github.com/torvalds/linux/blob/v6.18/security/commoncap.c)
and [Linux securebits semantics](https://man7.org/linux/man-pages/man7/capabilities.7.html)

#### Strict mask predicates

Source lines below refer to the pre-S1 head `577f25b6`. Rust paths are relative to
`crates/arxd/src/`. Apply the mask changes together when implementing S1. Keep exact
equality for bounding sets and keep subset checks where the predicate permits fewer
effective or permitted bits. Never accept either mask indiscriminately at a shared entry.

| Predicate or observation | Required disposition |
| --- | --- |
| Packaged standard service | `packaging/linux/50-arxcovo-standard-rights.conf:3`, `scripts/test-service-artifacts.py:236` and `exec/hierarchy/parse.rs:466–475` must agree on the four names and exact ABI value `0x1c1` [in D2-2](#owner-decision-2026-12-11-d2-sequencing-option-a). The installed check documented at `docs/host-onboarding.md:690,766–767` must verify the new line. |
| Standard-service hardening (R4) | `exec/hierarchy/parse.rs:175–202` requires one exact NNP line and one exact CapBnd line. [In D2-2](#owner-decision-2026-12-11-d2-sequencing-option-a), for the installed service change the latter from `00000000000000c1` to `00000000000001c1`. Setup (`exec/hierarchy/setup.rs:230`), cleanup (`exec/hierarchy/a5.rs:40`) and installed owner readiness (`service/owner_linux/backend.rs:122`) must use this role's expected mask. Preserve the existing strict parser refusals and rights classification. Update service fixtures at `exec/hierarchy/parse.rs:421–475,673–676`, `exec/hierarchy/fake.rs:136,1274`, `service/unix_bridge/tests/a6.rs:42` and hosted checks at `exec/disposable.rs:517–552`. |
| Storage helper authenticating the supervisor | `vm/linux_storage/native/installed/custody/helper/peer.rs:59,102,159–178,261–273` checks each live thread. Exact CapBnd becomes `0x1c1` [in D2-2](#owner-decision-2026-12-11-d2-sequencing-option-a), Inh/Amb remain zero and NNP remains one. Eff stays within `0xc1` on all supervisor threads. Bracket the census with stable activation eligibility. Only an eligible pinned main TID may have Prm within `0x1c1`; closed requires Prm within `0xc1` even on main. All other TIDs require Prm within `0xc1`. Reject any other bit or role. |
| Trim, P0 and installed launch attestation | ADR 0100 Decision 1's full thread census, P2 launch registration, issuer and P3 B2 use the **same** role-specific profiles. P0's supervisor bound becomes `0x1c1` [in D2-2](#owner-decision-2026-12-11-d2-sequencing-option-a); DAC bypass and SYS_ADMIN remain absent. A live transitional B1 is unqualified for trim or workload admission. Step 3e's `StockTrimPolicy` must apply the updated supervisor rule and the all-zero workload rule. `vm/linux_storage/native/provisioning/trim.rs:9–11,28–42` currently accepts revision/workspace-bound exclusion evidence; it has no literal capability mask to replace. |
| Actor, bootstrap, guest and QEMU | Actor `service/linux_test_installed/actor.rs:54–92,376` and bootstrap `vm/linux_bootstrap.rs:90,246–268` keep **CapBnd exactly zero**, as well as Inh/Prm/Eff/Amb zero. For child evidence `vm/linux_test_admission/owner_custody/native/child.rs:376,466–490` and the paused KVM observer `vm/linux_kvm_paused/native/process.rs:264–275,290–319` feed `vm/linux_test_admission/owner_custody.rs:123–130,189`, which still requires five zero masks. The former actor template's empty bound (`packaging/linux/test-private/actors.md:49`) is the final-role expectation under M1. |
| Writer and quota observer | Each final storage role retains NNP and five zero sets, including exact CapBnd zero. The separate storage-role transition ceiling in ADR 0100 remains `0x1c0`. Writer checks at `vm/linux_storage/native/installed/custody/helper/peer.rs:241–258,298–306` retain five zero masks. Frozen `vm/linux_storage/native/owner_authority.rs:537–565` requires Inh/Bnd zero and one claim group; `vm/linux_storage/native/provisioning.rs:354–366` checks the complementary Eff/Prm/Amb zeros. |
| Separate cluster-build broker and its CI roles | Keep broker CapBnd exactly `0xc1` (193) and its existing child bounds. Where hierarchy code is shared, choose the expected profile from the trusted entry for the installed service or the separately launched broker. The broker has no B1 launch. Under `tools/ci/m3-containers/` retain `executor-probe.py:64,227,331`, `delegated-build-probe.py:383,1028`, `bootstrap.c:49,195–203,559,690,899`, `isolation.py:821,856–864,993,1007,1385–1391` and the exact broker fixtures in `fixture.py:30`, `pins.json:55`, `test_executor_probe.py:64` and `test_isolation.py:160–168`. They attest that broker or its isolated roles. |

Fixture and caller inventory at the reviewed head:

- Select the installed R4 profile in the L8 skip guard and setup
  (`exec/hierarchy/linux.rs:747–768`). Reverse the old installed negative at
  `parse.rs:430`; the broker entry at `service/unix_bridge.rs:83` keeps its
  exact three-bit rule even when its transient unit is named `arxd.service`.
  `tools/unix-exec-validation/{driver.py:1896–1897,test_driver.py:745–762}` use package bytes.
- Retain the actor checks in `service/linux_test_installed/tests/actor.rs:12–16,55–59`,
  bootstrap checks in `vm/linux_bootstrap.rs:310–341`, paused KVM checks in
  `vm/linux_kvm_paused/native/process.rs:327–339` and the writer negatives in
  `vm/linux_storage/native/installed/custody/helper/peer.rs:426–442`. Under
  `vm/linux_test_admission/owner_custody/`, `fixtures.rs:90,159`,
  `native/tests.rs:210,455,491` and `native/transfer/tests/fixture.rs:69` stay frozen.
  Exercise new negative cases outside the freeze.
- Ordinary runner `exec/unix.rs:388–421,713–733` clears KEEP_CAPS and ambient and
  checks both words of E/P/I are zero. The installed cluster worker at
  `service/cluster_runtime.rs:1635–1654` inherits B=`0x1c1` (from D2-2; `0xc1` in D2-1) from a stripped ordinary
  context. The separate build broker's child inherits B=`0xc1`. Neither receives usable
  P8. Hosted PKI custody `cluster/pki/custody/hosted_probe.rs:92–116` checks E/P/I/A
  zero and asserts no exact bound.
- ADRs 0048 and 0052 retain the separate broker contract. In the M3 fixture inventory
  above include `executor-probe.py:397,591`, `delegated-build-probe.py:383–384,1028–1029`,
  `bootstrap.c:164–184,195–205,228–234,499,761,808,812,895–899` and
  `test_isolation.py:40`. Their nested roles, context-specific bounds and readbacks
  do not qualify a TEST actor.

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

The following table is the complete D2 exception, pinned before any code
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

### Step 3e quota view exception (2026-12-12)

The owner approved exactly three changes in
`crates/arxd/src/vm/linux_storage/native/provisioning.rs` for
[ADR 0100](0100-linux-test-v1-composition-and-userspace-producers.md) Decision 1.
The writer and its enrolled read-only quota view may appear together. Both still
require their own pinned mount identities. Refuse additional or unqualified views.

Use the same frozen base as D2. The approved bytes are the difference between
base blob `206961108b46af81e1d81c41bc8b7d8d6016c62b` and
blob `d4b1fbe3163a373fb388fed5764d7b8dd55dcec7` in prepared commit
`0bc7fd9cdef70bdddd441accc790bdab60fa9037`. All line numbers refer to the base.

| Base lines | Exact change |
| --- | --- |
| 34 | Make the `mounts` module visible to its parent with `pub(super)`. |
| 82–91 | Read mount information once. Pass the trim policy’s pinned quota view to the workspace check when present. Pass `None` to the golden image check. |
| Before 383 | Extract the bounded `/proc/thread-self/mountinfo` read into `pub(super) fn mountinfo()`. Keep the procfs check and 1 MiB limit. |

The independently reviewed amendment must merge and the existing Step 3e gates
must permit integration before applying these changes. Verify the resulting file
against the approved blob. Keep the credential checks at base lines 354–366 and
every other byte outside these changes identical. The separate
`systemd/inspection.rs:392` grant retains its own scope, timing and attempt limit.

### Stop rule for both exceptions

No further widening. Every other frozen line stays byte-identical, including
`native/installed.rs:239–269`, the enrollment reader, runtime walk, child/endpoint/transfer
code, tests, the rest of `native.rs` and `**/owner_custody/native/**`, and
all of `crates/arxd/src/vm/linux_storage/native/owner_authority.rs`. Only the three
Step 3e changes above are allowed in its sibling `provisioning.rs`. Keep the
authority-fence probes, masked caller census and allowed constructors strict. Keep the
test-only constructor unreachable in production. Put supporting implementation outside the
freeze. If a listed check needs another frozen line, a wire change, wider privilege or
any launch change beyond B1 and M1, stop and return the dependency to the owner.

### Pre-freeze `owner_custody` `O_PATH` exception (PR #1032, 2026-12-16)

The babysitter approved one narrow fix to a frozen file before the Step 5 freeze, merged as
[#1032](https://github.com/Dytschgo/arxcovo/pull/1032) (`0be100a42`). D2-2's
[`actor_leaf.rs`](../../crates/arxd/src/service/launch/actor_leaf.rs) leaves the root-owned
`actor` cgroup directory `0711`, so the unprivileged actor may search it but not read it.

- **Change.** In
  [`native/installed.rs`](../../crates/arxd/src/vm/linux_test_admission/owner_custody/native/installed.rs),
  `ProcChildProducers::leaf` (the call at line 235) now walks with a new helper,
  `open_path_dir`: `openat2` with `O_PATH | O_DIRECTORY | O_CLOEXEC`, without `O_NONBLOCK`
  (which `openat2` rejects with `O_PATH`), keeping `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`.
  The `fstat` identity check is unchanged.
- **Scope.** That one call and the helper. Lines 239 to 269, named by the stop rule above,
  are unchanged.
- **Test.** A regression test walks through a search-only (`0o111`) `actor` directory and
  refuses a relative symlink and parent traversal. It ran non-root in Ubuntu CI. A tempdir
  mirror stands in for the cgroup tree, so live cgroup2 and Sentinel behavior are
  **unverified on real hardware**.

This is not a standing exception. Any further frozen change needs a new approval.

**Status, noted 2026-12-24.** #1032 changed **two** frozen files, not one:

| File | Base lines | Change |
| --- | --- | --- |
| `native/installed.rs` | 208 (now 235) | The `leaf` walk calls `open_path_dir`. |
| `native/installed.rs` | After 294 | Adds the helper `open_path_dir`. |
| `native/installed/tests.rs` | After 232 | Adds the regression test, 58 lines. |

The scope text above does not name the test file. The babysitter's approval is also not the
owner's: the stop rule sends frozen changes to the owner.

**Owner confirmation, 2026-12-24, after the fact.** Dylan accepted the #1032 change to
`native/installed.rs` and to its test file. The change had been merged since 2026-12-16 and
was already in the frozen build. The confirmation covers the three changes in the table above
and nothing else.

### `provisioning.rs` change (PR #1047, 2026-12-17): confirmed by the owner after the fact

[#1047](https://github.com/Dytschgo/arxcovo/pull/1047) (`803513456`) changed frozen
`crates/arxd/src/vm/linux_storage/native/provisioning.rs` from the approved Step 3e blob
`d4b1fbe3163a373fb388fed5764d7b8dd55dcec7` to
`48b836429e261f6eb85895bd5b8088cbc60ed434`. No exception above covers it, and it was merged
without one. The gap was found on 2026-12-24. The file has not changed since, up to
`0f888f5c9`, and the Round 6 frozen commit `e7e042f1f` contains it.

**Approval status.** On 2026-12-17 the owner approved fix `R2-02A`, which this PR
implements. Neither the option text nor the relayed decision said that the file is frozen,
so that approval was not a freeze exception. **On 2026-12-24 Dylan confirmed this change after
the fact.** It was already merged and in the frozen build by then. The confirmation covers the
four changes in the table below and the different source of the mount table described under the
limits. It covers nothing else.

Line numbers refer to base blob `206961108b46af81e1d81c41bc8b7d8d6016c62b`.

| Base lines | Change made by #1047 |
| --- | --- |
| 82–87 | The mount table comes from the trim policy's pinned source, which reads P0's mount namespace, not from `/proc/thread-self/mountinfo`. A missing trim policy refuses. |
| 109–113 | The trim observation uses the same required policy. |
| Before 383 | The `mountinfo()` helper that Step 3e added is removed. |
| After 390 | The bounded read inside `kernel_bytes` becomes the separate function `bounded_bytes`. |

The Step 3e changes at base line 34 (`pub(super) mod mounts`) and after base line 91 (`None`
for the golden image check) are still as approved.

**Limits set for `R2-02A`.** #1047 adds no grant, socket, privilege, wire message or
descriptor, and changes no file under `packaging/`. One point differs from the approved
option text, which had the P0 manager supply its mount table over the existing P0 channel.
Here that channel provides only P0's authenticated process ID. `arxd` and the quota
observer then read `/proc/<P0 PID>/mountinfo` from the kernel, through a directory
descriptor opened between two liveness checks of that process. This adds no new rights. The
owner's confirmation of 2026-12-24 covers this point too. The installed path is
**unverified on real hardware**.

### Read-only `MeasureSeed` on the writer link — B08-B (2026-12-17)

The babysitter approved B08-B on 2026-12-17 under standing pre-approval. It fixes Step 5
finding B08: the export path in
[`export.rs`](../../crates/arxd/src/vm/linux_installed/journal/records/installed/export.rs)
opened `prepare-<gen>/cidata.iso` as `arxd`. That slot is the owner's `2700` directory, and
`arxd` holds no `CAP_DAC_*`, so the open fails.

- **One request, no new authority.** `MeasureSeed` is one read-only effect on the existing
  authenticated `StorageWriterGrant` writer link. It adds no socket, grant, credential or
  descriptor passing. `arxd`'s capabilities are unchanged: effective within `0xc1`, bound
  `0x1c1`, and no `CAP_DAC_OVERRIDE` or `CAP_DAC_READ_SEARCH`.
- **Identifiers only.** `arxd` sends the recorded prepare generation and seed identity
  (`st_dev`, `st_ino` and size), never a path. The custody thread checks them read-only
  against the committed clone, the current unreleased boot and the recorded preparation
  members.
- **The writer resolves the seed.** The writer accepts only the generation of its own pinned
  allocation. It opens `prepare-<gen>/cidata.iso` beneath its held anchor using `openat2`
  with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` and
  `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV`. It requires a regular file
  with the recorded `st_dev`/`st_ino`, `st_nlink == 1`, mode `0400`, the recorded size and
  the recorded checkpoint. Any mismatch or unexpected error refuses.
- **Reply.** Only the 32-byte `FS_IOC_MEASURE_VERITY` digest. A reply that carries a
  descriptor or a zero digest refuses. Neither side writes a database row, and the writer
  measures no other file.

Real fs-verity, the installed writer and the Sentinel path remain
**unverified on real hardware**.

## Prior decisions

Ranges use the same base as the unfreeze list.

| ADR and base lines | Effect of this amendment |
| --- | --- |
| ADRs 0009 (263–275), 0020 (534–542) and 0080 (installed parent, 3–5, 31–46) | Apply the S1 installed standard mask. Keep the separate broker and child profiles in the strict mask inventory. |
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

**Owner decision 2026-12-11 (option C).** The larger runner below is not provisioned or
approved. No workflow may use or require a paid or larger runner, and no required check may
depend on one. Every acceptance row that needs the hosted Arch guest described below is
**unverified — deferred to Linux hardware qualification (owner 2026-12-11, option C)**.
Those rows run later in the same pinned guest configuration and two-build matrix on the
Sentinel Linux host, alongside the real-KVM rows. They are not acceptance evidence before then. A paid runner (option A) and
a manual run on the owner's Windows PC (option B) were not approved. The ordinary Linux
tests still execute in the stock GitHub-hosted `rust (ubuntu-latest)` CI job (runner `ubuntu-24.04`) before review.

**Hosted boundary before Step 3e.** *Superseded for the execution host by the owner's
option C above.* The rows below no longer run on a GitHub-hosted larger runner, and its
provisioning is no longer a dependency. The guest, build and capacity requirements below
stay binding for the deferred Linux hardware qualification on Sentinel. The originally
specified host was a GitHub-hosted Ubuntu 24.04 x64 larger runner (16 vCPU / 64 GB) with
QEMU system emulation; stock `ubuntu-24.04` was too small for the guest as then sized. Pin
the Arch guest to **4 vCPU and 8 GiB RAM** (`-smp 4 -m 8G`) and Linux 6.18
([Option 2-A, 2026-12-16](#sentinel-guest-sizing--option-2-a-2026-12-16)).
*Amended 2026-12-17:* the shipping-trace run is the exception at **1 vCPU and 4 GiB**
(`-smp 1 -m 4G`,
[Decision B03 → 3A and M2](#sentinel-test-vm-capacity--option-e11-a-2026-12-16)). The other
qualification rows keep 4 vCPU, because they assert at least 2 CPUs after halving.
*Amended 2026-12-14:* the earlier pin named systemd v258
as PID 1, which matches no row of the closed
[two-profile systemd table](#two-profile-systemd-table-2026-12-14). The guest's own PID 1
must match row 2 exactly: Arch `systemd 262.1-1` (with its matching `systemd-libs`) reporting Manager
`Version` `262.1-1-arch`, Arch `filesystem 2025.10.12-1` with its audited `10-arch`
generator (SHA-256 `ed0cb4f1db4021f8c3b5ce78fdf91d2c0624708f58f36c9cf867f4d93c3bc6da`)
as the sole system environment generator, `LANG=en_US.UTF-8` from `/etc/locale.conf`,
and Manager `Environment` exactly as row 2. The Sentinel host's own manager cannot
qualify a different guest PID 1. Row 1 (`259.5-0ubuntu3`) stays the separate Ubuntu
Proof 3 guest. The table stays closed: no third row and no mixing. If the guest cannot
match row 2 exactly, this qualification is blocked and escalates under the 2026-12-14
**Sequencing** rule. Set the staged fixture demand
to 2 vCPU, 2 GiB guest RAM and 1 GiB overhead. In the Arch guest record actual
`available_parallelism` and `MemAvailable`; assert the real deployment check sees
at least 2 CPUs after halving and at least 3 GiB after subtracting 16 GiB. Fail on
lower effective capacity. Do not stub or override `native/deployment.rs:138–168`.
*Open since 2026-12-16:* the 8 GiB guest cannot meet the RAM half of this requirement
([unresolved capacity assertion](#sentinel-guest-sizing--option-2-a-2026-12-16)).
[E11-A](#sentinel-test-vm-capacity--option-e11-a-2026-12-16) keeps the reserve and does not
close this item.
[GitHub larger-runner specifications](https://docs.github.com/en/actions/reference/runners/larger-runners)

Run the generated M1 service profile, cgroup v2, real UIDs and shared-GID negative
fixture in that guest. Qualify ACLs, the absent listener descriptor store
([v1](#no-listener-descriptor-store-in-v1-2026-12-14)), socket pidfds, manager lookups,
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
  A launcher with test-only privilege cannot qualify the installed journey. Complete
  this generated-unit P1/P2/P3 and issuer-ready test independently of the fixture cases.

#### Pre-Step-3e continuity and local writes

1. **One child, two held execs.** In the CI-only build the enrolled actor performs one
   bounded spawn in its real delegated cgroup using `CLONE_INTO_CGROUP | CLONE_PIDFD`.
   Retain the original child pidfd across both execs. Use the KVM-free bootstrap and
   fd-inventory ELF from `vm/linux_bootstrap/tests/hosted.rs:48–74,164–191,331–400`
   and the held-image boundary in `vm/linux_bootstrap.rs:157–195`. Reuse the ELF and
   fd checks; replace the hosted unit test's pidfd-only spawn with the real delegated
   birth. Pin both fixture images in the CI manifest. Bind the one-use bootstrap socket,
   cookie, setup/ready/GO and actual kernel senders to the original parent and child.
   Bound each exchange and reap by the original pidfd. Verify final image and fd inventory:
   no authority or registration fd in the child. Check the parent's original exec monitor
   remains live and obtain a fresh successful actor scope/grant and service B2 observation
   after child exec. Repeat with wrong sender and lost monitor; require refusal.
2. **Queued replies.** Use a bounded, challenge-correct service responder and actor-side
   protocol fixture on real sockets for verbs 1 and 2. Run the same credential-aware
   exchange and use-time validator as production under A, with original generation and
   earliest cutoff. The non-frozen transport helper used by `ServiceAuthority::exchange`
   can be exercised directly. A fixture child reply is protocol evidence only. The
   installed child producer requires a real KVM VM fd **before** requesting that binding
   (`native/installed.rs:239–269`). Never bypass it or mint an installed child proof.
3. **Actual local writes.** Seed the CI-only attempt/intent in the real disposable
   journal using the `Rig`, `ready` and resume-intent fixture in
   `vm/linux_test_admission/native/gates/tests.rs`. Supply its fixed pre-observed child
   and endpoint inputs in this component test only. Use the real GO socket/counting
   receiver, leased endpoint pair and `MonitorSlot` with the scripted QMP `stand_in`.
   Carry the tested reply's operation context, actual generation lock and cutoff into
   `release_gate_inner`, `effect_guard`, GO send and QMP write/flush callbacks. Pause
   after durable intent and the affirmative reply, before the first local write. Count
   received bytes as well as complete GO/`cont` commands. Verify zero bytes when
   revocation or expiry wins, at most one positive command, and uncertain/spent on
   possible delivery, including supervisor loss and revocation between polls. A mocked
   guard cannot pass. These fixtures neither produce installed paused/KVM evidence nor
   replace the generated P1/P2/P3 journey. Compile them out of shipping builds.

**Production child acceptance.** Keep the shipping P0 refusal and the installed
child-verb refusal while their real producers are missing. Separately run the full
generated-unit journey with shipping P0/P1, owner-context /dev/kvm reporting API 12,
the journal-backed per-attempt child binding, actual QEMU paused/KVM evidence, GO
and QMP `cont`. Require real KVM access on a qualified Linux host or verified nested
KVM exposed to the guest. Software emulation and a scripted endpoint cannot meet this
case. Record it pending until both dependencies exist. Installed behavior remains
**unverified on real hardware**.

| Case | Required result |
| --- | --- |
| D2-2 entry proof | Exercise valid and invalid vectors, including both sides of each presence condition, at both direct commands and B1, and verify the reused actor image enforces its minimal policy. Inject an unknown key, duplicate, forbidden tunable, over-limit value, stale valid ID, wrong endpoint, swapped fd roles, capacity/count confusion, wrong exit class/status, incorrect result, missing or spurious fields and unavailable evidence. Require immediate failure before any other work, including cleanup or registration. Reject fixtures with initialization before validation. Cover both rows of the [two-profile systemd table](#two-profile-systemd-table-2026-12-14): a `Version` outside the table and any cross-row `PATH`, `LANG` or Manager `Environment` mix refuse. *D2-3 item 4 ([2026-12-14](#d2-3-check-list-2026-12-14)).* |
| D2-2 lifecycle qualification | In the deferred pinned guest verify actual vectors against independent manager and kernel records on cold start without a stage, failed start and post-stop, normal stop, crash and automatic restart. Reload between start and cleanup and before the next start. Inject an unlisted global default between spawns and require fresh refusal on each affected entry. Interrupt upgrade and rollback with old cleanup pending. Require old-generation cleanup or a blocked transition. *Outside D2-3; stays in the deferred Sentinel hardware qualification ([2026-12-14](#d2-3-check-list-2026-12-14)).* |
| Ordinary bootstrap | For eager startup and lazy open, pause the first ordinary TID before its drop/readback. Require no Tokio runtime, worker clone, callback, input or READY. Resume and verify the first serving and later worker profiles and the eligible main TID. Timeout or a bootstrap retaining P8 fails startup. |
| Launch eligibility | Test never-eligible startup, eligible staged wait, claim racing close, terminal spawn failure and successful birth. After closure, a correct main TID with B=0x1c1, E within 0xc1 and only P8 in excess must refuse at the role observers. With P8 removed on every TID and the same B, require success. Refuse changed revisions and a second launch. |
| Credential history | Trace the legitimate sequence from service exec, both bootstrap TIDs and the first root B1 exec and static initialization through the final actor. Reject forbidden calls or arguments even when the final masks match. Qualify the exact measured image/environment. An incomplete independent trace fails. |
| Shipping credential history before deployment | Once real shipping P0/P1 producers exist, boot the exact shipping service and launch artifacts through PID 1 with those producers. Apply the same closure audit and independent outside-guest kernel trace above, from before service exec through both child execs, final actor registration and P3. Require the ordered kernel-copied arguments, results, credential commits and exec fixups to match the approved transitions. Bind the passing record to the exact image, closure, environment and policy digests. Deployment must refuse without that matching shipping record. Present the CI-only storage fixture artifact’s passing record for the shipping bytes and require refusal. This qualification may stop at P3 before KVM. Installed guest acceptance is a separate run. *Moved out of D2-3 to the Step 5 / TEST-open gate ([2026-12-14](#d2-3-check-list-2026-12-14)). Kept, not weakened or deferred: verifier in Step 5, Sentinel trace in Step 6 ([Option 2, 2026-12-16](#step-5-shipping-credential-history-gate-option-2-2026-12-16)).* |
| M1 stage and role ID | Drive the strict five-file reader through P0/P1, P2 registration and P3 with version 3 and the exact leaf. Refuse a retired actor-unit field, wrong or nested leaf, mixed versions, sibling task, or the inherited manager invocation offered as the actor role ID. |
| Cold start and successor preparation | Start the generated unit from an empty runtime. READY precedes the selection check. Exercise the eager enabled check and its inactive-preimage refusal. With a valid inactive stage, use authenticated lazy open and require P1, B1, three lanes, issuer-ready and P3. Crash the predecessor at the no-name crash point (after READY, selection inactive, neither private name bound) and restart with predecessor stage only. Ordinary READY succeeds, old grants refuse and TEST stays closed. With verified predecessor exit, restage for the successor and repeat the positive journey with a distinct child. Repeat with predecessor exit evidence unavailable: ordinary READY is up and TEST stays closed, even after restaging. Repeat with a current-invocation spent nonce and a mismatched digest at ACK. Both refuse. *In v1 the successor journey applies only when the crash left neither private name behind. A crash after P3 leaves `actor.sock` (and `facts.sock` too if it was bound) and cannot yield it; a crash before `launch.sock` is retired after record 9 leaves that name (and `actor.sock` if already bound) and cannot yield it either. In both, TEST stays closed until `/run` clears on reboot ([2026-12-14](#no-listener-descriptor-store-in-v1-2026-12-14), [Option B03-1, 2026-12-16](#early-retirement-of-launchsock-after-record-9--option-b03-1-2026-12-16)).* |
| Actor readiness | Pause the actor after control `Enrolled` and independently make its anchored named read or grant comparison refuse. Even if service B2 has passed, no TEST publication, dispatch or guest effect. Test stale, duplicate and wrong-sender issuer-ready acknowledgments and the bounded timeout. |
| Listener ownership on stop and restart | *Amended 2026-12-14 ([no listener store in v1](#no-listener-descriptor-store-in-v1-2026-12-14)); the earlier case recovered from both verified PID 1 pin sets. Amended 2026-12-16 ([Option B03-1](#early-retirement-of-launchsock-after-record-9--option-b03-1-2026-12-16)): `launch.sock` is retired after record 9. Amended 2026-12-16 again ([#1030](https://github.com/Dytschgo/arxcovo/pull/1030)): [`facts.sock`](0103-installed-guest-observation-publisher-and-handoff.md#endpoint) is bound after P3.* Verify `FileDescriptorStoreMax=0` and the inherited set `{0, 1, 2}`. Complete a clean stop/start with every active private listener name removed (`launch.sock` after record 9; `actor.sock` and the bound `facts.sock` export on clean stop) and parent syncs complete, and record the `facts.sock` removal in the clean-stop evidence. Crash after P3 but before the `facts.sock` bind, which leaves only `actor.sock`. Separately, crash after that bind, which leaves both `actor.sock` and `facts.sock`. On each restart require ordinary READY, TEST closed and every surviving leaf unchanged (same device and inode) until `/run` clears on reboot; neither case yields the positive restart. Crash between the `launch.sock` bind and its retirement after record 9. On restart require ordinary READY, TEST closed and each surviving leaf (`launch.sock`, and `actor.sock` if already bound) unchanged (same device and inode) until `/run` clears on reboot. For each private name in turn, send SIGKILL with the ordinary socket bound and the private leaf disputed (foreign same-shape inode, a name left by an uncleaned stop or a crash between bind and cleanup). On the same restart require ordinary READY, TEST closed and the disputed leaf unchanged (same device and inode). Test an old B1 manifest against the successor. |
| B1 launcher and final entry | At the real M1 boundary verify the service bound `0x1c1`, the child's transition to `0x1c0` and then five zero sets before and after fd-exec. Refuse missing SETPCAP, an extra bit or failed drop. Reject wrong/replaced/writable ELF, an external loader dependency, bad groups/IDs, failed fd-exec and missing or wrong-task post-exec registration. *The hosted-runnable refusals are D2-3 item 5 ([2026-12-14](#d2-3-check-list-2026-12-14)).* |
| S1 capability predicates | Check stable rosters at startup, staged open, trim, enrollment and restart. Require exactly `0xc1` for the installed service in D2-1 and exactly `0x1c1` in D2-2. Exercise production entry with matched and crossed binary/unit pairs for legacy ↔ D2-1 (same mask, different unit ABI) and D2-1 ↔ D2-2. Test upgrade and rollback, including restart after interruption in each direction. Require runtime entry for valid matches and refusal before any worker starts for a mixed pair or wrong bound. Refuse any superset of the release mask, bit 8 effective on a serving thread, or permitted on a request worker. Exercise a request worker's inability to enable the bit. Refuse even an otherwise empty actor, guest or storage-role profile with only bit 8 in CapBnd. Verify the separate build broker still accepts its exact old mask and rejects the D2-2 service mask. Follow the [2026-12-14 upgrade sequence](#matched-generation-upgrade-and-release-pins-2026-12-14). Required negative case: unload and reload the unit, or run `reset-failed`, so that it reports a superficially good `ActiveState=inactive` and `Result=success` pair with the activation-bound post-stop completion evidence missing. Upgrade and rollback must both refuse before uninstall or file replacement. *D2-3 item 4 ([2026-12-14](#d2-3-check-list-2026-12-14)).* |
| Four-namespace comparison | Compare the supervisor and B1 child before drop and assert **four actual equal pairs**, distinct pinned cgroups, one manager unit/invocation and distinct registered role IDs. Test different mount objects with identical paths, substitute each namespace handle and try a sibling in the right leaf. Each refuses. |
| Queued authority reply | For each of grant and child, hold the actual receiver after the sender queues a challenge-correct reply (use the protocol fixture above for verb 2 until its installed producer exists). Revoke the generation with both peers live, then resume. Repeat with only the absolute cutoff expired, including a reply delivered in fragments. Require refusal at receive and no scope, child proof, paused state or committed effect from that reply. Also revoke after receipt but before grant return and require refusal. Include mutex wait in the cutoff and reject a wrong sender on a later fragment in both directions. |
| Production child acceptance — revocation | Run two cuts through `InstalledIssuer::child` on the real-KVM production path above once its journal-backed child producer exists. First, revoke during `OwnerChildProof::observe` after its last successful binding exchange. Let observation finish successfully and require the issuer’s original guard to reject the completed provisional proof before return. In a separate run let the issuer return the real proof, then revoke before the consuming decision. Require the consumer to reject the original operation binding before publishing paused state. Neither run may authorize a guest effect. A transport-only refusal or a pre-observed child cannot establish that the guard survives observation. |
| Revocation at the local effect | Pause after remote journal intent/affirmative reply and before the first GO send or QMP write. Complete revocation, resume and assert zero bytes and no new paused state. Let a later endpoint sample succeed after the original child cutoff. Both writes must still refuse. Interrupt between QMP polls, kill the supervisor before admission and during an admitted poll, and lose the commit acknowledgment. Verify confirmed, refused and uncertain/spent outcomes and no replay. |
| Exec and namespace continuity | In both roles test denied setns, unshare and namespace-changing thread creation through clone and clone3 (including a user namespace); check actual namespace pairs before and after. Verify a separate process cannot use the role's registration. Separately exec the same and different image from the original and a secondary thread. Deny perf in a negative case and require closure. Positively exercise the enrolled actor forking its legitimate child, the child's permitted held fixture exec (production QEMU is a separate case), and a fresh successful actor witness afterward. Verify the child receives no authority socket or registration handle. |
| Enrollment access | Under `0077`, verify all five ACL entries by fd and stat `0440`. U reads and cannot write or replace. A different UID with the same primary GID cannot read. Same UID, wrong process may read but cannot enroll, get a grant or use the ledger. |
| ACL shape and publication failure | Refuse bare `0440`, `0400`, wrong/missing named UID, extra named reader or group (even masked), nonempty group/other, wrong mask, owner or group. Exercise unsupported ACLs, readback failure and failed file/parent sync. Verify no usable session. |
| Record substitution | Refuse symlink, extra link, wrong size, mount, changed bytes and replacement by a new inode with identical bytes. Keep the old fd open across rename. The actor's continuing named check and B2 must each detect stale identity. |
| Socket permissions | Verify exact directory and pathname ACLs. U can connect but cannot list, create, unlink, rename or replace in the listener directory. Deny shared-GID foreign UID and reject extra/default ACLs. Stage a bootstrap handoff and resolve QMP only in the owner-private runtime. Refuse a foreign stale leaf without removing it. |
| Process and unit substitution, both directions | Refuse a sibling with the same UID and even the same ELF/unit membership, a forged invocation, wrong image, namespace or thread profile, a swapped lane, a transferred endpoint, PID reuse and a dead original peer. Re-exec to a different image and to the same inode, including from a secondary thread. The old session must refuse even with a live pidfd. Reject a replaced unit/drop-in or manager incarnation between pin and use. |
| Interrupted authentication and fences | Kill a peer between enrollment and P3, withdraw a live grant and lose the evidence producer. No ledger, qualify, create or guest birth may proceed. Refuse wrong principal/installation or missing/mismatched P1 epoch. Run the strict compiler probes, masked caller census and frozen-source diff. Require independent product/code and separate security reviews for B2. |

Installed stock-Arch cold start, restart, namespace layout, peer attestation and the full
Linux TEST/Sentinel journey are **unverified on real hardware**. Only the owner can qualify
the installed route through the existing Path A procedure.

## Addendum: root-only Path A recovery signing and stage withdrawal — R2-07A/R2-08A (2026-12-17)

Dylan approved option A for both on 2026-12-17. Both are narrow `arxd service` verbs that
take no arguments, run only as Path A cards and are claimed by `linux_test_private_entry`
before ordinary dispatch. Code:
[`install/recovery.rs`](../../crates/arxd/src/service/native/linux_test_selection/stage/install/recovery.rs).

- **Seed custody.** The daemon (`arxd service run`) never opens the recovery seed and gains
  no privilege, socket or RPC. Only these root CLI processes and the stage installer read it.
  Every verb refuses unless real and effective uid and gid are all 0 (the installer's
  `require_owner`). The signers check this again immediately before the seed open.
- **R2-07A `sign-activation` / `sign-revocation`.** Stdin holds one payload object of at
  most 16 KiB including at most one trailing newline; reading stops at the first byte past the
  limit, which refuses. The daemon's own envelope decoder
  validates it first, and its purpose must match the verb. Only then is the seed opened.
  The open is the installer's anchored `Dir::key`: a held, verified `/etc/arxcovo`;
  `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`; a regular file with `st_nlink == 1`,
  root:root, mode exactly `0400` with no ACL; exactly 32 nonzero bytes, unchanged after
  the read. The signer signs `Purpose::signing_bytes` with Ed25519. It then verifies the
  result through `SignedRecord::verify` at the host's live UTC and `CLOCK_MONOTONIC` and
  refuses an expired record. Stdout is only the 128-digit lowercase hex signature. The seed
  buffer is `Zeroizing`, but `ring` 0.17.14's `Ed25519KeyPair` gives no wipe-on-drop guarantee
  for the expanded key pair, as in the stage installer.
- **R2-08A `withdraw-stage`.** The verb takes the installer's lock on `linux-test-input` and
  the exclusive config lock. It then runs the ADR 0104 stopped-state check
  (`Manager::stopped`). `arxd.service`, `arxcovo-p0-manager.service` and
  `arxcovo-writer-manager.service` must each be loaded, `inactive`/`dead`,
  `Result=success`, with no PID, no job and an empty cgroup. Any other state refuses before
  any change. Removal reuses the installer's `Dir::withdraw`, which now returns the bytes it
  unlinked. Only `linux-test-preparation.json` is removed. The other four records, the seed
  and all retained custody, VM and owner data stay.
- **Audit receipt.** One JSON line on stdout: `operation`, `status` (`withdrawn` or
  `absent`), `file`, `length`, `sha256`, `transaction_id`, `host_boot_id` and `utc_ms`.
  It holds no seed, nonce or path beyond the fixed file name.
- **Errors.** Exit 2 is usage; exit 6 writes
  `arxd: service <verb>: refused: <owner-required|input|seed|record|manager|stage>`
  to stderr; exit 8 means stdout could not be written. No output, error or log carries
  seed bytes.

Hosted tests cover these refusals and outputs on tmpfs with injected identity, clocks and
systemd observations. Live root custody, systemd and Sentinel paths are
**unverified on real hardware**.

**R3-05A `sign-readback` (2026-12-17).** `arxd service sign-readback` is the third signer
under the same root-only Path A contract: no arguments, root before input and again before
the seed, the same 16 KiB raw stdin rule and anchored `Dir::key` open, the same exit codes and
refusal tokens, and only the 128-digit hex signature on stdout. Its stdin is one readback
payload (`purpose` `readback`, `version` 1, a nonzero 32-byte hex `challenge`, nonzero
`expires_utc_ms` and `expires_monotonic_ms`), validated by the daemon's own
`ReadbackRequest` decoder before the seed opens. It signs under the separate
`arxcovo/linux-test/recovery-readback/v1\0` domain and self-checks through
`ReadbackRequest::verify` at live clocks, so an expired request or a window over 60 s
refuses `record`. The owner sends the result as an ordinary `linux-test readback`
request. The service answers read-only, once per challenge, and echoes the challenge. The
reply's `lh02_receipt_id` and `lh03_receipt_id` are the receipt ids `sign-activation`
binds, and a later readback reports the `activation_digest` that `sign-revocation`
binds. The daemon still never touches the seed. No socket, RPC, grant or privilege is
added.

## Addendum: shipping trace evidence, ACL writes, worker births and markers — X01/X09/X10A/X11A (2026-12-17)

Dylan approved option A for each on 2026-12-17. These decisions amend the observer of the
[Option 2 shipping gate](#step-5-shipping-credential-history-gate-option-2-2026-12-16)
([`tools/shipping_trace`](../../tools/shipping_trace/README.md)) and add four inert
markers to `arxd`. They grant no daemon privilege, socket, grant or `unsafe` code.

- **X01: ACL writes.** `setxattr` (188) and `fsetxattr` (190) write the POSIX access ACL of
  the actor listener (`ListenerCustody::bind`) and of the P2 enrollment record
  (`ListenerCustody::publish`). The observer accepts them only from the first ordinary
  thread or an ordinary worker, only after the `handoff` marker, only at a reviewed
  `sites.ordinary` or `sites.worker` offset and only with unchanged credentials through
  the return. They refuse from main, the B1 child, B1 and the actor. `membarrier` (324)
  stays unapproved. It is added only if the pinned release disassembly shows musl reaches
  it, and that needs separate review.
- **X09: evidence before publication.** The ordered kernel observations are retained for
  [independent review](#acceptance). A passing run keeps a bounded, sanitized, ordered
  history of every tracked task from the service exec through P3: sequence number, TID,
  role, syscall number, reviewed site offset, integer arguments, kernel-copied capability
  words, committed credentials, clone arguments, filter digest, births, returns, worker
  exits and markers. It keeps no pointer, path or buffer byte. Exceeding the event or line
  bound refuses the run; no event is dropped. The run writes only an owner-private
  (`0600`) bundle that binds the approved manifest SHA-256, the pins, the event count and
  digest, and the record it computed. A separate `--publish` step publishes
  `shipping-credential-history.v1`. It requires an independent reviewer's approval of the
  exact bundle bytes, pinned by an independently supplied SHA-256. It checks
  completeness (contiguous sequence numbers and the `handoff`, `closed`, `registered`,
  `p3` order) and provenance. Publication never replays or imports events, so the
  prohibition on replay inputs stands.
- **X10A: worker births.** The exact ordered worker list is replaced by `worker_births`
  `min`/`max`. Tokio's blocking pool and the per-resolve owner check make the sequence
  unknowable before the run. Each birth still needs the ordinary thread or a worker after
  the handoff, `clone` (56) at a reviewed `__clone` site and one of the two pthread flag
  sets. `clone3`, fork, other flags, an unreviewed site, a birth over `max` and a finished
  run under `min` refuse. Worker retirement is unchanged, and `sites.worker["60"]` lists
  both musl exit sites (`__unmapself` and `pthread_exit`).
- **X11A: markers and manifest.** `crates/arxd/src/service/trace_marker.rs` defines four
  `#[inline(never)]` `extern "C"` functions that do nothing and keep their arguments
  through `black_box`, each called only on its success edge. These are `handoff` (before
  `Entry::release`), `closed` (after a born B1, the P8 strip, readback, roster and `Closed`),
  `registered` (after `register_launch` and `LivePair::open`, with the birth child's PID)
  and `p3` (after the join, immediately before the shipping publication gate, with the
  actor PID, closure, three policy digests and generation that the gate verifies). Names stay
  mangled because `#[unsafe(no_mangle)]` is forbidden there. Release builds keep `.symtab`.
  `tools/shipping_trace/generate_manifest.py` resolves the marker PCs, user operands and
  reviewed syscall sites from the pinned images and validates the result fail closed.
  An independent review still approves the manifest's SHA-256.

The offline tests use synthetic stops and synthetic ELF images. The live `N-trace` run,
the real release symbol layout and the live marker PCs are **unverified on real hardware**.

### Clarification: TCG plugin transport for `N-trace` (2026-12-21)

Option 2b. `N-trace` observes with a read-only
[QEMU TCG plugin](../../tools/shipping_trace/README.md#two-observers-one-judge), the
instrumentation that the
[qualification requirement](#privileged-interval-and-independent-evidence) already links,
in place of the all-stop gdbstub. It runs on one TCG vCPU, without KVM and without
`-icount`. Only the transport changes. The observer is still outside the guest and starts
before PID 1. Every observed event, every existing `verifier.py` rule and the event bound
stay. The verifier additionally recognizes one call that the pinned binaries make and that
changes no credential: the read-only `prctl(PR_GET_AUXV)`, at reviewed sites only, with
size 512 and the exact result 416 under the pinned kernel.
Trace loss, an unreadable event or an incomplete stream still fails the qualification.

One redundant read is gone: the user-space `execveat` path at syscall entry, which a fresh
child may not have mapped yet. The kernel-copied filename at `do_execveat_common` stays
mandatory. The live run with this plugin is **unverified on real hardware**.
