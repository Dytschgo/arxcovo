# 0104 Installed P0 and writer-manager sockets

Status: **Accepted** (2026-12-16, per Dylan D3: E4, E5 and WM-Direct; independent
Codex Astra ADR review PASS [`#1024`](https://github.com/Dytschgo/arxcovo/pull/1024)).
Implemented in [`#1028`](https://github.com/Dytschgo/arxcovo/pull/1028),
[`#1031`](https://github.com/Dytschgo/arxcovo/pull/1031) and
[`#1033`](https://github.com/Dytschgo/arxcovo/pull/1033).

Extends [ADR 0100](0100-linux-test-v1-composition-and-userspace-producers.md) and
[ADR 0101](0101-limited-root-service-handshake.md). The Problem section describes
`main` before those PRs. Installed Linux, `systemd` and Sentinel behavior is
**unverified on real hardware**.

## Problem

`HostStorageProducers::stock`
([`stock.rs`](../../crates/arxd/src/vm/linux_storage/native/installed/custody/helper/stock.rs))
expects a connected `AF_UNIX` `SOCK_SEQPACKET` socket on the standard input of
`arxd.service`, with a root peer that answers its `Storage` and `Census` requests.
The packaged [`arxd.service`](../../packaging/linux/arxd.service) sets no
`StandardInput=`, so the service gets `/dev/null`. The launch check is then false
and P0 cannot qualify storage. The shipping service cannot reach P0, P1, B1 or P3.

systemd offers no accepted way to deliver that socket under the ADR 0101 rules.
This follows from the code and documented options and was not tried on a host:

- the launch checks require exactly one drop-in on `arxd.service`, so a second
  one refuses;
- `Sockets=` adds `LISTEN_*` variables, which entry validation forbids;
- `StandardInput=socket` with one socket unit passes a listening socket, which the
  code refuses, and accepted connections need a template unit;
- `StandardInput=file:` connects a stream socket, not `SOCK_SEQPACKET`.

The second channel has the same fault. The `Storage` reply forwards a connected
writer-manager socket. A connected socket names the process that created it, not
the process that received it, and both ends check that name:

- `arxd` requires every packet's sender to equal the socket's kernel peer
  ([`manager.rs`](../../crates/arxd/src/vm/linux_storage/native/installed/custody/helper/manager.rs),
  [`peer.rs`](../../crates/arxd/src/vm/linux_storage/native/installed/custody/helper/peer.rs),
  [`wire.rs`](../../crates/arxd/src/vm/linux_storage/native/installed/custody/helper/wire.rs));
- the writer manager requires its peer to be the main process of `arxd.service`
  ([`responder.rs`](../../crates/arxd/src/vm/linux_storage/native/installed/custody/helper/responder.rs),
  [`systemd.rs`](../../crates/arxd/src/vm/linux_storage/native/installed/custody/helper/responder/systemd.rs)).

A socket made by a third process cannot satisfy both, so P1 is unreachable.

## Owner decision

Dylan decided on 2026-12-16 (D3):

- **E4.** The service **connects** to a pinned root-only socket for P0 instead of
  inheriting one.
- **E5.** All of these are built in this repository as reviewed, hash-pinned
  artifacts: the P0 manager and root provisioner, the writer-manager activation,
  the observer and writer units, the five-file stage installer and
  `recovery_key` custody. This ADR fixes only their transport, authentication and
  replacement rules.
- **WM-Direct.** The `Storage` reply no longer forwards a writer-manager socket.
  `arxd` connects to the writer manager itself. This approves that change to the
  reply's descriptor set.

The stop rule of
[ADR 0101](0101-limited-root-service-handshake.md#stop-rule-for-both-exceptions)
still applies to anything beyond these two transports and their checks. This
grants no authority to run anything on Sentinel and no root authority.

## Decision

| Channel | Socket | Manager unit | `arxd` connects |
| --- | --- | --- | --- |
| P0 (`Storage`, `Census`) | `/run/arxcovo/installed/p0/manager.sock` | `arxcovo-p0-manager.service` | During the launch eligibility check |
| Writer manager | `/run/arxcovo/installed/writer/manager.sock` | `arxcovo-writer-manager.service` | At P0, after a successful `Storage` reply |

Standard input is no longer either service endpoint. The
`linux-test-quota-observer` unit keeps receiving its own on standard input,
because the P0 manager launches it.

Unchanged: `arxd.service` and its single drop-in, `FileDescriptorStoreMax=0`, the
inherited descriptor set `{0, 1, 2}`, `arx-entry` validation, the `Storage`,
`Census` and writer-manager message records, the guest record codec and
`ARXAUTH1`. **Changed:** the descriptors in the `Storage` reply, as below.

### Path and listener

The rules are the same for both sockets.

- `p0/` and `writer/` are `0700 root:root`, each socket is `0600 root:root`, link
  count 1, and none has an extended or default ACL.
- `installed/` is the tree the manager already provisions as `root:root` `0755`
  ([actors](../../packaging/linux/test-private/actors.md)). It survives service
  restarts (`RuntimeDirectoryPreserve=yes`), and the two directories collide with
  none of `service/`, `registration/` or `runtime/`. A manager that runs first
  creates `/run/arxcovo` and `installed/` if absent, with exactly mode `0755`,
  which entry validation checks.
- The **manager process itself** creates, binds and listens, and sends every
  reply. No `.socket` unit: the client's kernel peer credentials name whoever
  called `listen`, so socket activation would name PID 1. `SO_PASSCRED` is armed
  before `listen`.
- Each unit is `Type=notify` with `NotifyAccess=main`, ready only after `listen`,
  ordered `Before=arxd.service` with a start timeout of at most ten seconds and no
  drop-ins. `arxd.service` gains no `Wants=` or `Requires=`, so a failed manager
  does not block it. The ordering can delay service start by at most those
  timeouts.
- A manager owns its name. It removes only its own leaf, including a leftover
  that it has proved stale under its own lock.

The P0 manager serves one `arxd` connection at a time and accepts again only
after that one ends, verifying each from the start. The writer manager serves one
connection per invocation and exits when it ends. systemd restarts it, so a later
`arxd` invocation meets a fresh process.

The writer manager no longer takes its supervisor channel from standard input,
which is `/dev/null`. Its provisioning channel is unchanged and is supplied by
the writer-manager activation artifact.

**Handoff sockets (implementation note, [#1031](https://github.com/Dytschgo/arxcovo/pull/1031)).**
The producers need two further handoffs. Both use locked, root-owned filesystem
sockets, which replaced abstract-namespace listeners found in review: an abstract
name has no owner, mode or ACL.

| Handoff | Socket | Modes |
| --- | --- | --- |
| Writer provisioning relay | `/run/arxcovo/installed/writer-provision/provision.sock` | socket `0600` in a `0700 root:root` directory |
| Quota observer, per scope | `/run/arxcovo/installed/observer/<scope>/handoff.sock` | socket `0660` in a `0710 root:<owner_gid>` directory, under a `0711 root:root` parent |

The provisioning relay accepts under a deadline and discards foreign peers. The
observer handoff is group-shared: a member of the owner's primary group can connect
and delay an observer start, but cannot take it over, because P0 accepts only the
pinned peer. To hand the per-scope directory and socket to that group, the P0 manager
has one extra capability, `CAP_CHOWN`. Its `CapabilityBoundingSet` pin is `0x80005`
(`CAP_CHOWN`, `CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE`); the writer manager stays at
`0x80004`. The `CAP_CHOWN` branch and the live systemd bounding sets are
**unverified on real hardware**.

### Connecting

On each socket `arxd`:

1. walks `/`, `/run` and `/run/arxcovo` component by component with `O_NOFOLLOW`
   and applies the existing root-ancestry checks (root owned, not group or other
   writable, no ACLs). `/run` is its own mount;
2. resolves everything beneath `/run` with `openat2`
   (`RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS`), so an unexpected
   mount or symlink refuses. It checks types, owners, exact modes, link count and
   ACLs on the pinned objects;
3. connects a nonblocking `SOCK_SEQPACKET` socket through the pinned directory,
   then checks that the name still is the pinned inode;
4. authenticates the peer, as below;
5. keeps that one connection, close-on-exec.

Each connect has a budget of one second. The P0 connect runs once per activation,
on the original main thread, inside the existing five-second handoff deadline, and
sends nothing before P0. P0 duplicates it where it used standard input and repeats
the peer checks.

The writer connect runs inside P0's existing deadline. `arxd` then sends the
sealed eligibility snapshot
([`SealedCell`](0101-limited-root-service-handshake.md#activation-bound-launch-eligibility))
on **this** connection, and uses it for all later writer-manager requests.

Neither connection is ever reopened. If a manager restarts or a connection fails,
TEST stays closed until `arxd.service` restarts. Neither descriptor reaches B1,
the actor or any other child.

### `Storage` reply

The reply carries the nine role descriptors in `ManagerDescriptors` order, the
optional runtime directory, then the sealed bound record, **last**. That is 10
descriptors without the runtime directory and 11 with it. It carries no socket.
The invocation and challenge binding stay as they are.

A count or a descriptor type that does not match refuses. A manager built for the
old reply is also refused by the generation checks below.

### `arxd` authenticates each manager

| When | Check |
| --- | --- |
| Connect | `SO_PEERCRED` UID 0, GID 0 and not this process; the pidfd from `SO_PEERPIDFD`, live, with start ticks |
| Connect | Unit by pidfd is the expected manager unit, with its invocation, `MainPID` equal to the peer, fixed fragment path, no drop-ins and the fixed single `ExecStart`; the executable at that path is root owned, not group or other writable and not set-ID |
| Connect | The [running generation](#running-generation) matches the installed file |
| Every packet | The kernel sender credentials equal the connected peer |
| P0, stage available | SHA-256 of the installed file, the running generation and the unit's capability bounding set equal the stage pins |

The stage gains those pins for both managers, a schema revision. If adding them
needs a frozen line, stop.

`arxd` holds fewer capabilities than a storage manager, so the kernel's process
access check denies it the manager's `/proc/<pid>/exe`. The file digest alone
says nothing about a process that is already running, which is why the generation
checks exist.

### Each manager authenticates `arxd`

Both managers complete these **before** releasing any descriptor, answering
`Storage` or `Census`, or acting on any writer request:

| When | Check |
| --- | --- |
| Accept | `SO_PEERCRED` UID 0, GID 0 and not the manager; the pidfd from `SO_PEERPIDFD`, live, with start ticks |
| Accept | Unit by pidfd is `arxd.service` with its pinned fragment and single drop-in; its `MainPID` equals the peer; its `InvocationID` equals the peer's `INVOCATION_ID` and the invocation in the request |
| Accept | The live image is the installed `arxd` file, whose SHA-256 equals the release digest |
| Every packet | The `SCM_CREDENTIALS` sender equals the connected peer |
| Before each reply or action that grants a right | The pidfd is still live and `MainPID` and `InvocationID` are unchanged |

A failed check closes the connection and sends nothing. A root process that is
not the current main process of `arxd.service` gets nothing, whatever it holds.

### Running generation

The installed bytes and the running process can differ. Three rules bind them.

1. **Stop before replace.** The stage installer stops `arxd.service` and both
   manager units and verifies each inactive with an empty cgroup. Only then does
   it replace any manager binary or unit, reload systemd and start them again,
   managers first. If a stop cannot be verified, it replaces nothing.
2. **Declared at launch.** Each manager hashes its own mapped image at start and
   sends `STATUS=generation=<sha256>` in the same notification as `READY=1`.
   systemd holds that text for the live invocation only.
3. **Checked by the client.** `arxd` requires that status text to name the
   expected digest, `NeedDaemonReload=no`, an unchanged `InvocationID` from
   connect through P0, and a main-process start time later than the change time
   of both the installed executable and the unit file. A missing value refuses.

An old manager that survived a replacement reports the old digest and started
before the new files, so it is refused even though the bytes on disk are correct.
This defends against a stale manager. It does not defend against a hostile root
process, which is outside this boundary.

**Implementation note on rule 1 ([#1033](https://github.com/Dytschgo/arxcovo/pull/1033)).**
The stage installer does not stop units. Before writing any stage file it *verifies*
that `arxd.service`, `arxcovo-p0-manager.service` and
`arxcovo-writer-manager.service` are inactive, dead and have empty cgroups, and it
fails closed if any is running. The stop itself belongs to the package or its
[Path A](0088-homelab-agent-sudo-via-secret-cards.md) card
([stage manifest](../../packaging/linux/test-private/stage-manifest.md)). The
installer still reloads systemd and starts the managers before `arxd.service`.

### Failing closed

| Condition | Result |
| --- | --- |
| P0 socket absent or disputed; wrong type, owner, mode, ACL, link count, ancestry or mount; peer or generation check fails at connect | `launch_eligible()` is false. The launch slot closes, P8 is stripped and the ordinary service reaches `READY` with TEST closed. |
| Writer socket failing any of the same checks; stage pin mismatch; lost or malformed exchange at P0 | P0 refuses. Launch is permanently unavailable, so the existing controller closes the slot and strips P8. TEST stays closed. |
| A manager's check of `arxd` fails | The manager closes the connection without releasing anything. TEST stays closed. |

Ordinary readiness never depends on either manager. A host without them behaves
as it does today.

## Acceptance

Hosted Linux tests with injected root identity and unit facts. `arxd`'s side, the
P0 manager and the writer manager run as **distinct processes** over real
sockets.

| Case | Required result |
| --- | --- |
| P0 to P1 | The three processes complete P0 and then P1, with both peer checks passing on both sockets and every packet. |
| `Storage` reply shape | 10 descriptors without runtime and 11 with it, sealed bound last, are accepted. The old shape carrying a writer socket, an extra descriptor or any socket refuses. |
| Forwarded or pre-connected sockets | A socket pair, or a connection opened by another process, passed to `arxd`, the P0 manager or the writer manager is refused. A writer manager with a socket on standard input does not serve it. |
| Wrong root client | A root process that is not the `arxd.service` main process, or has a wrong unit, invocation or image, or a foreign packet sender, receives no descriptor and no writer right from either manager. |
| Stale live manager | The installed file and pins hold the correct new bytes while the old process still runs: refused. An old status digest, a start time before the files, `NeedDaemonReload=yes`, a changed invocation and a missing status each refuse on their own. |
| Installer order | A manager that cannot be verified stopped leaves every file unchanged. |
| Filesystem refusals | On each socket: missing leaf, symlink at any component, foreign owner, wrong mode, ACL, extra link, unexpected mount, non-socket, stream socket and dead listener. P0's give not eligible, P8 cleared and `READY`; the writer's refuse at P0. |
| Peer refusals | Wrong UID or GID, self, dead or reused PID, wrong unit, invocation, `MainPID`, drop-in or `ExecStart` refuse. Stage digest and capability mismatches refuse at P0. |
| Bounded | A full backlog or a silent manager cannot exceed the deadline. |
| Containment | Entry still sees `{0, 1, 2}`. No child, including B1, inherits either connection. Loss of one leaves TEST closed without reconnecting. |

Step 6, under [Path A](0088-homelab-agent-sudo-via-secret-cards.md) and
**unverified on real hardware**: the
[Option 2 shipping trace](0101-limited-root-service-handshake.md#step-5-shipping-credential-history-gate-option-2-2026-12-16)
reaches P0 and the writer manager through these sockets and continues through P3
with the exact shipping bytes, and the same service with each manager stopped
reaches `READY` with TEST closed.

## Consequences

This changes `arxd` and writer-manager bytes. It adds filesystem and socket calls
on the main thread before the seccomp filter is installed, and a second connect at
P0. It must land before the Step 5 freeze, and evidence tied to a frozen commit,
including the D2-3 proofs, is produced on that commit. Replacing a manager now
requires stopping `arxd.service`.
