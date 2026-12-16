# 0104 Installed P0 manager socket

Status: Proposed — ready for independent Astra ADR review (authorized by Dylan
2026-12-16 D3: E4)

Extends [ADR 0100](0100-linux-test-v1-composition-and-userspace-producers.md) and
[ADR 0101](0101-limited-root-service-handshake.md). Nothing in this ADR is
implemented. Installed Linux and Sentinel behavior is **unverified on real
hardware**.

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

## Decision

Dylan authorized E4 on 2026-12-16. The service **connects** to a pinned root-only
socket instead of inheriting one. Standard input is no longer the service's P0
endpoint. The `linux-test-quota-observer` unit keeps receiving its own on standard
input, because the manager launches it.

Unchanged: `arxd.service` and its single drop-in, `FileDescriptorStoreMax=0`, the
inherited descriptor set `{0, 1, 2}`, `arx-entry` validation, the `Storage` and
`Census` records, the guest record codec and `ARXAUTH1`. The stop rule of
[ADR 0101](0101-limited-root-service-handshake.md#stop-rule-for-both-exceptions)
still applies to anything beyond this transport and its checks.

This grants no authority to run anything on Sentinel and no root authority.

### Path and listener

`/run/arxcovo/installed/p0/manager.sock`

- `p0/` is `0700 root:root`, the socket is `0600 root:root`, link count 1, and
  neither has an extended or default ACL.
- `installed/` is the tree the manager already provisions as `root:root` `0755`
  ([actors](../../packaging/linux/test-private/actors.md)). It survives service
  restarts (`RuntimeDirectoryPreserve=yes`), and `p0/` collides with none of
  `service/`, `registration/` or `runtime/`. The manager runs first, so it creates
  `/run/arxcovo` and `installed/` if absent, with exactly mode `0755`, which entry
  validation checks.
- The **manager process itself** creates, binds and listens, and sends every
  reply. No `.socket` unit: the client's kernel peer credentials name whoever
  called `listen`, so socket activation would name PID 1.
- The manager unit is fixed as `arxcovo-p0-manager.service`, `Type=notify`,
  ready only after `listen`, ordered `Before=arxd.service` with a start timeout of
  at most ten seconds and no drop-ins. `arxd.service` gains no `Wants=` or
  `Requires=`, so a failed manager does not block it. The ordering can delay
  service start by at most that timeout.
- The manager owns the name. It removes only its own leaf, including a leftover
  that it has proved stale under its own lock.

**Who builds the manager is not decided here.** No component in this repository
answers `Storage` and `Census`. That artifact, with the other private producers,
needs its own owner decision before Step 6.

### Connecting

Once per activation, on the original main thread during the existing launch
eligibility check, `arxd`:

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
5. keeps that one connection, close-on-exec, as P0's endpoint.

It sends no request and waits for no reply from the manager. All steps together
have a budget of one second inside the existing five-second handoff deadline. A
full backlog, a timeout or any failed check means not eligible.

P0 duplicates the retained connection where it used standard input, and repeats
the peer checks. It never reconnects. If the manager restarts or the connection
fails, TEST stays closed until `arxd.service` restarts. The descriptor must never
reach B1, the actor or any other child.

### Peer authentication

| When | Check |
| --- | --- |
| Connect | `SO_PEERCRED` UID 0, GID 0 and not this process; the pidfd from `SO_PEERPIDFD`, live, with start ticks |
| Connect | Unit by pidfd is `arxcovo-p0-manager.service`, with its invocation, `MainPID` equal to the peer, fixed fragment path, no drop-ins and the fixed single `ExecStart`; the executable at that path is root owned, not group or other writable and not set-ID |
| Every packet | The kernel sender credentials equal the connected peer, as [`wire.rs`](../../crates/arxd/src/vm/linux_storage/native/installed/custody/helper/wire.rs) already requires |
| P0, stage available | SHA-256 of that installed file and the unit's capability bounding set equal stage pins |

The stage gains those two pins, a schema revision. If adding them needs a frozen
line, stop.

The digest covers the installed file, not the mapped image. `arxd` holds fewer
capabilities than a storage manager, and the kernel's process access check then
denies it the manager's `/proc/<pid>/exe`.

The `Storage` and `Census` exchange, the nine-role descriptor set, the optional
runtime directory, the sealed bound record and the invocation and challenge
binding stay as they are. The sealed eligibility snapshot
([`SealedCell`](0101-limited-root-service-handshake.md#activation-bound-launch-eligibility))
is still sent where it is sent today, on the writer-manager socket that the
`Storage` reply delivers.

### Failing closed

| Condition | Result |
| --- | --- |
| Socket absent or disputed; wrong type, owner, mode, ACL, link count, ancestry or mount; peer check fails at connect | `launch_eligible()` is false. The launch slot closes, P8 is stripped and the ordinary service reaches `READY` with TEST closed. |
| Digest or capability pin mismatch, or a lost or malformed exchange at P0 | P0 refuses. Launch is permanently unavailable, so the existing controller closes the slot and strips P8. TEST stays closed. |

Ordinary readiness never depends on the manager. A host without it behaves as it
does today.

## Open dependency for the trace

Reading the code, the writer-manager socket in the `Storage` reply appears unable
to satisfy both of its ends. Each packet's sender must equal the socket's kernel
peer, and
[`responder.rs`](../../crates/arxd/src/vm/linux_storage/native/installed/custody/helper/responder.rs)
requires that peer to be the main process of `arxd.service`. A connected socket
that another process created and passed to `arxd` names its creator instead. This
was not exercised. It predates this ADR and is not solved by it.

The private-producer design must resolve it before the Step 6 trace can pass P1.
If that needs a wire or frozen-line change, it returns to the owner.

## Acceptance

Hosted Linux tests, unprivileged, with injected root identity and unit facts:

| Case | Required result |
| --- | --- |
| Valid listener | Connects, authenticates, retains one close-on-exec connection and sends nothing before P0. |
| Filesystem refusals | Missing leaf, symlink at any component, foreign owner, wrong mode, ACL, extra link, unexpected mount, non-socket, stream socket and dead listener each give not eligible, P8 cleared and `READY`. |
| Peer refusals | Wrong UID or GID, self, dead or reused PID, wrong unit, invocation, `MainPID`, drop-in or `ExecStart`, and a foreign packet sender refuse. Stage digest and capability mismatches refuse at P0. |
| Bounded | A full backlog or a silent manager cannot exceed the deadline. |
| Containment | Entry still sees `{0, 1, 2}`. No child, including B1, inherits the connection. Loss of the connection leaves TEST closed without reconnecting. |

Step 6, under [Path A](0088-homelab-agent-sudo-via-secret-cards.md) and
**unverified on real hardware**: the
[Option 2 shipping trace](0101-limited-root-service-handshake.md#step-5-shipping-credential-history-gate-option-2-2026-12-16)
reaches P0 through this socket and continues through P3 with the exact shipping
bytes, and the same service with the manager stopped reaches `READY` with TEST
closed.

## Consequences

This changes `arxd` bytes and adds filesystem and socket calls on the main thread
before the seccomp filter is installed. It must land before the Step 5 freeze, and
evidence tied to a frozen commit, including the D2-3 proofs, is produced on that
commit.
