# 0103 Installed guest observation publisher and supervisor fact handoff

Status: Proposed — ready for independent Astra ADR review (authorized by Dylan
2026-12-16 D3: E1, E2-B, E3)

Extends [ADR 0102](0102-installed-guest-records-and-media.md). Nothing in this ADR
is implemented. Every installed Linux, Sentinel, KVM, `LH-07` and `LH-08` behavior
described here is **unverified on real hardware**.

## Context

The service reads one observation record, `linux-test-guest.v1`, before it lets an
installed Linux TEST guest run. ADR 0102 fixes the record and its
[publisher contract](0102-installed-guest-records-and-media.md#publisher-contract).
This repository has no program that writes the record and no surface that tells
such a program the private boot facts it must echo. No stock tool covers the
contract. Without both, TEST stays closed on every host.

Sentinel is headless, and the agent sessions that will drive `LH-07` run under the
installing owner's own login
([ADR 0091](0091-linux-owner-account-service-profile.md),
[ADR 0093](0093-sentinel-scoped-passwordless-sudo.md)). "Owner activity" therefore
needs a definition before ten idle minutes can mean anything.

## Owner decision and limits

Dylan decided on 2026-12-16 (D3):

- **E1.** Build the publisher in this repository and add an authenticated,
  read-only supervisor export endpoint to `arxd`.
- **E2, Option B.** Publish into a dedicated root-owned `guest/` subdirectory
  ([ADR 0102 §(a)](0102-installed-guest-records-and-media.md#a-trusted-publisher-identity)).
- **E3.** Only interactive owner sessions and interactive user input count as
  owner activity.

The export endpoint is a new local protocol. The
[ADR 0101 stop rule](0101-limited-root-service-handshake.md#stop-rule-for-both-exceptions)
returns a wire change to the owner. This one was returned and approved as E1. The
approval covers this endpoint, its one message, the stage pin for the publisher's
digest and the `guest/` reader. It does not cover a frozen-line change, a guest
record format change, an `ARXAUTH1` change, a wider privilege for `arxd` or a
launch change. If the implementation needs one of those, stop and return to the
owner.

D3 grants no authority to run anything on Sentinel and no root authority. Every
root step there uses a [Path A](0088-homelab-agent-sudo-via-secret-cards.md) card.

## Artifact and unit

| Item | Decision |
| --- | --- |
| Source | A standalone crate in this repository that builds from the same guest record codec source as `arxd`, so the two cannot drift |
| Binary | `/usr/local/libexec/arxcovo/arxcovo-guest-publisher`, `root:root` `0755` |
| Pin | Its SHA-256 is a stage pin (a stage schema revision). It is not part of the three-binary `release.sha256` |
| Unit | `arxcovo-guest-publisher.service`, one process, no drop-ins |
| Relation to `arxd.service` | No drop-in, no unit edit and no `Wants=` or `Requires=` from `arxd.service`. Peers pin its exact unit bytes and single drop-in |

The publisher starts on its own and retries its connection at a bounded rate. If
it is absent or failed, no record is published and TEST admission refuses.
Ordinary service readiness does not depend on it.

One process is enough. A separate sampler and writer pair was considered to limit
which names could be written. E2-B bounds that with a directory, and a second unit
would add another channel to authenticate.

### Confinement

The unit runs as `root:root` with:

- empty `CapabilityBoundingSet=` and `AmbientCapabilities=`, and
  `NoNewPrivileges=yes`;
- `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`,
  `RestrictNamespaces=yes` and a `SystemCallFilter=` that excludes mounting,
  module, credential-changing and ownership-changing calls;
- **one writable path: `guest/`.** The state directory is replaced in its mount
  namespace by an empty read-only filesystem (`TemporaryFileSystem=`), and only
  `state_dir/guest` is bound back (`BindPaths=`). The storage layout records are
  not visible at all;
- SQLite journals, keys, the service's other state and every socket directory
  under `/run/arxcovo` other than the export directory below made inaccessible;
- the stage files, cgroup filesystem and session facts it needs, read-only;
- only the address families and device access its probes and input sources need.

The publisher has no store handle and never opens clone storage. The exact
settings are measured on the target host before they are pinned. A setting that
would have to be widened to include protected state stops Step 6.

## Supervisor boot-fact export

### Endpoint

`arxd` creates and listens on
`/run/arxcovo/installed/guest-export/facts.sock`:

- directory `0700 root:root`, socket `0600 root:root`, `SOCK_SEQPACKET`, neither
  with an extended or default ACL;
- the same root ancestry, pinning, installation lock and no-reclaim rules as the
  [private listeners](0101-limited-root-service-handshake.md#ownership-of-both-listener-names);
- `SO_PASSCRED` armed before `listen`, backlog one, one peer at a time;
- bound during TEST composition after P1. A bind failure keeps TEST closed and
  leaves ordinary service readiness alone.

This is a third private name. A clean stop or failed open removes it. After an
uncleaned stop it stays, is disputed, and keeps TEST closed until `/run` clears on
reboot. So the ADR 0101
[crash-after-P3 case](0101-limited-root-service-handshake.md#early-retirement-of-launchsock-after-record-9--option-b03-1-2026-12-16)
leaves `actor.sock` **and** `facts.sock` once this is implemented. ADR 0101 needs
that cross-reference in the change that lands the endpoint.

The socket is not a path into service authority. No SQLite handle, writable
descriptor, authority socket or key is exposed through it.

### Mutual authentication

Each side requires, before the first byte is used:

| Check | Supervisor about publisher | Publisher about supervisor |
| --- | --- | --- |
| `SO_PEERCRED` | UID 0, GID 0 | UID 0, GID 0 |
| Process handle | `SO_PEERPIDFD` and start ticks, live throughout | The same |
| Unit | `arxcovo-guest-publisher.service` by pidfd, its invocation, `MainPID`, fixed fragment and `ExecStart`, no drop-ins | `arxd.service` by pidfd, its invocation and `MainPID`, the `supervisor` cgroup |
| Executable | SHA-256 of the live image equals the stage pin; every capability set in the process status is empty | SHA-256 of the root-owned installed file at the unit's fixed `ExecStart` path equals the release `arxd` digest |

The two executable checks differ on purpose. The kernel's process access check
lets the supervisor read the image of a root process with no capabilities. It does
not let a publisher with no capabilities read the image of the supervisor, which
holds some. The publisher therefore checks the installed file and unit, **not the
mapped image**. Giving it capabilities to close that difference is not part of
this decision. If either check cannot be made on the target host, stop.

Neither side looks up a peer by a PID it was told. A failed or lost check closes
the connection.

### Message

The export is one-way. The supervisor shuts down its read direction and never
parses anything from the publisher. A connection carries **at most one** fact set,
in one packet of at most 4096 bytes in the guest record codec, with no passed
descriptors. The publisher checks the sender's kernel credentials.

The packet holds a version, the `arxd` invocation ID and the host boot ID, then
exactly:

1. `stage_digest`
2. `accepted_scope_identity`
3. `writer_grant`
4. `replay_query`
5. `boot_epoch`
6. `hierarchy`
7. `peak`
8. `validity`
9. `endpoints`
10. `activity_source`
11. `seed_verity_measurement`

These bind the set to one stage, activation, boot and writer epoch. The supervisor
sends it only after it has selected the boot and the current writer grant.
`activity_source` is a nonzero 16-byte value the supervisor draws once per
activation. It names the observation source in the binding and authenticates
nothing by itself. `seed_verity_measurement` is the measurement of the seed the
[in-repo writer sealed](0102-installed-guest-records-and-media.md#seed-fs-verity).

**Invalidation.** A new boot, attempt, writer epoch or activation closes the
connection, and any new set travels on a new one. On disconnect, protocol error or
a failed peer check the publisher discards the facts and stops publishing. It
never keeps them across its own restart. The last record then ages out, and the
reader refuses it at five seconds.

After sending a set, the supervisor waits for a matching record only within the
operation's existing deadline. Expiry refuses.

Static values that exist at stage time, such as the network subject's recipe and
stack hashes, come from the stage files. The publisher accepts them only if the
files' digest equals the `stage_digest` it received.

## Publication (E2-B)

The target is `state_dir/guest/linux-test-guest.v1`, at most 4096 bytes. Every one
to two seconds, and always inside the five-second bound, the publisher:

1. takes fresh samples. If a required sample fails, it publishes nothing and does
   not reuse an earlier value;
2. sets `monotonic_capture_time` to the earliest of those captures, and
   `idle_evidence.source_capture` to the same instant;
3. creates its fixed-name temporary file in `guest/` exclusively, removing only
   its own leftover first;
4. writes the record, sets `0400 root:root` with no ACL and `fsync`s it;
5. `rename`s it over `linux-test-guest.v1` and `fsync`s `guest/`.

It takes no path or name from any peer. The reader rules, the absence of a
fallback path and the Wave 2 code gap are in
[ADR 0102 §(e)](0102-installed-guest-records-and-media.md#e-replacement). A read
that races a rename refuses, which is safe but may cost an attempt.

Where the publisher cannot attribute materialized memory or storage to an attempt
without protected state, it reports the conservative value: no materialized bytes
and the whole claim still pending. This can refuse on a tight host. It cannot
admit more.

## Owner activity (E3)

**Counted as activity:**

- the start of an interactive owner session: a local console or graphical login,
  or a remote login with a terminal;
- interactive user input: a local input device event, or input on such a
  session's terminal.

**Excluded:** agent service processes and units that run under the owner's login.
They are excluded by systemd unit and service scope, from a root-owned list of
exact unit names fixed at install, and never by process name, command line or
environment. Their processes, output and network traffic are not activity. An
`LH-07` or `LH-08` run driven by an agent session can therefore meet the
inactivity requirement. One consequence is intended: instructions the owner sends
to an agent from elsewhere do not count.

**Continuity.** The ten-minute timer restarts on any interactive session start or
input, publisher restart, host reboot or observation gap. The last includes a
missed sampling cycle, a source that cannot be read and an event queue overflow.
The publisher never counts time from before it started watching, and never copies
an idle-since claim from another component.

**Doubt counts as activity.** A session that cannot be classified, or an
interactive session whose input the publisher cannot observe, counts as activity
for as long as it exists. Terminal timestamps have coarse kernel granularity, so
the publisher adds that granularity to the restart point.

The publisher records only that input happened and when. It never stores, logs or
exports what was typed.

This does not weaken preemption for a real interactive user. Input restarts the
timer at the next refresh, the new start no longer matches the earlier evidence,
and the existing checks refuse. Resource reserves for the owner are unchanged.

## Open before Step 6

**Guest side of the network receipt.** The record's `network_receipt` includes
what the guest observed. This ADR assigns the receipt to the publisher, but no
reviewed design says how the guest's half reaches it. Until one does, the
publisher omits the receipt and admission refuses every guest. Step 6 stops before
`LH-07` rather than filling the field from an assumption.

## Acceptance

Hosted Linux tests, unprivileged, with injected identity, clock and input sources:

| Case | Required result |
| --- | --- |
| Export endpoint | Exact modes, `SOCK_SEQPACKET`, no ACL. An existing leaf is never reclaimed. Clean stop removes the name. |
| Peer checks | Wrong UID, GID, unit, invocation, start ticks, digest, capability set or a dead peer gets no facts, in both directions. |
| One-way message | Bytes or descriptors from the publisher are never parsed. A second set needs a new connection. Disconnect and a new boot, epoch or activation stop publication. |
| Codec | The publisher's record is accepted by the service reader. Each altered binding field refuses. |
| `guest/` publication | Symlinked, wrong-mode, wrong-owner or ACL-bearing `guest/` refuses. A record at the old path is ignored. A capture five seconds old refuses. Atomic refresh replaces an expired record. |
| Capture time | The record's time is the earliest sample and equals the idle source capture. |
| Owner activity | An excluded agent unit leaves the timer running. A session start, input, restart or gap restarts it. An unclassifiable or unobservable session blocks it. No time is backdated. |

Step 6 qualification on Sentinel, under Path A, **unverified on real hardware**:

- from inside the publisher's unit, the storage layout records, SQLite files and
  other sockets cannot be opened and nothing outside `guest/` can be written;
- both peer checks pass with the real capability sets;
- ten continuous minutes are reached while an agent session drives the run, and a
  real interactive login or keystroke preempts it;
- no `arxd.service` byte or drop-in changed.

## Consequences

A second root component and a small new `arxd` endpoint need their own security
review. The publisher can attest host facts that nothing else in the service can,
so a compromised publisher could falsely report idleness or probe results. The
stage digest pin, unit checks and narrow sandbox reduce that risk and do not
remove it.
