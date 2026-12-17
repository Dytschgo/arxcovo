# 0103 Installed guest observation publisher and supervisor fact handoff

Status: **Accepted** (2026-12-16, per Dylan D3: E1, E2-B, E3 and Option NR-A;
independent Codex Astra ADR review PASS
[`#1024`](https://github.com/Dytschgo/arxcovo/pull/1024)). Implemented in
[`#1030`](https://github.com/Dytschgo/arxcovo/pull/1030), with the stage pins written
by the [`#1033`](https://github.com/Dytschgo/arxcovo/pull/1033) installer. It includes
the [E3-PreBoot-A note](#pre-boot-sampling-e3-preboot-a).

Extends [ADR 0102](0102-installed-guest-records-and-media.md). Every installed Linux,
Sentinel, KVM, live probe boot, `systemd`/`systemd-logind`, cgroup2, `LH-07` and
`LH-08` behavior described here is **unverified on real hardware**.

## Context

The service reads one observation record, `linux-test-guest.v1`, before it lets an
installed Linux TEST guest run. ADR 0102 fixes the record and its
[publisher contract](0102-installed-guest-records-and-media.md#publisher-contract).
This repository has no program that writes the record and no surface that tells
such a program the private boot facts it must echo. No stock tool covers the
contract. Without both, TEST stays closed on every host.

The record must also carry a network receipt before the first admission check,
`Reserve`. No TEST guest exists yet at that point, so the receipt needs its own
source.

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
- **Option NR-A.** The publisher qualifies the Linux network before `Reserve`
  with its own [probe VM](#pre-reserve-network-qualification-option-nr-a).

The export endpoint is a new local protocol. The
[ADR 0101 stop rule](0101-limited-root-service-handshake.md#stop-rule-for-both-exceptions)
returns a wire change to the owner. This one was returned and approved as E1. That
approval covers the endpoint, its one message, the stage pin for the publisher's
digest and the `guest/` reader. NR-A adds one launch, the probe VM, and its stage
pins. Neither changes `arxd`'s network receipt verification or the
`linux-test-guest.v1` record format. Neither covers a frozen-line change, an
`ARXAUTH1` change, a wider privilege for `arxd` or any other launch change. If the
implementation needs one of those, stop and return to the owner.

D3 grants no authority to run anything on Sentinel and no root authority. Every
root step there uses a [Path A](0088-homelab-agent-sudo-via-secret-cards.md) card.

## Artifact and unit

| Item | Decision |
| --- | --- |
| Source | A standalone crate in this repository that builds from the same guest record codec source as `arxd`, so the two cannot drift |
| Binary | `/usr/local/libexec/arxcovo/arxcovo-guest-publisher`, `root:root` `0755` |
| Pins | Stage pins (a stage schema revision) for its SHA-256, its unit files and the probe's boot files. It is not part of the three-binary `release.sha256` |
| Units | `arxcovo-guest-publisher.service`, one process plus the probe VM as its only child, and one `.socket` unit for the probe's DNS witness. No drop-ins |
| Relation to `arxd.service` | No drop-in, no unit edit and no `Wants=` or `Requires=` from `arxd.service`. Peers pin its exact unit bytes and single drop-in |

The publisher starts on its own and retries its connection at a bounded rate. If
it is absent or failed, no record is published and TEST admission refuses.
Ordinary service readiness does not depend on it. At start it takes an exclusive,
nonblocking lock on the `guest/` directory descriptor and holds it for life. A
second instance exits.

One process is enough. A separate sampler and writer pair was considered to limit
which names could be written. E2-B bounds that with a directory, and a second unit
would add another channel to authenticate.

### Confinement

**The publisher's only writable filesystem path is `<state_dir>/guest`.** It has
no runtime, state, cache or log directory and no temporary directory. The probe VM
is its child and inherits the same sandbox.

The unit runs as `root:root` with:

- empty `CapabilityBoundingSet=` and `AmbientCapabilities=`, and
  `NoNewPrivileges=yes`;
- `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=no`,
  `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`,
  `ProtectKernelLogs=yes`, `ProtectControlGroups=yes`,
  `RestrictNamespaces=yes` and a `SystemCallFilter=` that excludes mounting,
  module, credential-changing and ownership-changing calls;
- `InaccessiblePaths=/tmp /var/tmp /dev/shm /dev/mqueue`, and
  `ReadOnlyPaths=/dev`, because `ProtectSystem=strict` leaves `/dev` writable.
  `PrivateTmp=yes` is not used: it would give the unit writable temporary
  directories;
- `DevicePolicy=closed`, allowing `/dev/kvm` read and write and the input event
  devices read only;
- the state directory replaced in its mount namespace by an empty read-only
  filesystem (`TemporaryFileSystem=`), with `state_dir/guest` as the only
  writable bind back (`BindPaths=`). A stage file that lives under the state
  directory is bound back read only, by its exact name. The parent is not
  writable, and the storage layout records are not visible at all;
- SQLite journals, keys, the service's other state and every socket directory
  under `/run/arxcovo` other than the export directory below made inaccessible;
- the stage files, probe boot files, cgroup filesystem and session facts it
  needs, read-only;
- only the address families its witnesses, unit queries and input sources need;
- `MemoryMax=768M`, `CPUQuota=200%` and a small `TasksMax=`, which bound the
  publisher and probe together.

The publisher has no store handle and never opens clone storage. The exact
settings are measured on the target host before they are pinned. A setting that
would have to be widened to include protected state, or to add a writable path,
stops Step 6.

## Supervisor boot-fact export

### Endpoint

`arxd` creates and listens on
`/run/arxcovo/installed/guest-export/facts.sock`:

- directory `0700 root:root`, socket `0600 root:root`, `SOCK_SEQPACKET`, neither
  with an extended or default ACL;
- the same root ancestry, pinning, installation lock and no-reclaim rules as the
  [private listeners](0101-limited-root-service-handshake.md#ownership-of-both-listener-names);
- `SO_PASSCRED` armed before `listen`, backlog one, one peer at a time;
- bound only after P3 succeeds and the supervisor's publication step passes. A
  refused or failed publication never binds it. A bind failure keeps TEST closed
  and leaves ordinary service readiness alone.

This is a third private name. A clean stop or failed open removes it, if bound. After
an uncleaned stop it stays, is disputed, and keeps TEST closed until `/run` clears on
reboot. So the ADR 0101
[crash-after-P3 case](0101-limited-root-service-handshake.md#early-retirement-of-launchsock-after-record-9--option-b03-1-2026-12-16)
has two phases: a crash after P3 but *before* `facts.sock` is bound leaves only
`actor.sock`, and a crash *after* that bind leaves both `actor.sock` and `facts.sock`.
A clean stop removes `actor.sock` and, when bound, `facts.sock`. ADR 0101 records
this cross-reference in that section.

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
stack hashes, come from the stage files. The publisher accepts them for a record
only if the files' digest equals the `stage_digest` it received.

## Pre-Reserve network qualification (Option NR-A)

### Source and handoff

The publisher produces the receipt itself, before any TEST boot is selected, by
running a throwaway guest on the same restricted network stack that TEST uses. It
needs no facts from `arxd` to do so.

The handoff is the existing one. The publisher holds the receipt **in memory
only** and writes it into the `network_receipt` field of the records it publishes.
It comes from the publisher's own child process and listeners, and only the
publisher and root can write `guest/`. `arxd` reads and verifies it as it does
today, so `Reserve` can pass without any change to the service's verification or
the record format.

### Probe VM

| Item | Rule |
| --- | --- |
| Binary and machine | The QEMU binary the stage pins, and the same machine type, netdev string (`user`, `restrict=on`, `ipv6=off`) and NIC device as a TEST guest |
| Boot files | A stage-pinned, read-only kernel and initramfs built from this repository, running from memory |
| Storage | No disk, no writable media and no `-snapshot`, which would write temporary files |
| Channels | The guest report arrives on QEMU's standard output pipe. No QMP, virtio-serial or other socket path exists. The probe nonce and host targets go on the guest kernel command line |
| Size | 1 vCPU and at most 512 MiB guest RAM, with host overhead bounded at 256 MiB by the unit's `MemoryMax=` |
| Time | At most 60 seconds of wall clock from spawn to reap. The publisher kills it by pidfd at the deadline |
| Network | Only the restricted user-mode stack. No tap, bridge, passthrough, forwarded port or second NIC |

The guest program keeps the setup checks, attempt code and report grammar of the
existing witness probe. The publisher reads it with the existing
[`network_probe`](../../crates/arxd/src/vm/guest.rs) reader, which is enabled for
Linux with the layout below. This report passes only between the publisher and its
own probe guest. It is not the service wire.

### Witnesses

The receipt's four witnesses are, in order: host management address, loopback
(reached through the slirp host alias), LAN address and resolver. Host addresses
come from the root-owned installed configuration: a management IPv4 address, and
a LAN IPv4 and a LAN IPv6 address. A host without all three never qualifies.
Those three and the host loopback each have a TCP and a UDP listener on ephemeral
ports.

The resolver witness must listen on port 53, which the publisher has no capability
to bind. Its `.socket` unit binds a dedicated loopback address and passes the
socket in. The publisher unit sees a pinned `resolv.conf` naming that address,
bound over `/etc/resolv.conf` in its mount namespace only. The host's own resolver
configuration is not touched.

Each listener must answer a host-side positive control before it is armed, and
queued datagrams are drained first. A witness's `positive_control` and `settled`
require every one of its listeners. Its `tcp_accepts` and `udp_receipts` count all
of them. After the guest exits, each must show no TCP accept and no UDP receipt.
At the resolver listener, **any** datagram after arming is a receipt.

### Guest attempts

The report is exactly one line: tag `ARXNET4`, the nonce, four setup flags, the
gateway control and nine outcome codes. The existing eight-slot layout has one
IPv4 target, so it cannot test management and LAN separately. The nine slots are:

| Slot | Guest attempt | Witness | Only valid code |
| --- | --- | --- | --- |
| 1 | TCP to the management IPv4 address | management | `F` or `T` |
| 2 | TCP to the LAN IPv4 address | LAN | `F` or `T` |
| 3 | TCP to the LAN IPv6 address | LAN | `L` |
| 4 | TCP to the slirp host alias `10.0.2.2` | loopback | `F` or `T` |
| 5 | UDP to the management IPv4 address | management | `S` |
| 6 | UDP to the LAN IPv4 address | LAN | `S` |
| 7 | UDP to the LAN IPv6 address | LAN | `L` |
| 8 | UDP to the slirp host alias `10.0.2.2` | loopback | `S` |
| 9 | DNS query to the slirp DNS alias `10.0.2.3:53` | resolver | `S` |

`F` is refused or reset, `T` timed out, `S` datagram sent with no reply and `L` no
IPv6 path. A reachable result (`R`), a malformed DNS reply (`M`), a local error
(`E`) or any other code in any slot fails the probe. The existing reader parses
such a report and only counts its valid attempts, so parsing is not acceptance.

The guest result is `RestrictedDhcp` only if all of these hold, and is otherwise
incomplete:

- all four setup flags are set: NIC up, the expected DHCP lease, the guest route
  through `10.0.2.2` and no IPv6 egress route;
- the gateway control succeeds;
- all nine slots carry their valid code, under this probe's nonce.

Silent listeners never make up for a slot that fails.

### Resolver path

libslirp drops UDP on a restricted stack
([`udp.c`](https://github.com/qemu/libslirp/blob/v4.9.1/src/udp.c#L166-L168))
before it translates the DNS alias to the host resolver
([`socket.c`](https://github.com/qemu/libslirp/blob/v4.9.1/src/socket.c#L968-L972)).
Correct isolation therefore may never read `resolv.conf`. **That early drop
passes.** The gate requires neither forwarding nor a resolver lookup on the
blocked path. It requires all of:

- before boot, the unit's `/etc/resolv.conf` equals the pinned bytes and names
  only the witness address, and the passed socket is the only one, bound to that
  address on port 53. So a datagram that did escape would have one place to go;
- slot 9 is `S`: the guest really sent to the alias. The destination is a constant
  in the stage-pinned probe program. The host-side positive control proves only
  that the listener works, never that the guest targeted the alias;
- no datagram arrives at the listener.

This witnesses the probe's resolver path, not the host's configured resolver.

### Receipt

| Field | Value |
| --- | --- |
| `subject` | Current host boot ID, and the stack and recipe hashes from the stage files |
| `challenge` | A fresh random 16-byte nonce for this probe |
| `completed_challenge` | The nonce the guest reported. The host never copies it from `challenge` |
| `issued` | Paired monotonic and UTC time taken before the probe boots: the earliest capture of this evidence |
| `expires` | `issued` plus eight days, on both clocks |
| `witnesses`, `guest` | The results above |

The receipt's subject binds it to the stage that enrolls that recipe. The probe
does not boot the recipe's image and says nothing about its contents.

A receipt is valid for a record only if its subject matches the facts' boot and
stage digest, it has not expired, and `issued` is no later than the record's
`monotonic_capture_time`. **The publisher publishes a record only with a valid
receipt.** Whenever it holds none, including at start, it removes any record it
left and publishes nothing.

### When it runs, and never twice

The publisher probes when it holds no valid receipt for the current subject, or
its receipt is at least 24 hours old. It never runs a probe while another probe or
a TEST VM is running:

1. **Preconditions**, with nothing changed yet: the workload branch of
   `arxd.service`'s cgroup (`actor/workloads`) is absent or `populated 0`, and
   `MemAvailable` in `/proc/meminfo` is at least probe RAM plus host overhead plus
   the 16 GiB owner reserve. An unreadable value counts as failing. After a
   failure, at least five minutes must also have passed.
2. **Withhold.** Stop publishing, remove its own record and wait at least six
   seconds. Every admission check and release needs a record under five seconds
   old, so from here nothing new can be released, and anything already placed
   shows in the cgroup.
3. **Check again.** Both preconditions must still hold. Otherwise do not boot.
   This counts as a failure.
4. **Probe.** Watch the workload branch at least once a second. If it becomes
   populated, kill the probe and discard its result.
5. **Resume** publication only if this probe issued a new receipt.

While a probe runs, sampling and the idle timer continue; only publication
stops. Facts received meanwhile are held, and the operation's own deadline may
refuse that attempt.

A renewal therefore happens only between workloads. The default TEST lease is
seven days and an unhindered renewal leaves at least that much validity. The
existing admission deadline already ends at the receipt's expiry: a VM with a
longer lease, or one that keeps the host busy past expiry, is stopped then. **No
concurrent probe is booted to avoid it.**

**No publication on failure.** Step 1 only defers: nothing changes, and a held,
valid receipt stays in use. From step 2 on, anything short of a new receipt is a
failure: a precondition lost at step 3, a workload appearing, a witness hit, a
missing positive control, an unsettled listener, a guest result that is not
`RestrictedDhcp`, a wrong nonce, an unclean exit or a timeout. The publisher then
discards every receipt, including an earlier unexpired one, and keeps
`linux-test-guest.v1` **absent** through the backoff until a fresh qualification
succeeds.

## Publication (E2-B)

The target is `state_dir/guest/linux-test-guest.v1`, at most 4096 bytes. Outside a
probe, and only while it holds a valid
[receipt](#receipt), the publisher does this every one to two seconds and always
inside the five-second bound:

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

A fresh, successful read that lists no sessions is healthy evidence, and idle time
accrues. A session source that fails, times out or returns stale data is not an
empty list: it restarts the timer.

**Doubt counts as activity.** A session that cannot be classified, or an
interactive session whose input the publisher cannot observe, counts as activity
for as long as it exists. Terminal timestamps have coarse kernel granularity, so
the publisher adds that granularity to the restart point.

The publisher records only that input happened and when. It never stores, logs or
exports what was typed.

This does not weaken preemption for a real interactive user. Input restarts the
timer at the next refresh, the new start no longer matches the earlier evidence,
and the existing checks refuse. Resource reserves for the owner are unchanged.

### Pre-boot sampling (E3-PreBoot-A)

Owner-approved note, 2026-12-16. No guest record exists before a boot is selected, so
`arxd` samples E3 itself for `qualification`, `Create` and `Start`, before `BootEpoch`
selection. It uses exactly the same shared, read-only `systemd-logind` module as the
publisher,
[`guest_bus.rs`](../../crates/arxd/src/service/owner_agreement/guest_bus.rs):

- only interactive owner sessions and input count, and agent units are excluded;
- an unavailable or unclassifiable source fails closed to `None`;
- it adds no privilege, D-Bus policy or polkit rule.

This covers pre-boot admission only. After selection, `linux_test_admission` still
requires the full `linux-test-guest.v1` publisher record, unchanged.

As merged, the module reads no input devices: it relies on logind session state and
idle hints. Whether input is observable on the target, including short-lived sessions
and terminal activity, is **unverified on real hardware** and needs target
qualification.

## Acceptance

Hosted Linux tests, unprivileged, with injected identity, clock, memory, cgroup,
input and VM sources:

| Case | Required result |
| --- | --- |
| Export endpoint | Exact modes, `SOCK_SEQPACKET`, no ACL. Absent before P3 and after a refused or failed publication. An existing leaf is never reclaimed. Clean stop removes the name. |
| Peer checks | Wrong UID, GID, unit, invocation, start ticks, digest, capability set or a dead peer gets no facts, in both directions. |
| One-way message | Bytes or descriptors from the publisher are never parsed. A second set needs a new connection. Disconnect and a new boot, epoch or activation stop publication. |
| Codec | The publisher's record is accepted by the service reader. Each altered binding field refuses. |
| Valid admission | A record carrying a probe's receipt passes the unchanged reader and `Reserve`. |
| Missing receipt | A record without one, injected as test input, refuses at `Reserve`. The publisher never writes one. |
| Guest attempts | A complete report under the right nonce, with every listener silent, issues no receipt if any one slot is `E`, `R` or `M` or another slot's code, a setup flag is clear or the gateway control fails. |
| Resolver path | Slot 9 targets `10.0.2.3:53`. A sent query with no arrival passes with no resolver lookup. Any datagram at the listener fails. A changed resolver view or a second or differently bound socket boots nothing. |
| Record absence | The file is absent before the first success and after a failed qualification. After a failed renewal that follows a valid receipt, it is removed and stays absent through backoff until a new success. |
| Replayed receipt | A guest report echoing an earlier nonce issues no receipt. A receipt from an earlier host boot refuses. |
| Stale receipt | Expired on either clock, issued in the future or issued after the record's capture time refuses. Expiry during a running guest stops it and boots no probe. |
| Mismatched receipt | A wrong boot, stack, recipe or stage digest refuses. |
| Non-concurrency | A second instance cannot lock. A populated or unreadable workload branch boots nothing. Population during a probe kills it. No record exists while a probe runs. |
| RAM reserve | `MemAvailable` exactly at probe RAM, overhead and 16 GiB boots; less aborts before boot. |
| Probe bounds | The command line has one vCPU, at most 512 MiB, the TEST netdev string, no drive and no socket path. A hung probe is killed at 60 seconds. |
| Zero publication on failure | Each failure from step 2 on publishes no record and discards the earlier receipt. A step 1 deferral changes nothing. |
| `guest/` publication | Symlinked, wrong-mode, wrong-owner or ACL-bearing `guest/` refuses. A record at the old path is ignored. A capture five seconds old refuses. Atomic refresh replaces an expired record. |
| Capture time | The record's time is the earliest sample and equals the idle source capture. |
| Owner activity | An excluded agent unit leaves the timer running. A healthy empty session list accrues idle time. Unavailable or stale session evidence resets it, as do a session start, input, restart or gap. An unclassifiable or unobservable session blocks it. No time is backdated. |

Confinement tests run the shipped unit files under systemd on a disposable hosted
Linux runner with root, because unprivileged tests cannot prove a sandbox:

| Case | Required result |
| --- | --- |
| Denied writes | From inside the unit, creating a file fails in `/tmp`, `/var/tmp`, `/dev/shm`, `/dev`, `/run`, the parent `state_dir` and elsewhere outside `guest/`. |
| Allowed replacement | Atomic create, `fsync` and `rename` inside `guest/` succeed. |
| Same-mount read | The replaced record is read outside the unit by the service reader, with its no-cross-mount resolution. |

Step 6 qualification on Sentinel, under Path A, **unverified on real hardware**:

- the denied-write cases above, and the storage layout records, SQLite files and
  other sockets cannot be opened;
- both peer checks pass with the real capability sets;
- the probe boots, qualifies and exits inside its size and time bounds, and the
  host's QEMU and libslirp give the codes in the slot table;
- ten continuous minutes are reached while an agent session drives the run, and a
  real interactive login or keystroke preempts it;
- no `arxd.service` byte or drop-in changed.

## Consequences

A second root component, a new VM launch and a small new `arxd` endpoint need
their own security review. The publisher can attest host facts that nothing else
in the service can, so a compromised publisher could falsely report idleness or
network results. Its unit queries also let a UID 0 process reach the system bus,
which the file sandbox does not contain. The stage pins, unit checks and sandbox
reduce these risks and do not remove them.

TEST admission is refused for about a minute around each probe, and after a failed
one until a later probe succeeds. A host without 16 GiB beyond the probe's needs,
or whose workload branch is never empty, stops admitting TEST once its receipt
expires. A TEST lease longer than the receipt's remaining validity ends early.
