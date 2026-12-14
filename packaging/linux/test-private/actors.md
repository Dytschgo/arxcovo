# Installed Linux TEST actor: M1 placement and interface (private package source)

Status: **package source, not a deployed artifact.** Every row below is
**unverified on real hardware**. Since M1 (ADR 0101, owner 2026-12-11) the actor
is a fixed child of the single `arxd.service` unit. There is no separate actor
unit, and the private package installs none. The private U installer stages the
v3 stage set (`stage-manifest.md`) only.

## Process topology

| Process | Started by | Identity | Entry |
| --- | --- | --- | --- |
| `arxd service run --unit-abi=d2-2` | systemd `arxd.service` | limited-root supervisor in `supervisor` | ordinary service |
| `arxcovo-b1 --unit-abi=d2-2` | the supervisor's held-fd exec into `actor/process` (`CLONE_INTO_CGROUP`) | root attestor, then the drop | Proof 3 Role 3 |
| `arxd b1-actor --unit-abi=d2-2` | B1's final held-fd exec, empty environment | installing owner (non-root), zero capability sets | Proof 3 Role 4 |
| `arxd --linux-test-bootstrap` | the actor's qualifier/guest provider, by `execveat` of the held bootstrap asset | installing owner | `service::linux_test_private_entry` |

The launch controller, B1 and Role 4 bodies and registration are pending
(D2-2 PR C2). Production launch stays closed until then, and TEST stays closed
until B1 and every D2-3 check pass.

The private entries are selected before any Tokio runtime starts, and only for
an exact argv:

- `["linux-test-actor"]` stays reserved but is retired: it refuses with exit `6`
  in every environment and reads no status, environment or socket. Extra
  arguments after it exit `2` (usage). It never selects a Proof 3 role.
- `["--linux-test-bootstrap"]` selects the bootstrap child. fd 0 must be a
  `SOCK_SEQPACKET` socket, and the child consumes a one-use enrollment staged in
  protected installed state bound to fd 0's cookie.

`service status` parsing and output are unchanged (ADR 0093).

## M1 cgroup tree

`arxd.service` sets `Delegate=cpu cpuset memory pids` and
`DelegateSubgroup=supervisor`. Beneath the manager's `ControlGroup` for the unit,
resolved against the verified cgroup2 mount root one component at a time without
following links or crossing mounts, the launch module
(`crates/arxd/src/service/launch/actor_leaf.rs`) creates and pins:

| Node | Owner | Mode | Contract |
| --- | --- | --- | --- |
| `<unit>` | root | searchable | no processes; `cgroup.subtree_control` exactly `cpu cpuset memory pids`, read back |
| `<unit>/supervisor` | root | | the main PID; never changed by the launch |
| `<unit>/.control` | root | | PID 1's post-stop; never changed by the launch |
| `<unit>/actor` | root | `0711` | internal node; the same four controllers, read back; equal effective CPU and memory-node sets |
| `<unit>/actor/process` | root | `0700` | the stage's `actor_leaf`: an empty, childless `domain` with no subtree controllers before birth |
| `<unit>/actor/workloads` | root, then installing owner | `0700`, then `0711` | the delegated workload branch |

Custody has two phases. Preparation creates, pins and verifies the tree with
every directory and control file root's and no owner grant, so root control
holds through B1 birth and final Role 4 authentication. Only after that does the
C2 controller hand over the workload branch. The owner then receives exactly the
`cgroup.procs`, `cgroup.threads` and `cgroup.subtree_control` of
`actor/workloads`, `actor/cgroup.procs` (the common-ancestor file the kernel
requires for an actor-to-workload move) and, last, the `actor/workloads`
directory itself. Every granted file is opened through the same constrained
resolution as other operations and checked for the pinned mount and device
before its owner changes on that handle; a refused preflight check, before the
first ownership change, changes nothing. A failure after the first `fchown` can
leave partial grants: the handover then returns the held tree with its refusal
for teardown only. The unit root, `actor`, `actor/process` and all their other
control files stay root's, so the owner never holds a mutable parent of the
actor's leaf.

The packaged `UMask=0077` makes every new cgroup directory `0700`, and the
supervisor has no DAC override or read-search capability. Each created
directory's mode is therefore set on its held handle and read back: `actor`
gives search only, so the owner reaches its grants; `workloads` stays root's
`0700` while the supervisor looks up its files, and after handover keeps other
search so the supervisor can re-verify the delegation without read or write
access. The service umask and capabilities are unchanged. Because
`actor/cgroup.procs` also lets the owner move the actor into a workload leaf,
exact live membership and exclusivity are checked at registration and every use
(PR C2/C3); a held directory alone proves neither. An existing `actor` subtree
refuses and is never adopted. Teardown writes the root-owned `actor/cgroup.kill`
through the held pin, drains the pidfds and requires recursive `populated 0`. The
supervisor never removes a directory in the delegated space; `KillMode=mixed`
and the manager's teardown are backstops only. Shared R4 and M3 hierarchy setup
keep `+memory +pids`.

## Retired actor unit

The former `arxcovo-linux-test-actor.service` template (`User=` owner,
`Delegate=cpu cpuset memory pids`, `DelegateSubgroup=actor`) is withdrawn. Its
controller delegation moved into the sibling `actor` subtree above. A host that
still has it installed must remove it through the private U installer's
attributable restore before restaging.

## Actor entry exit codes

| Code | Meaning |
| --- | --- |
| `2` | argv starts with `linux-test-actor` but is not exactly that word |
| `6` | refused: the exact retired `linux-test-actor` vector |

## Service-actor protocol (`service/linux_test_installed/protocol.rs`)

The protocol is a stream on `/run/arxcovo/installed/service/actor.sock`. It is
separate from ARXQ and MCP.

1. The service writes a 48-byte preamble: challenge[16], installation[16] and
   boot[16].
2. Every message after that is a 4-byte big-endian length followed by one frame.
   - The length must be within `146..=1170`.
   - The frame has a 146-byte header: `ARXA`, version `1`, verb, two zero
     bytes, sequence u64, challenge, installation, boot, invocation,
     transaction, operation, attempt, writer generation, expected revision,
     `CLOCK_MONOTONIC` deadline in milliseconds, and body length u16.
   - The body is at most 1024 opaque bytes.
3. Each side holds one `Session` per connection and accepts a frame only if:
   - the binding is the exact one it authenticated;
   - the sequence is strictly the next one;
   - the verb belongs to the peer's role;
   - the deadline is still live;
   - the peer has at most 8 outstanding requests.

Verbs:

| Value | Verb | Sender | Reply? |
| --- | --- | --- | --- |
| 1 | Hello | actor | no |
| 2 | Challenge | service | yes |
| 3 | HelloProof | actor | no |
| 4 | Enrolled | service | yes |
| 5–9 | Reserve, Commit, QualifierStep, Prepare, Cleanup | service | no |
| 10–14 | GuestStart, GuestStop, GuestForce, GuestRecover, GuestDispose | service | no |
| 15–17 | Grant, Revoke, Reconcile | service | no |
| 18–22 | Status, Observation, ClosureReport, RevokeAck, Refused | actor | yes |

Current build: the actor sends `Hello` and answers every service request with
`Refused`. No actor effect is composed yet.

## Service-side peer authentication and enrollment record

The current dormant route authenticates an actor connection from kernel facts:

- `SO_PEERCRED` pid, uid and gid equal the installing owner;
- the pid is distinct from the service;
- the start time is read from `/proc/<pid>/stat`;
- the single cgroup v2 path is checked against a placement only a registered M1
  launch can supply. The stage's relative `actor_leaf` is never a path or prefix,
  so the stage-composed route refuses before binding.

PR C3 replaces this check with equality to the held actor leaf and the registered
original child pidfd, birth and launch ID (ADR 0101).

On success the service writes `/run/arxcovo/installed/owner-enrollment.v1`:

- 364 bytes, magic `ARXENRL1`;
- owned by root:root, mode `0440`, one link, and an exact access ACL granting
  read to the enrolled UID;
- written atomically: an exclusive temporary, complete ACL and identity readback, file sync,
  rename, then a parent sync and named-inode readback.

The issuer (`owner_custody::native::scope`) accepts only mode `0400` or `0440`.
The record field order is in `stage-manifest.md`.

The manager provisions `/run/arxcovo/installed` as root:root `0755` and
its `runtime` child as the owner and primary group with mode `0700`.
Bootstrap handoffs and guest endpoints use that owner runtime. The service
keeps `service` root:root `0710` with no default ACL and creates
`service/actor.sock` root:root `0620`. The access ACL grants the enrolled
UID traversal on the directory and write permission on the socket. The
owning group has no access.

Ordinary readiness precedes any TEST open. The stock activation closes its
actor launch slot during credential bootstrap. The private M1 launch and B1
registration are pending in the ADR 0101 handshake implementation; v1 stores no
listener descriptor in PID 1. Both listener roles must qualify for the
installed journey.

## Unverified on real hardware

- `Delegate=cpu cpuset memory pids` under systemd, the `DelegateSubgroup`
  placement and the M1 tree, ownership and `cgroup.kill` teardown.
- `SO_PEERCRED`, pidfd and cgroup checks on the real socket.
- Bootstrap exec from the qualifier and guest providers.
- KVM and QMP.
- Owner enrollment record readback by the issuer.
