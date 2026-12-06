# 0097 Atomic Linux TEST cgroup spawn

Status: Proposed for LH-05/06 under [ADR 0092](0092-linux-test-vm-hosts.md).

The custody actor reserves a slot and records durable intent before calling
[`linux_cgroup_spawn`](../../crates/arxd/src/vm/linux_cgroup_spawn.rs). The
actor holds the enrolled ELF and dependency closure, verifies the exact
cgroup2 domain leaf and its limits, and retains both anchors through cleanup.
On Linux x86-64 LP64 GNU and musl, the primitive uses the 88-byte version 2
`clone_args` layout. `CLONE_INTO_CGROUP | CLONE_PIDFD` places the direct child
at birth and returns its original pidfd in the parent. `SIGCHLD` occupies the
separate exit-signal field. Both held execs preserve the same task and direct
parentage. The test-only `CLONE_PIDFD` selector exercises custody and execution
without establishing birth placement.

## Linux boundary

The static ratchet records **two added unsafe blocks**, from 1,209 at
`d44cba01` to 1,211. Rust's standard library has no safe interface for atomic
clone3 cgroup placement with pidfd custody, close-on-exec across the full
descriptor range, or descriptor-only `execveat`. This change enables the
existing pinned rustix `process` feature for safe `waitid`; it adds no crate.

1. The clone block checks for default `SIGCHLD` without `SA_NOCLDWAIT`. The
   `sigaction` query uses zeroed storage and reads only the handler and flags
   after success, since libc may leave other fields partially unwritten.
   The actor owns that policy and excludes broad reapers for the child's lifetime.
   The Linux eight-byte `rt_sigprocmask` mask blocks every blockable signal,
   including libc-reserved signals that libc's mask wrapper can omit. The
   kernel reads 88 aligned, initialized bytes and may write one separate, live,
   exclusively writable `c_int`. The cgroup and exec descriptors stay held.
   The zero return proceeds directly to the divergent exec leaf on the private
   copied stack and descriptor table. Only positive parent success publishes
   and transfers a pidfd, which is adopted once. The mask is restored after
   every parent return from clone3. The fresh bootstrap must normalize its
   inherited dispositions and mask before ordinary launch work.
2. The exec block borrows live, immutable C strings and null-terminated
   pointer arrays prepared before entry. Descriptor duplication with CLOEXEC
   puts every source and the ELF above all unique destinations. Each source's
   access mode must match the plan exactly because duplication preserves it.
   `close_range` marks descriptors from 3 upward with CLOEXEC and `dup3`
   exposes only the declared targets, including deliberate stdio. Inline
   x86-64 syscalls avoid lazy symbol resolution, TLS errno and allocator or
   lock use in the child. A failed range operation, remap or held `execveat`
   exits with status 127 using the Linux `_exit` operation. If a host filter
   denies that exit syscall, an illegal instruction prevents a Rust return.

## Custody and evidence

Preflight refusal or a definitive clone3 error is `NeverCreated`. A crash
without a durable outcome or an inconsistent success is `Unknown`. Preserve
the charge and any original pidfd, close admission on unsupported or denied
primitives, and leave an ambiguous spawn for reconciliation. A positive clone
followed by a failed mask restore likewise retains its pidfd in `Unknown`.
After a definitive clone failure, a separate restore error preserves both
the no-creation result and the actor's signal failure.
The adapter must retain custody through journal errors and keep spawning off
an actor whose signal state became uncertain.

The sole waiter calls `waitid(P_PIDFD, EXITED | NOHANG)` on the original
kernel PID object. An empty result is pending and `EINTR` is retried within the
caller deadline. A matching terminal result is kept in memory for replay;
the adapter must persist the receipt. `ECHILD` without a recorded terminal
result is `LostCustody`. A reopened pidfd cannot recover direct parentage.

The [hosted fixture](../../crates/arxd/src/vm/linux_cgroup_spawn/tests.rs)
uses two held execs and an invalid-FD ioctl probe to distinguish qualifier
`SIGSYS` from the guest's `EBADF`. The optional
`ARX_CGROUP_SPAWN_TEST_DELEGATION` absolute path identifies a disposable,
writable cgroup2 domain. The test creates one child domain, checks the gated
child's membership through its original descriptor, reaps the process and
checks emptiness. It also verifies refusal through a descriptor to the removed
domain. Linux runtime and Sentinel delegated cgroup placement are **unverified
on real hardware** for this change.
