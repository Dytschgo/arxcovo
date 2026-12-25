# 0105: Simple VM mode

Status: owner-directed, 2026-12-25. Linux x86-64 only.

The owner decided to get one real VM running first and to make it safe
afterwards. The strict Linux path (ADRs 0092 to 0104) is not finished and still
refuses every VM. Bending it would have meant weakening its admission checks,
so simple mode is a separate, small path beside it.

## What it is

A foreground `arxd`, run by the owner's ordinary login, that offers one
throwaway Ubuntu 24.04 VM at a time through five MCP tools:
`simple_vm_create`, `simple_vm_status`, `simple_vm_run`, `simple_vm_run_status`
and `simple_vm_delete`.
The code is in `crates/arxd/src/vm/simple/`. It reuses the local socket with its
token login and framing, the VM resource policy, the seed image writer, and the
guest agent binary with its frame codec. It does not use the strict path's store,
controller, tools or delete fence, and none of those changed.

## How it is switched on

Both are required; neither exists by default:

- the command line `arxd --simple-vm-mode --config FILE`, and
- `"simple_vm_mode": {"enabled": true, ...}` in that private file, with the
  paths of QEMU, the firmware, the image and the guest agent.

Every other start path refuses such a file, and this one refuses any other
file. It also refuses to run as root.

## What it enforces

- **Host:** one VM, 2 to 4 vCPUs, at most 4 GiB RAM, a 20 GiB sparse disk, and
  at most 4 hours before the VM is stopped and removed. The policy's RAM reserve
  and free-disk floor apply first. No setting raises these limits. QEMU runs
  with its seccomp sandbox and ends with `arxd`, even if `arxd` is killed.
- **Data:** every file lives in `STATE/vms/<random id>`. Removal reaches that
  directory only through a held descriptor, needs this mode's own record in it,
  follows no link, unlinks a fixed list of names and never recurses. Anything
  unexpected stops the removal before the first unlink.
- **Network:** the VM has no network card. Nothing listens on TCP or UDP; MCP
  uses a private Unix socket and a token.
- **Image:** one Ubuntu release, pinned by size and SHA-256 and checked at each
  start. It is attached read-only.

## What it does not protect against

- Any program running under the same login. It can read the token, change the
  files, or replace QEMU and the guest agent, which are not pinned.
- A guest that escapes QEMU. It would hold the login's rights, limited only by
  QEMU's seccomp filter. There is no separate account, cgroup limit or sealed
  asset.
- Disk or CPU contention within the limits above.

It is a tool for the owner's own experiments, not for hostile workloads, and no
output or document may call it isolated in the strict path's sense.

## Later

Outbound internet as an explicit option, files in and out, several VMs, and a
Windows port (only `launcher.rs` and the socket types are Linux-specific). The
strict path stays the default and the goal for real use. Each of these is its
own decision.

## Amendment, 2026-12-25: root and longer commands

Owner-directed, as the next step of simple mode.

- **Root inside the VM.** `simple_vm_run` takes `as_root`, false by default.
  True runs the script as UID 0 with `HOME=/root`; false runs it as `nobody`
  with no new privileges, as before. The boundary is the VM, not the guest
  account: root there gains nothing on the host, but it gives a hostile script
  more ways to attack QEMU, whose escape is already named above.
- **Limits.** A command may run for 1800 seconds and hold 1024 processes. It
  still ends with everything it started, by `cgroup.kill`. A root script can
  leave that cgroup on purpose, for example by starting a systemd service; such
  a process lives until the VM ends. The VM's own lifetime is unchanged.
- **Its own guest service.** The seed starts `arx-guest serve-simple-virtio`
  from its own unit. It speaks its own messages, all tagged `Simple…`, over the
  same port and frame codec, so neither protocol accepts the other's frames.
  `serve-virtio`, guest protocol v1 with its 120 seconds and 32 processes, and
  the strict unit are unchanged. If the supervisor ends for any reason, the VM
  powers off, so the host never waits out a long limit for a lost guest. The
  configured `guest_agent` must be built from this version or later.
- **Polling.** A thread of its own runs each command. `simple_vm_run` replies
  with the result if it arrives within `wait_seconds` (60 at most), and
  otherwise with `status: running`, a `run_id` and the output so far.
  `simple_vm_run_status` waits and reports in the same way. The VM keeps one
  record, the latest, until the next command or its removal. A second command is
  refused with the `run_id` of the first. Deleting the VM or stopping `arxd`
  does not wait for a command.
