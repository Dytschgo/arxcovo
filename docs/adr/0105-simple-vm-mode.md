# 0105: Simple VM mode

Status: owner-directed, 2026-12-25. Linux x86-64 only.

The owner decided to get one real VM running first and to make it safe
afterwards. The strict Linux path (ADRs 0092 to 0104) is not finished and still
refuses every VM. Bending it would have meant weakening its admission checks,
so simple mode is a separate, small path beside it.

## What it is

A foreground `arxd`, run by the owner's ordinary login, that offers one
throwaway Ubuntu 24.04 VM at a time through four MCP tools:
`simple_vm_create`, `simple_vm_status`, `simple_vm_run` and `simple_vm_delete`.
The code is in `crates/arxd/src/vm/simple/`. It reuses the local socket with its
token login and framing, the VM resource policy, the seed image writer, and the
guest agent with its protocol. It does not use the strict path's store,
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

Root inside the VM, longer runs, outbound internet as an explicit option, files
in and out, several VMs, and a Windows port (only `launcher.rs` and the socket
types are Linux-specific). The strict path stays the default and the goal for
real use. Each of these is its own decision.
