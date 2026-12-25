# 0105: Simple VM mode

Status: owner-directed, 2026-12-25. Linux x86-64, and Windows x86-64 as amended
below.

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

Outbound internet as an explicit option, and several VMs. The strict path stays
the default and the goal for real use. Each of these is its own decision.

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

## Amendment, 2026-12-25: files in and out

Owner-directed, as the next step of simple mode. Two more tools,
`simple_vm_copy_in` and `simple_vm_copy_out`, copy one file of at most 64 MiB.

- **Off by default.** Both refuse unless `simple_vm_mode.transfer_dir` names one
  existing directory. It must be as private as `state_dir`, apart from it and
  from the installed service, and must not contain anything `arxd` itself uses.
- **Host paths.** A caller gives only a relative path. Each component is opened
  from a held descriptor without following links, so no name leads outside.
  Replies never contain the directory's own path. A copy out is written to a
  temporary file, checked, and only then renamed. It replaces a regular file
  only with `overwrite`, and never a directory or a link. The policy's free-disk
  floor applies to the directory's filesystem.
- **Guest paths.** Each transfer runs in a short-lived process inside the VM:
  as `nobody` with no new privileges, or as root with `as_root`. The guest's
  kernel therefore decides what it may read or write. Only regular files are
  read. A copy in appears whole, with its mode, or not at all.
- **Protocol.** Files travel over the existing agent port in chunks of 16 KiB, as
  further `Simple...` messages. Both sides check the size and the SHA-256, and
  the host enforces the limit whatever the guest claims. A refusal, such as a
  denied path, is an answer and leaves the VM running. A transfer still going
  after 45 seconds is given up; if the guest does not answer at all, the VM
  is removed.
- **One at a time.** A transfer and a command exclude each other. Deleting the
  VM or stopping `arxd` ends a transfer and removes its temporary file. If
  `arxd` is killed, a `.arxcovo-*.part` file can stay in the directory.

The configured `guest_agent` must be built from this version or later. An older
one treats a transfer as a protocol error, which ends the VM.

What comes out of a VM is data from an untrusted machine. The transfer limits
where it lands and how large it is, not what it contains.

## Amendment, 2026-12-25: Windows

Owner-directed, as the next step of simple mode. The same mode, tools, limits,
image, seed and guest agent, on Windows x86-64 with QEMU and WHPX. Linux is
unchanged. Only `launcher/` and `dir/` have a file per platform; the rules about
what may be created, replaced and removed are shared.

- **Login.** It runs as the owner's ordinary login (`current_user`, ADR 0029)
  and refuses an elevated administrator or service token, as Linux refuses root.
- **QEMU's end.** QEMU is created inside a Job Object that kills its members when
  the last handle closes, and only `arxd` holds one. So QEMU ends with `arxd`,
  even if `arxd` is killed. The next start removes the files.
- **MCP** uses a named pipe for this login instead of a Unix socket, and the
  same token.
- **The agent's three ports** are named pipes too, with the VM's random ID in
  their names. QEMU creates its own pipes with default access rights, so `arxd`
  first creates each name with rights for this login only and no network access.
  Windows applies the first instance's rights to every later one. Nothing listens
  on TCP or UDP.
- **Files.** Each path component is opened relative to a held handle, and a
  junction or link is refused. Private means an access list with only this login
  and the system. A transfer also refuses names that Windows reads as something
  else: drives, alternate streams, device names, and names that end in a dot or a
  space. `state_dir` and `transfer_dir` must be on local NTFS volumes.
- **QEMU's messages** contain host paths there, so they appear only in `arxd`'s
  terminal. A tool reply about a failed VM has the guest's console.

What Windows lacks: QEMU has no seccomp sandbox there, so a guest that escapes
QEMU holds the login's full rights. The Job limits only its lifetime.

## Amendment, 2026-12-25: outbound internet

Owner-directed: off by default, and a caller can switch it on for one VM with
`internet: true` in `simple_vm_create`. Without it nothing changes: no extra
port, no proxy on either side, and no trace of one in the seed. Creation and
status replies say which kind of VM it is.

It works on Linux and, since the follow-up described at the end of this
amendment, on Windows.

- **Still no network card.** `-nic none` stays on every VM. A VM with internet
  gets a fourth virtio port, `org.arxcovo.simple.egress.0`. In the VM,
  `arx-guest` offers an HTTP proxy on `127.0.0.1:3128` and carries each
  connection over that port. `arxd` ends the port and makes the connections. On
  the host nothing listens on TCP or UDP, as before.
- **What works.** `CONNECT` for HTTPS and plain HTTP requests, to ports 80 and
  443 only. The seed and the agent set the usual proxy variables and apt's
  proxy, so programs that honour them need no setup. Anything else, such as
  DNS, SSH, ping, UDP and a program that ignores the proxy, has no way out. A
  plain HTTP upload without a `Content-Length` is refused with 411.
- **Public addresses only.** The host looks each name up itself, before it
  connects. If any of its addresses is not public, the whole request is
  refused, and the connection goes to an address that was checked, never to the
  name again. The resolver gets the full name and tries no search domain of the
  home network. For IPv4 the strict path's frozen deny list applies: private,
  CGNAT, loopback, link-local, multicast and reserved ranges. For IPv6 only
  `2000::/3` passes, without 6to4, Teredo, documentation and protocol ranges.
- **The home's own public addresses.** At home, IPv6 gives this host and its
  neighbours public addresses. So the networks of the host's own interfaces are
  refused as well, and for IPv6 the /48 around each of its addresses. If the
  host's addresses cannot be read, everything is refused.
- **Plain HTTP requests** are parsed strictly and rewritten: one request per
  connection, `Host` taken from the request line, no user name, and no
  `Proxy-` or other hop-by-hop headers. A refusal is a bare 403, 400, 411 or
  502 and names no address.
- **Bounds.** 64 connections at a time, each with at most 256 KiB waiting in
  either direction, so a slow one neither stops the others nor fills memory.
  15 seconds for a request head and for connecting, 2 minutes without traffic.
  Commands and file transfers have their own port and never wait for downloads.
  Deleting the VM or stopping `arxd` waits for no connection.

What this does not cover:

- The host does not know its router's public IPv4 address. If the router
  answers on that address from the inside, on port 80 or 443, a VM with
  internet can reach what it shows there.
- Whatever is in such a VM, including files copied in, can be sent anywhere on
  the internet, and its traffic comes from the owner's address.

The configured `guest_agent` must be built from this version or later. With an
older one, a VM created with `internet: true` has no proxy.

**On Windows** the policy, the proxy and the guest are the same. What differs:

- **The port** is a fourth named pipe, reserved for this login like the other
  three, and only made for a VM with internet access.
- **Waking QEMU.** QEMU on Windows looks at its pipes and then sleeps until
  something else happens. In an idle VM that took up to 9 seconds, long enough
  to lose replies. So for such a VM QEMU's stdin is a pipe from `arxd` instead
  of `NUL`, its console has `mux=on`, and `arxd` follows each write to the
  egress pipe with the bytes `Ctrl-A` and `.`. They end that sleep. QEMU's
  multiplexer takes them as an escape sequence without a meaning, so they never
  reach the VM.
- **Never leaving QEMU waiting.** QEMU stands still while nobody reads what it
  writes. So the thread that reads the pipe never writes to it, and if the guest
  breaks the protocol, `arxd` reads on and discards until QEMU is gone.
- **The host's own addresses.** The list of interfaces that Linux uses lacks, on
  Windows, adapters without a hardware address, such as a VPN's. The addresses
  that Windows gives for an empty host name are added. If either source fails,
  everything is refused. For a VPN's public IPv4 address only that address is
  refused, not its subnet, because the second source has no prefixes.
