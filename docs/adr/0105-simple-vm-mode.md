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

## Amendment, 2026-12-25: one static VM

Owner-directed: off by default. The owner can configure one VM that is kept, for
static sites, web apps and Docker Compose services. Without
`simple_vm_mode.static_vm` nothing changes: no directory, no port, no listener.

```json
"static_vm": {
  "name": "apps", "vcpus": 4, "memory_mib": 4096, "disk_gib": 40,
  "internet": true, "auto_start": true,
  "forwards": [{"listen": "127.0.0.1:8080", "guest_port": 8080}]
}
```

Only `name` is required. The other defaults are the values above, except that
`internet` is false and there are no forwards. Limits: 2 to 8 vCPUs, 1 to 8 GiB
RAM, a disk of 20 to 100 GiB, 16 forwards. No tool can change any of it.

- **On Linux and, since the amendment of 2026-12-26 below, on Windows.**
- **Kept.** Its files are in `STATE/static/<name>`, outside everything that is
  swept or deleted. The first start makes a random ID, the disk and the firmware
  variables; later starts use them again, also after `arxd` was killed. The disk
  holds the differences from the pinned image, so the record names that image
  and another one is refused. `disk_gib` counts only when the disk is made.
- **No-delete fence.** `simple_vm_delete` refuses the static VM, running or not,
  and no code path removes its disk, variables or record. Only the owner can, by
  hand. Three new tools show, start and stop it: `simple_vm_static_status`,
  `simple_vm_static_start` and `simple_vm_static_stop`. Running scripts and
  copying files work as in a throwaway VM, with the static VM's `vm_id`.
- **Orderly end.** To stop it, `arxd` hangs up the agent's port. The agent then
  ends, even in the middle of a script, and its unit powers the VM off, so
  services stop and file systems are written. A service that hangs is killed
  after 15 seconds, and after 20 the machine is switched off. Stopping `arxd`
  does the same.
- **Every boot** renews the agent, its unit and the proxy settings from the
  seed, through cloud-init's `bootcmd`, before the agent starts. What cannot be
  written, for example because the VM's disk is full, stays as it was. The
  instance ID never changes, so nothing that belongs to the first boot runs again.
- **Beside a throwaway VM.** Each of the two is admitted as if the other had
  already taken all the vCPUs, memory and disk it may. So the 16 GiB RAM reserve,
  half of the CPUs and the 50 GiB disk floor hold for both together.
- **Inbound connections, private only.** The VM still has no network card. While
  it runs, `arxd` listens on the configured addresses and carries each
  connection over a fifth virtio port, `org.arxcovo.simple.ingress.0`, to
  `127.0.0.1:<guest_port>` in the VM. It uses the egress port's transport and
  limits, except that a connection open in both directions may be silent for any
  time. An address must be loopback, RFC 1918, `100.64.0.0/10` or `fc00::/7`, so
  no configuration can publish anything by itself. Tool replies name the ports
  but never the addresses.
- **Docker.** With `internet: true`, the Docker daemon gets the proxy too, so
  `docker pull` works.

What this does not cover:

- **Root inside the VM can erase what is in it.** The fence protects the VM and
  its disk file, not the data from an agent's own script. There are no backups or
  snapshots.
- Anyone who can reach a configured address can use the service behind it.
  `arxd` checks no login and adds no TLS.
- A reboot inside the VM ends as `stopped`; start it again with the tool.
- If `arxd` is killed, that is a power cut for the VM. What its programs wrote in
  the last half minute without syncing it can be lost. This includes Docker's
  record that a new container runs, so such a container may stay down.
- The agent and the VM end together. If a script breaks the agent, or a transfer
  gets no answer, the static VM stops, with everything it serves.
- The VM cannot reach a time server. It takes the host's time when it starts.
- If a listen address is taken or missing, for example because a VPN is not up
  yet, or the host lacks free memory at that moment, the VM does not start and
  says so. `arxd` does not try again by itself.
- Containers do not get the proxy by themselves. A container or an image build
  that needs the internet needs host networking and the proxy variables.
- With `internet: true`, Ubuntu's timed updates are off, as in a throwaway VM.
  Updating the kept system is up to its users.

The configured `guest_agent` must be built from this version or later.

## Amendment, 2026-12-26: images that the owner has pinned by name

Owner-directed: off by default. Beside the pinned Ubuntu release, the owner can
name up to 8 images of their own, for example a machine with t3os on it. Without
`simple_vm_mode.images` nothing changes, and the Ubuntu image stays the default.

```json
"images": {
  "t3os": {"path": "/srv/images/t3os.qcow2", "sha256": "<64 lowercase hex digits>"}
}
```

- **Names.** 1 to 32 of `a-z`, `0-9` and `-`, without `-` at either end.
  `default` is reserved.
- **Checked at each start of `arxd`,** before any VM starts. The path must be
  direct, not a link, and outside `transfer_dir`, as for every other file that
  `arxd` uses. The whole file must have exactly the configured SHA-256, or
  `arxd` does not start. Large images make the start slower.
- **One self-contained qcow2 file, version 3.** One that names a backing file or
  an external data file is refused, because QEMU would open that file too and
  nothing pins it. So are encrypted and damaged images.
- **The disk must be large enough.** The image's virtual size may be at most 100
  GiB, and never more than the disk of the VM, which would cut its end off. A
  throwaway VM keeps its 20 GiB, so a larger image is refused there and only the
  static VM can use it, with a `disk_gib` that is large enough.
- **Choosing one.** `simple_vm_create` takes `image`, a configured name and never
  a path. `simple_vm_status` lists the names. For the static VM only the owner
  chooses, with `static_vm.image`. No tool reply contains the path of an image.
  For that, QEMU's own messages now stay in `arxd`'s terminal on Linux too.
- **A static disk stays with its image.** Its record has the image's SHA-256.
  With another image, or another release of the same one, the static VM does not
  start and its disk is left as it is. Until the first start has made the disk,
  the owner can still change the image.

The image is not changed for this mode, so it has to fit already. It must be
x86-64 and boot with UEFI. It needs systemd 251 or later, and cloud-init that is
switched on, has not run before (`cloud-init clean`) and accepts the `NoCloud`
seed. An installed system often has cloud-init switched off or fixed to another
source; then the agent never starts, and the VM is given up after 4 minutes.

What this does not cover:

- The digest says that the image is the one the owner chose, not that it is
  harmless. The limits of the VM are the same as for Ubuntu.
- **Secrets in an image.** Everything in it, such as login keys or a VPN key from
  its installation, can be read by any agent that starts a VM from it.
- An image that is changed while `arxd` runs is noticed only at its next start.
- The accounts and services that an image brings along stay. With no network card
  they cannot be reached from outside, except through the static VM's `forwards`.

## Choosing an image before a VM starts (2026-12-26)

`simple_vm_images` lists what a throwaway VM can start from, so that no VM is
booted only to see what is in an image. It takes no arguments, reads no file,
starts nothing, and also answers while a VM runs. `simple_vm_status` is as before.

- **What to pass on.** `create_arguments` is `{}` for Ubuntu 24.04, which means
  "leave `image` out", and `{"image": "<name>"}` for a configured image. There is
  no image called `default`.
- **Size.** `fits_throwaway_vm` is the answer of the check that `simple_vm_create`
  itself makes against the 20 GiB disk. An image that does not fit has no
  `create_arguments`. `disk_gib` is the image's virtual size, rounded up to whole
  GiB. `arxd` reads this size when it checks the file. It omits the size for
  the built-in Ubuntu image.
- **Tools.** The owner may declare up to 32 tools per named image.

  ```json
  "t3os": {"path": "...", "sha256": "...", "tools": ["git", "node", "python3.12"]}
  ```

  A name has 1 to 32 of `a-z`, `0-9`, `+`, `-`, `.` and `_` and starts with a
  letter, so it cannot be a path or an IP address. Duplicates and an empty list
  are refused. The reply marks these names `owner_declared`. Without `tools`, and
  for Ubuntu, `not_declared` means the available tools are unknown.
- `arxd` trusts the owner’s list. Review it whenever the image digest changes.
- The reply omits file paths and digests. `vm_architecture` describes the VM
  (x86-64). The image architecture remains unchecked.

Without `tools` a configuration means what it did. An older `arxd` refuses one
with `tools`, so remove them before going back.

## Amendment, 2026-12-26: the static VM on Windows

Owner-directed: the static VM and its private inbound connections, also on
Windows with WHPX and with an image of the owner's. The configuration, tools,
limits, seed, guest agent, no-delete fence and the rule that a disk stays with
its image are those of the two amendments above. Without `static_vm` nothing
changes.

- **Files** are in `STATE\static\<name>`, opened relative to held handles as
  for a throwaway VM: no link or junction is followed, and only this login and
  the system have access. The name must not be that of a Windows device, such
  as `con`.
- **Loopback only.** `listen` must be `127.0.0.1` with a port from 1024. Other
  loopback, home network and VPN addresses, which Linux allows, are refused when
  the configuration is read and again when the port is opened. No other program
  can bind over the port. Nothing here needs a firewall rule or an elevated
  login. A client is always a program on this host, so there is no keep-alive;
  the limits on connections and on silent ones are those of Linux.
- **The port** is one more named pipe with the VM's random ID in its name,
  reserved for this login like the others. As for the egress port, `arxd` wakes
  QEMU after each write, and reads on until QEMU is gone, because a VM that
  nobody reads from stands still and could not shut down.
- **Shutting down.** QEMU on Windows does not tell the guest that a pipe was
  closed, so hanging up is not enough there. For the static VM only, QEMU has a
  monitor behind the console's multiplexer. It takes input from nothing but the
  stdin pipe that `arxd` holds, and `arxd` uses it only to press the VM's power
  button. For a guest that ignores the button, as a desktop may, `arxd` also
  sends the agent a frame that ends it, and its unit powers the VM off. A guest
  that ignores the button while a script runs is switched off after 20 seconds.
- **Beside a throwaway VM.** What each VM has already taken is QEMU's working set
  and the disk file's allocated size.

## Amendment, 2026-12-26: a longer lifetime for a throwaway VM

One more tool, `simple_vm_extend`, takes a throwaway VM's `vm_id` and
`lifetime_seconds`. The default of 1 hour, the limit of 4 hours and the
configuration are unchanged.

- **A total, not an addition.** `lifetime_seconds` counts from the VM's creation.
  So a repeated call changes nothing, and no number of calls gets a VM past 4
  hours. A smaller total than the present one is refused.
- **Two clocks.** The wall clock and the monotonic clock both count from the
  creation, and whichever ends first ends the VM. `simple_vm_status` shows the
  present total and the smaller of the two remainders.
- **Never back from the end.** An extension, the expiry and a deletion take the
  same lock. A VM that has expired, is stopping or is gone is refused, even if
  its thread has not noticed yet or a clock is set back afterwards.
- **Nothing in the VM notices.** Its ID, its files, and a running command or
  transfer stay as they are. A command keeps its own limit.
- **Not for the static VM,** which has no lifetime. The strict path is unchanged.

## Reading the live serial console (2026-12-26)

`simple_vm_console` takes the `vm_id` of a throwaway or static VM. It returns
that ID, the VM's `state`, the latest serial `text` and a `truncated` flag.
This lets the caller diagnose a stalled boot while the agent is starting.

- **Early.** It works from the moment QEMU has attached its ports, long before
  the agent answers. In the short time before that, the text is empty.
- **Reading only.** `arxd` already keeps the last 64 KiB of the console in
  memory. The tool copies that and sends nothing to QEMU, the guest or its agent.
  So it works beside a command or a file transfer, and when the agent is stuck.
- **Only a VM that starts or runs.** One that was told to stop, is stopping or
  has ended is refused, and so is any other ID. Each start has its own console,
  so the static VM, which keeps its ID, never shows the text of an earlier run.
- **Only what the guest wrote.** QEMU's own messages go to stderr, can contain
  host paths, and stay in `arxd`'s terminal. For the static VM on Windows, QEMU's
  monitor shares the console's output once `arxd` presses the power button. So
  the text is copied under the lock that also holds the VM's state, and `arxd`
  closes live reads and saves any failure log before it switches to the monitor.
- **Bounded.** Terminal control characters are replaced, and the reply has the
  same limit after encoding as one output stream of a command. The oldest text
  is left out first, and `truncated` says so.

Treat serial output as untrusted guest data. The configured agent can read any
secrets that guest programs print there. Images that send kernel messages
elsewhere may show little beyond the firmware.

## Checking a static service (2026-12-26)

The owner can add one optional `health_check` to `static_vm`. The chosen
`guest_port` must already appear in `forwards`. Omit the setting to disable
checks. Remove it before reverting to an older daemon.

```json
"health_check": {"guest_port": 8080, "path": "/healthz"}
```

The path starts with a single slash and allows at most 256 ASCII characters.
Its segments can contain letters, digits, `-`, `.`, `_` and `~`. Empty interior
segments, `.` and `..` segments, queries and fragments are refused.

`simple_vm_static_health` takes no arguments. Each call sends one HTTP GET
through the current boot's existing ingress connection. It opens no host
socket and runs no guest command. Choose a read-only endpoint. Redirects are
never followed.

- The response includes only `status` and the numeric `http_status`. A 2xx
  response is `healthy`. All other responses and timeouts are `unhealthy`.
  Without a valid status line in the first 1,024 bytes, the code is null.
- If the VM stops, restarts or loses its link, the check returns an error.
  A busy or unavailable check also leaves service health unknown.
- Only one check may use the link at a time. Admission leaves a slot for
  ordinary clients. The response deadline is five seconds, with up to another
  half second for stream cleanup. A blocked writer keeps the check slot until
  it finishes or the VM disconnects.

The result describes this endpoint at the time of the call. It cannot prove
that other clients can reach the service. No result stops or restarts a VM.

## Recent calls in simple mode (2026-12-26)

`simple_vm_activity` shows the authenticated agent its own completed tool
calls, newest first. The local transport supplies the caller's identity.
The tool accepts no identity argument and returns no account name. Simple
mode still permits exactly one configured agent.

Each entry records a sequence number, completion time, kind, recognized tool
name and outcome. An `ok` call can still report a nonzero script exit code.
A `failed` call began work and may have had an effect. Rejections use
`refused`, `invalid_arguments` or `unknown_tool`.

The log keeps up to 1,000 actions, 200 rejections and 200 reads per caller.
Polling and rejected calls cannot displace actions. Set `include_reads` to
include successful reads. The default page size is 20. Set `limit` from 1
to 50 and pass `next_before_id` as `before_id` to continue to older pages.

Restarting `arxd` clears the history and resets numbering. The reply includes
`since` and `retention` to make that limit visible. No arguments, paths, VM IDs,
guest output, errors or unknown tool names are retained. Automatic events
such as expiry stay outside this call history. The strict activity store
remains separate.

## Show simple VMs on the same computer (2026-12-26)

The owner chose local IPC for the read-only list. Simple mode and the regular
dashboard stay in separate foreground processes under the same ordinary
login. Both must opt in. They use a dedicated named pipe on Windows or a Unix
socket on Linux. Each end checks the login of its peer. The dashboard never
receives the agent's token, and the simple daemon accepts no request bytes
on this endpoint. There is no new TCP listener.

The existing dashboard must listen on loopback and require its usual session.
The installed service cannot use this connection. The dashboard reads a fresh
snapshot for each request. It never adds these VMs to its catalog or offers
actions on them. See [the configuration and API](../dashboard-api.md#simple-vms).
