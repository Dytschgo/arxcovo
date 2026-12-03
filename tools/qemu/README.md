# Arxcovo QEMU public egress

The Windows x64 build for ADR 0064 takes a single policy path in the
`arx-public-egress` property of a `-netdev user` backend. E1b owns policy
custody and boot admission. Pass the custodied path as a QEMU keyval string
(double any comma in the path). The static recipe uses IPv4 only, the
10.0.2.0/24 synthetic subnet and its 10.0.2.2 gateway and 10.0.2.3 DNS alias.
It supplies one TCP forward from 127.0.0.1 in the lease range 49152–49215 to
10.0.2.15:443.

## Policy v1

The policy is ASCII with LF line endings and a final LF. The file is at most
32 KiB. It has the following fields in order, with no spaces or blank lines.
Angle-bracketed values are placeholders.

```text
version=1
interface_index=<nonzero canonical Windows IPv4 interface index in decimal>
interface_luid=<nonzero canonical Windows interface LUID in decimal>
source=<canonical IPv4 address>
gateway=<canonical IPv4 address>
deny=<canonical IPv4 CIDR>
fingerprint=<64 lowercase hex digits>
```

Repeat `deny=` zero to 512 times before the fingerprint, with each prefix
appearing once. Prefixes are in the range 1–32 with host bits clear. Include
the enrolled host, LAN, VPN, router and public hairpin inventory. The compiled
special-purpose table, the synthetic subnet, and the captured Windows interface
addresses and on-link prefixes also apply. The fingerprint is SHA-256 over all
bytes preceding the fingerprint line, including the LF of the preceding line.
The supervisor is responsible for authenticating this digest against its held
enrollment and verifying the file's path and custody. A digest inside the file
checks format and integrity by itself.

An enrollment must cover the entire site's reachable host, LAN and hairpin
inventory for the boot, including dormant adapters and public-numbered LANs.
Windows route selection and the socket operation are separate calls.

## Policy v2 (ADR 0087)

Version 2 first shipped in the retired `11.1.3-arx-egress-3` build, made from
[arxcovo-public-egress-v2.patch](arxcovo-public-egress-v2.patch). The
current `11.1.3-arx-egress-4` build also accepts version 1 artifacts and
applies the same version 1 policy rules as E1a. The E1a build (`11.1.3-arx-egress-2`, [receipt](public-egress-receipt.json))
stays pinned for version 1 and refuses version 2.

```text
version=2
mode=<open|public_only>
interface_index=<as in version 1>
interface_luid=<as in version 1>
source=<as in version 1>
gateway=<as in version 1>
host_port=<optional: canonical decimal 1024-65535, outside 49152-49215>
deny=<as in version 1, zero to 512 times>
fingerprint=<as in version 1>
```

- **`public_only`**: version 1 behaviour, with the frozen 15-prefix table,
  the gateway denied, captured host addresses and their on-link prefixes
  denied, and the default-route check on every flow. A failed check latches
  the backend.
- **`open`**: the frozen table shrinks to `0/8`, `127/8`, `169.254/16`,
  `224/4` and `240/4`. Private, CGNAT and other site ranges and the router
  are reachable. The capture denies each host interface address and the
  directed broadcast of each on-link prefix up to /30. It does not deny the
  prefix itself. The enrolled `deny=` inventory and the synthetic subnet
  still apply. Each flow must leave through the enrolled interface index and
  LUID. The check reads the best route over all interfaces with no source
  address. Windows uses the strong host model, so a lookup from the enrolled
  source only considers the uplink's own routes and would hide a more
  specific route on another adapter. It does not need the default route, so
  on-link LAN peers work. A flow routed through another adapter (VPN,
  host-internal switch) or a failed lookup refuses only that flow. The
  socket still binds the enrolled source and sets IP_UNICAST_IF. The
  once-per-second health check still latches the backend and pauses the VM
  when the default route drifts. In open mode it also needs the
  unconstrained default route on the enrolled interface and gateway, so a
  VPN that takes the default route latches the backend. Version 1 and
  `public_only` keep the E1a source-constrained check.
- **`host_port`** (either mode): guest TCP to `10.0.2.2:<port>`, and nothing
  else, is translated to `127.0.0.1:<port>`. The host socket binds
  `127.0.0.1` without the uplink interface binding and needs no route.
  UDP, any other port and `10.0.2.3` stay denied before translation. Every
  host interface address stays denied, so the port is unreachable through a
  host LAN address. A latched fault closes this path too. Host loopback
  translation stays disabled for every other flow.

Arxcovo's production gate still refuses any policy that enrolls a host port
until arxd holds the registry listener (ADR 0087 PR 4). The qualifier still
refuses open and host-port policies until PR 2b.


## Packet and socket enforcement

- IPv4 input admits the enrolled guest address, ordinary TCP and UDP, and
  packets without IP options or fragments. ARP for the gateway still works.
  IPv6, ICMP input, NCSI, guest broadcasts and unsupported protocols are
  dropped before they can take a host socket path.
- Before translation, the whole synthetic subnet is denied. That includes
  the DNS alias at 10.0.2.3 and the gateway or loopback alias at 10.0.2.2.
  The backend also disables the libslirp DNS relay, host-loopback translation,
  DHCP and TCP protocol helpers. The policy profile refuses optional guest
  forwarding, SMB and TFTP. Public DNS uses literal public IPv4 resolvers
  through the same TCP and UDP gates.
- TCP checks the translated peer immediately before the outbound connect.
  The asynchronous zero-byte connect probe, writes and urgent data all
  recheck the peer. UDP looks up sockets by both endpoints. It checks the
  translated peer before connecting
  and before every datagram, and sends through that connected socket. Windows
  filters received UDP datagrams to the socket's connected peer. A VM can
  have one policy backend with at most 256 live UDP host sockets. At capacity,
  new peers are dropped without opening a socket. A failed first send or
  policy refusal releases the new socket immediately. UDP sockets expire
  after 30 seconds without a successful guest send, measured on the host's
  monotonic clock. The frozen table in the patch includes 15 prefixes. Its
  conservative entries cover all of the IETF protocol-assignment block and
  the expired 6to4 relay block.
  [IANA IPv4 special-purpose registry](https://www.iana.org/assignments/iana-ipv4-special-registry/)
- Each outbound socket sets Windows IP_UNICAST_IF and binds the enrolled
  source. Route lookup must return the enrolled interface index and LUID,
  default prefix and next hop. Startup verifies the address and uplink,
  captures current IPv4 interface addresses and on-link prefixes, and
  subscribes to IPv4 route, address and interface changes. A notification,
  failed check or poll error latches the backend closed. The main loop
  rechecks uplink health and closes outbound flows and requests a VM pause
  on a fault. [Windows route lookup](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getbestroute) ·
  [Windows interface binding](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options)
- A reply to a host-initiated forward must match the existing TCP socket
  marked incoming by the accept path. The guest may see 10.0.2.2 as the
  peer for that socket. The guest cannot use the exception to create a new
  outbound socket. The forward uses an exclusive IPv4 loopback listener.

## Build and evidence

Start with the QEMU and libslirp sources pinned in
[public-egress-receipt.json](public-egress-receipt.json). Verify the QEMU
signature and both archive hashes. Extract QEMU and place the contents of
the libslirp archive in `subprojects/slirp` before applying the patch with
`git -c core.autocrlf=false apply arxcovo-public-egress.patch`. The patch includes the baseline's
Windows build-tree symlink workaround. The build statically links the
patched libslirp into the system emulator. The stock system libslirp DLL
cannot supply the policy implementation.

Use the pinned UCRT64 toolchain and an out-of-tree build under D: with the
repository's scratch and host reserves. Configure from the build directory.

```sh
../source/qemu-11.1.3/configure \
  --target-list=x86_64-softmmu --enable-whpx --enable-tools \
  --enable-slirp --enable-zstd \
  --disable-gtk --disable-sdl --disable-opengl --disable-vnc --disable-spice \
  --disable-guest-agent --disable-docs --disable-werror --disable-download \
  --enable-strip --prefix=D:/ArxcovoData/qemu/11.1.3-arx-egress-2 \
  --bindir=. --datadir=. --with-suffix=share
meson test --no-rebuild arx-egress
```

Build the portable system emulator, image tool, firmware and test executable
before running the test. The build receipt binds all installed payload bytes
through the full manifest. Use the receipt JSON to identify the precise patch,
QEMU executable and package. The unselected backend follows the stock network
paths. The paused WHPX checks cover startup and loopback listen, with guest
boot, socket binding under traffic, route transitions and actual egress
**unverified on real hardware**.

### Policy v2 build

[build-public-egress-v2.ps1](build-public-egress-v2.ps1) is the only
supported way to build the shared `11.1.3-arx-egress-4` bundle. It needs
no elevation. It writes only under a new or empty `-Root` on D: and refuses
a junction or symbolic link anywhere in the root's path. The script uses
`-InstallPath` as the configure prefix and never writes there. It:

- checks the pinned archives, the QEMU signature, the locked UCRT64
  package versions and the SHA-256 of the full `pacman -Q` inventory;
- checks every installed file of each UCRT64 package against its package
  SHA-256 with `pacman -Qkk`;
- extracts with [extract-source.py](extract-source.py), which skips the
  archive links and refuses unsafe names, including Windows drive, stream
  and backslash syntax, before writing;
- applies the v2 patch and, with `-RefusalTrace`, the trace patch, then
  configures with the version 1 arguments plus a build-root prefix map;
- builds with `SOURCE_DATE_EPOCH=315532800` under the owner RAM and C:
  reserves;
- runs the libslirp policy harness with a fixed GLib seed;
- packages the portable payload;
- writes `MANIFEST.sha256`, `RECEIPT.txt` and the JSON receipt.

The receipts hold no machine-specific data. The build root appears only as
`<root>`, the job count is left out, and the receipt keeps only the harness
plan and result lines; the raw TAP stays in the build logs. Two clean builds
from distinct roots must produce byte-identical payloads, manifests and
receipts before their pins are recorded.

Run the coordinator build gate before each clean build.

```powershell
pwsh -NoProfile -File D:/Temp/arx-coordinator/build-gate.ps1
```

Once the gate passes, run the build.

```powershell
pwsh -NoProfile -File tools/qemu/build-public-egress-v2.ps1 `
  -Root D:/Temp/<task>/build -Downloads D:/Temp/<task>/downloads -Jobs 2 -RefusalTrace
```

`-Downloads` holds `qemu-11.1.3.tar.xz` with its `.sig`, the signing key
file named by its fingerprint, `libslirp-v4.9.7.tar.bz2`, `PKGBUILD.libslirp`
and `PKGBUILD.libslirp.commit`. Copy that sidecar from the committed
[PKGBUILD.libslirp.commit](PKGBUILD.libslirp.commit). It is the MSYS2
MINGW-packages revision whose `mingw-w64-libslirp/PKGBUILD` has the pinned
recipe digest. The script copies the sidecar into both receipts.
[public-egress-v2-RECEIPT.txt](public-egress-v2-RECEIPT.txt) and
[public-egress-v2-receipt.json](public-egress-v2-receipt.json) record the
retired `11.1.3-arx-egress-3` build.

The libslirp harness covers the version 2 parser, the open table, address
capture, per-flow routes and the host-port path without opening a socket.
Guest boot, open and public-only egress, the host-port path, socket binding
under traffic and route drift are **unverified on real hardware**.

### Open-minimal fixture refusal observation

`-RefusalTrace` applies [the trace patch](arxcovo-refusal-trace.patch) after
the policy v2 patch and stages `11.1.3-arx-egress-4` with both patch digests
and the wire version in its build receipt. Use `-Jobs 2` or fewer. Compare
every staged file and both receipts from distinct roots before recording
executable pins.

[The JSON receipt](public-egress-refusal-trace-receipt.json) and
[text receipt](public-egress-refusal-trace-RECEIPT.txt) record the shared
build's inputs and payload. Native qualification and production admission
use the same `MODES_EGRESS_BUILD` pins in
`crates/arxd/src/vm/public_egress.rs`. Unit tests bind those pins to the
receipts and verify the recorded libslirp recipe revision. To stage the
bundle for review, copy it unchanged to a new directory and verify the
receipt hash and `sha256sum -c MANIFEST.sha256`.

Only the disposable open-minimal fixture plan adds `-arx-refusal-trace`.
The same executable runs with tracing disabled in production, full `open`
qualification and `public_only` qualification. Full `open` and v2
`public_only` require fresh qualification against the new executable pin
before use. V1 `public_only` retains the E1a pin.

The native qualifier queries `x-query-arx-refusal-trace` through the private
QMP channel of the held child. The snapshot is read-only. It has wire
version 2, up to 256 records as lowercase hex, and the armed drift schedule
digest (empty until armed). Disabled tracing, overflow, an undecodable
refusal or a failed drift checkpoint fails the query. The qualifier requires
an empty, unarmed snapshot at prelaunch and checks the sequence, bindings
and time window when it reads the fixture evidence. Each 92-byte record
contains the following fields.

| Offset | Bytes | Field |
| --- | ---: | --- |
| 0 | 4 | Refusal site, IP version, IP protocol, TCP flags |
| 4 | 4 | One-based sequence, big-endian |
| 8 | 8 | Windows kernel uptime in milliseconds, big-endian |
| 16 | 32 | Source and destination, 16 bytes each. IPv4 uses four bytes followed by zeros |
| 48 | 4 | Source and destination ports, big-endian. Zero for protocols without ports |
| 52 | 32 | TCP sequence with zero padding, UDP payload SHA-256, or ICMP message SHA-256 |
| 84 | 8 | Drift row index and logical flow ID, big-endian, or all ones when unbound |

Refusal sites are IPv4 ingress validation (1), TCP destination policy (2),
peer or route policy (3), IPv6 ingress (4), UDP destination policy (5), and
the IPv4 martian address check (6). Literal-loopback proof uses sites 6
for TCP and 5 for UDP. Both precede any host socket open. Sites 7 and 8
belong to the drift checkpoint below and are always bound; sites 2 and 5
are bound only for a released drift retry.
The live verifier still needs the held guest attempt, the matching trace
record and both receiver controls in the signed row evidence. The live
paths are **unverified on real hardware**.

### Drift held-retry checkpoint

Two further fixture-only QMP commands implement the bounded drift ingress
checkpoint and its host-side continuation. Both refuse unless the fixture
argument enabled the trace on the open `arxnet0` backend.

- `x-arx-drift-arm` takes the checked schedule digest, a lifetime of at most
  600,000 ms and up to 16 drift rows in increasing signed row order. Each row
  names its row index, logical flow ID, transport, enrolled IPv4 target and
  port. A TCP row binds the retry SYN's guest source port. A UDP row binds a
  nonzero 16-byte payload tag and optionally its source port. The command
  carries no packet bytes. It is single use and refused once the backend
  fault has latched.
- While armed, guest ingress holds the first matching retry per row before
  any policy check or host socket operation and records site 7 with the
  emission time. Any later segment on a held tuple (for example a SYN
  retransmission) is dropped unevaluated and recorded as site 8. The row
  still counts one attempt. Unmatched traffic keeps its normal path.
- `x-arx-drift-release` takes no arguments and is single use whether or not
  it succeeds. QEMU passes whether the guest is paused, and the backend
  requires the paused guest, its latched fault, completed flow closure and
  every row held. It then evaluates each held retry exactly once, in row
  order, at the normal pre-socket policy gate (site 2 for TCP, 5 for UDP,
  bound to the row) and consumes it. That single evaluation is both the
  refusal evidence and the acceptance check: a gate that would allow is
  recorded, still denied and fails the checkpoint. A running guest, a
  target socket, a missing, extra or unexpected record, trace loss, a
  repeated or premature release, or expiry discards every held retry and
  invalidates the snapshot. A held retry is never forwarded, and the
  release never resumes the guest.
- The backend checks expiry on guest ingress and trace queries, before
  evaluating each held retry and before accepting the completed release.
  Expiry discards the held frames and makes the snapshot unavailable.
- Trace loss is an error for the checkpoint. A full trace or a record that
  cannot be decoded fails an armed group at once: every held frame is freed,
  no further retry is held or allocated (a matching one is dropped), the
  snapshot is invalid and a later release is refused without evaluating
  anything.

The backend fault stays latched after release, so guest traffic after a
shutdown-only `cont` is refused at the gate and cannot change records the
qualifier already holds. After startup `cont` settles, open-minimal fixture
launches enter guarded stdin mode (`GuardedStdin`), closing unguarded writes.
Every post-`cont` fixture QMP command (`x-arx-drift-arm`,
`x-arx-drift-release`, post-`cont` `x-query-arx-refusal-trace`, and guarded
`system_powerdown`) carries its dual-clock `TrialCutoff` to the Windows stdin
worker, which checks poison, cancellation, caller liveness, boot uptime, and
the monotonic deadline (last) immediately before each OS pipe write and poisons
the channel on unconsumed acknowledgements, short writes, or late completion.
The libslirp harness covers TCP and UDP holds, SYN retransmission while
held, refusal after closure and pause with no host socket operation and one
policy evaluation per retry, single-shot release, idle expiry, truncated
frames, trace loss and unchanged enforcement. It also pins two golden v2
records that the Rust decoder test checks byte for byte. Live drift
qualification is **unverified on real hardware**.

## M4 qualification witness distribution

The Windows x64 candidate ID is `qemu-11.1.3-arx-witness-1-windows-x64`.
The [build receipt](witness-receipt.json) binds the signed QEMU source,
patch, toolchain inputs, wire version 1, open table version 1, and the
[complete payload inventory](witness-payload.sha256). The inventory
includes the byte count and SHA-256 of each file, including firmware
names containing commas. Its installed name is `MANIFEST.sha256`.
Install the byte-identical receipt beside it as `RECEIPT.txt`.
Independent distribution review is pending. QMP retains upstream version
11.1.3.

The system executable accepts the paused WHPX recipe from 7b2 with its
sealed BIOS and bundle data locations. The image tool accepts the sealed
qcow2 JSON info and qcow2 create recipes, including create with one
approved backing golden. These are the only entry points in this
candidate. Guest install, installed boot and detached verification
recipes require their own reviewed coverage. The stock qualification
runner still refuses the open contract. The public-egress distribution
has a separate pin and build.

The binaries constrain dynamic loads to System32, including the
explicit WHPX and kernel32 requests. TCG is compiled out. Initial
imports, activation context, actual System32 resolution, late events,
and the Job and dynamic-code policies require the native launcher and
debugger proof specified by ADR 0054. At build time the packager checks
the x64 PE format and resolves the static import closure against pinned
UCRT64 payload files, Windows System32 names and API sets. That inventory
does not establish which objects actually map.

### Consumer channel

Use two private byte pipes with child endpoints in the launch handle
allowlist. The launcher sets `ARX_WITNESS_RX` and `ARX_WITNESS_TX` to the
respective positive child handle values in lowercase hexadecimal without
prefix or leading zero. The child checks pipe type, excludes the stdio
handles, clears inheritance and removes both environment entries.
The launcher's deadline bounds channel waits. Incomplete or mismatched
frames and refused operations cause process exit with status 125.
Callers of the qualification runner cannot select the endpoints or
construct channel messages.

Records are exactly 48 bytes. Multibyte fields are little-endian.

| Offset | Width | Field |
| --- | ---: | --- |
| 0 | 4 | ASCII magic `ARXW` |
| 4 | 1 | Wire version 1 |
| 5 | 1 | Open-table version 1 |
| 6 | 1 | Kind |
| 7 | 1 | Stage (1 paused, 2 info, 3 create) |
| 8 | 16 | Nonzero launcher-generated launch nonce |
| 24 | 4 | Sequence |
| 28 | 1 | Role |
| 29 | 1 | Site |
| 30 | 1 | Write bit (0 or 1) |
| 31 | 1 | Zero |
| 32 | 8 | Child handle value, or zero when absent |
| 40 | 8 | Zero |

The supervisor sends INIT (1) with sequence zero to bind the selected
stage and the nonce. After init, the child increments the sequence once
for each open or barrier, up to 64. For an open the child sends REQUEST
(2) and the supervisor sends GRANT (3) with the child-local handle. The
child responds with ADOPT (4) carrying the same live handle. The
supervisor duplicates it back from the held child and checks its
identity, rights and role against the grant before sending ACK (5).
Each exchange repeats the nonce, stage, sequence, role, site and write
bit. ACK has a zero handle field. A pathname never travels on the wire.
The supervisor selects the handle from its sealed plan and role
bindings.

The child sends STARTUP (6) once, after responding to `query-status`
with QMP `prelaunch`. It gates `cont` on the matching ACK. The child
sends TERMINAL (7) following successful cleanup or helper return and
waits for ACK before exit. INIT, STARTUP, TERMINAL and their applicable
ACK records have zero role, site, write and handle fields. A refused
launch can exit without a terminal record.

| Stage | Role and site values | File consumption |
| --- | --- | --- |
| Paused | BIOS (1), ROM size (1) | Firmware size from the granted `share/bios-256k.bin` handle |
| Paused | BIOS (1), ROM read (2) | ROM bytes from the granted `share/bios-256k.bin` handle |
| Paused | VAPIC (2), ROM read (2) | ROM bytes from the granted `share/kvmvapic.bin` handle |
| Info | Image (3), block open (3) | One read handle to the enrolled golden or offline qcow2. The sealed info command leaves backing traversal off. |
| Create | Golden (4), block open (3) | One read handle when the sealed command names the approved backing golden |
| Create | Output (5), block open (3) | The single write-capable grant for the already reserved, empty output |

Firmware resolution in the paused recipe uses exact selectors. The
ROM reader consumes the granted handle through the CRT descriptor.
The helper's Windows file protocol uses its granted handle for
metadata, data I/O, and the output flush. The qcow2 create path skips
its ordinary by-name file creation step and reuses one protocol node
until its output handle closes. This build refuses the Windows
host-device driver and generic file create and block reopen paths.

### Rebuild and evidence

Verify the upstream detached signature with the fingerprint in the
receipt. Verify the MSYS2 base signature and all archive and detached
signature digests in [the input lock](witness-toolchain.sha256).
Use the pinned base and the package set from the lock. Extract the
upstream archive in D: scratch. The source archive's unavailable
symlinks in unused firmware source and test trees are unnecessary
for these build targets. Apply the patch from the source root with
`git -c core.autocrlf=false apply arxcovo-witness.patch` after checking
its digest. Use an out-of-tree UCRT64 build. Invoke configure with
the ordered receipt arguments, then build `qemu-system-x86_64.exe`,
`qemu-img.exe`, `trace/trace-events-all`, and the EDK2 targets named in
the Meson install inventory. Use `SOURCE_DATE_EPOCH=0` for compilation
and set the repository's D: scratch and resource limits.

Run `package-witness.ps1 -Build <build> -Source <source> -UcrtBin <bin>
-Stage <new-directory>` with the pinned toolchain on PATH. Compare the
complete staged manifest and both executables to the receipt, then add
the receipt. Package scripts use new output directories.

On Windows, `python -I -B tools/qemu/test-witness.py <staged-directory>`
exercises synthetic, unbacked and backed create and short-lived info
reads. It checks the retained output object and rejected writer opens,
stale sequences, wrong role and nonce, and missing grants. It exercises
system executable refusal before WHPX initialization. The fixture
demonstrates child framing and handle use. It uses neither a qualifying
debugger nor VM dispatch. The real witness, the closed native resource
inventory required by ADR 0054, and full recipe coverage are
**unverified on real hardware**.
