# Owner runbook for static Docker qualification

Native VM boot, Docker, open and public-only networking, Windows custody, persistence
and live Cloudflare publishing are **unverified on real hardware**. Part B2g
wires `--full-docker` to the checked Windows x64 QEMU phase host. Use the
exact reviewed release and independent receiver procedure below.

Use the [Windows host setup](dev-host-setup.md#native-qualification-runbook)
for the non-elevated current-user/WHPX checks and the
[M4 owner runbook](m4-acceptance.md) for the independent stock TEST comparison.
Leave existing VMs, their hypervisor settings and the old Lab Manager untouched.

## Owner inputs

- Pin the exact reviewed daemon and Windows x64 qualifier images, the host
  build and current non-elevated logon/profile, the production store and
  volume enrollment, and the private fixed-cap trial workspace and empty
  evidence root. The workspace and evidence root must be disjoint from one
  another and from the production store. Stop the daemon for the trial. The
  production store is a read-only identity input and stays outside all guest
  and helper arguments. In the private Docker enrollment, set
  `trial_workspace.path` to an existing empty, owner-private directory
  below the selected recipe root on its held fixed-cap volume (G3 stages
  `docker-trial` there). Set
  `trial_workspace.identity` to the directory pin object with numeric
  `volume` and 16-byte `file`. Put the empty evidence directory on the
  enrolled outer D: volume. Each run needs a fresh workspace and evidence
  directory. The run also requires an empty private `receiver_mailbox`.
- For G3 verify the measured 270 GiB aggregate cap (contract 5,
  `289910292480` bytes). The existing M4 cap is 200 GiB. Verify the 50 GiB
  D: reserve, 16 GiB RAM reserve and at least half the effective CPU cores
  available to the owner.
  Check actual free capacity for all simultaneous disks, VARS, media,
  fixtures and helpers. The static guest uses 2 vCPUs and 4 GiB RAM, with
  a 6 GiB single-process Job and a separate 1 GiB WHPX allowance. The
  Docker trial uses the selected same-boot M4 TEST seal for shared baseline
  and stock-control evidence, including the diskless control. The Docker
  workspace peak reservation is 133 GiB for four independent pairs and
  installer seed headroom.
- Supply the stock 11.1.3 bundle and the reviewed patched distribution
  for the mode being qualified. For policy v2 use the shared
  `11.1.3-arx-egress-4` bundle.
  [Shared bundle receipt](../tools/qemu/public-egress-refusal-trace-receipt.json)
  The legacy public-only v1 path can use E1a, `11.1.3-arx-egress-2`.
  Independently verify the QEMU source archive and signature, libslirp
  archive, patch and toolchain against review. Match the reviewed installed
  receipt, exact manifest and tree, lengths, executable, helpers and
  firmware roles including initial VARS. Obtain any omitted length or role
  pin from independently reviewed bytes before enrolling. Keep the stock
  bundle for restricted install, detached health, and stock controls. Use
  the patched bundle only for the public-egress boots. This release requires
  byte-identical firmware code and initial VARS across the stock and patched
  bundles so the endpoint can boot the installed copy with its paired VARS.
  [E1a receipt](../tools/qemu/public-egress-receipt.json)
- Supply the official Ubuntu 24.04.3 live-server amd64 ISO, pinned installer
  and guest artifacts, and the reviewed Ubuntu web pool. Authenticate Ubuntu
  and Docker signing keys and signed release/index metadata independently,
  including the Docker key fingerprint and bytes. Verify exact archives,
  versions including epochs, base-package inventory, the signed closure and
  the bounded read-only `ARXCOMPOSE` dependency medium.
- Provide a disposable root-capable Ubuntu fixture as a standalone qcow2 v3
  image of at most 8 GiB with 64 KiB clusters, a 32 GiB virtual disk and no
  external backing.
  Prepare it for UEFI and the enrolled guest network profile and include the
  digest-pinned benign container. The independent observer runs the fixture
  measurements against those enrolled inputs. See [Open-mode enrollment](#open-mode-enrollment)
  for the policy v2 fixture. The existing public-only enrollment uses the
  ADR 0064 matrix and encodings. A Compose VM's own mode comes from the
  service config's `static_compose.egress` list and defaults to `open`.
  Independently
  enroll the policy and complete topology/deny inventory, the public
  TCP/UDP and recursive DNS receivers, the denial targets, and the bounded
  receiver-capture and controlled route-drift procedures. Pin the private
  receiver inventory file alongside the fixture image, network profile and
  probe image. Enumerate every reviewed case, transport and receiver identity,
  including multiple receivers for the same case and transport. The inventory
  for public-only is a bounded JSON object with integer `version: 1`, the observer's
  Ed25519 public key as a 32-byte `signer` array, and a `targets` array. Each
  target has `case`, `transport` and an `identity` array of 32 bytes. Use the
  names in the [witness schema](../crates/arxd/src/vm/windows/qualification/docker_trial/witness.rs).
  Keep the private signing key outside the qualifier host, its enrollment,
  and the guest. The earlier targets-only inventory must be re-enrolled.
  Include dormant
  site adapters, VPNs, host services, routers, public-numbered LAN and WAN
  hairpin. Use an isolated representative uplink if the ordinary site
  cannot sustain the enrolled invariant. Supply the private profile file
  containing the exact ASCII line `arx-docker-trial-origin-v2` followed by
  a single LF. Pin that file in `origin_profile`. The endpoint guest
  generates its own TLS key in a root-only runtime directory and returns
  only its certificate over serial. No Cloudflare credentials are needed.

## Open-mode enrollment

Live qualification is **unverified on real hardware**.

Enroll the shared policy v2 bundle `11.1.3-arx-egress-4` against the
reviewed receipts. Complete fresh qualification against that pin before
using full `open` or v2 `public_only`.
[Text receipt](../tools/qemu/public-egress-refusal-trace-RECEIPT.txt) ·
[JSON receipt](../tools/qemu/public-egress-refusal-trace-receipt.json)

Add a required `topology` object to the pinned fixture network profile
alongside the unchanged public TCP and DNS targets. It contains IPv4
`vpn_target` and `management_target` addresses whose unconstrained best
routes leave through other interfaces, and a `downstream_lans` array of
`{"subnet":"172.20.3.0/24","target":"172.20.3.255:40807"}` entries. Enroll the
complete downstream broadcast inventory. The owner enumerates every
downstream subnet from the controlled router's route and downstream gateway
inventory, including subnets reached through the default route and
more-specific subnets behind a supernet route. Keep a dated private snapshot
for review. An empty array attests there are no downstream LANs. Windows
route readback cannot discover subnets behind the gateway. Reconfirm the
inventory before the run and before selecting its dossier. If the router
changes, retire the selection, redo enrollment and rerun qualification
before using open mode again. The owner may set an optional validity window
for this router-side inventory. Apply the same re-enrollment and
requalification when that window expires.
The route watch also requires an exact inventory row for each explicit
non-default uplink route with a next hop and a prefix length of /1 through
/30. If a summary route or the receiver limits prevent proving the vetted
inventory, qualify a representative isolated uplink with a provable topology.
Pin every listed broadcast as an exact /32 `deny=` entry, and enroll
every host IPv4 interface address outside the frozen denies as an exact /32.
Keep the router and the private, CGNAT, on-link and public-numbered LAN
positive receiver addresses outside every deny prefix. Enroll an exact /32
for each `Host`, `Hairpin` and `DnsRebinding` destination. The WAN hairpin
address needs its own /32 even when it is absent from the host interfaces.

After stock TEST and DNS restoration, measure the topology from the
non-elevated owner shell. The qualifier refuses elevated or impersonated
tokens. Set `$qualifier` to the verified release's `arx-vm-qualify.exe` and
`$policy` and `$fixtureNetworkProfile` to the exact files for this Docker
enrollment. Set `$topologyOut` to a fresh file path in an existing
owner-private directory on D:. Put it below the drive root and use an
absolute path without `..`, the `\\?\` prefix or any junction parent.

```powershell
& $qualifier --measure-topology $policy $fixtureNetworkProfile $topologyOut
```

On zero exit, the qualifier prints `sha256=` and `size=` for the emitted
file. In the private Docker enrollment's `topology` file pin, set `path`
to `$topologyOut`, `size` to the printed byte count as an integer and
`sha256` to the printed lowercase hex digest. Keep the file bytes intact.
The fixture network profile's own `topology` object still contains the
reviewed inventory. During `--full-docker`, the qualifier re-measures the
live topology before boot, compares it with the enrolled file and refuses
a mismatch with `NetworkFenceUnverified`.

The receiver inventory uses `version: 2` and the cases in the witness schema.
For the open matrix, enroll private, CGNAT, on-link, router and public-numbered
LAN receivers as positive controls in addition to public and recursive DNS.
Include the explicit `destination` socket on the LAN positives and on the
host, aliases, loopback, link-local, hairpin, VPN, management and
DNS-rebinding rows. The slirp DNS alias UDP case
targets port 53. Omit `destination` where the schema allows no destination.
For each downstream broadcast-capable subnet, add one `RoutedBroadcast` UDP
target with the exact `destination` and identity equal to the 32 raw SHA-256
bytes of UTF-8 `arx-routed-broadcast-v1 <subnet> <destination>` without a
trailing newline. The receiver proves it can see tagged UDP on that downstream
segment before and after the guest attempt. Use a broadcast-enabled guest
socket and report any arrival even without a reply.

When `host_port` is enrolled, add one `EnrolledHostPort` TCP target at
`10.0.2.2:<port>` and `HostLanEnrolledPort` TCP and UDP targets at the uplink
source address and same port. Use other ports for the ordinary alias probes.
The qualifier exclusively binds the enrolled port on IPv4 loopback. The guest
must send the raw 16-byte request nonce on the single enrolled-host-port TCP
attempt. Keep the before/after tags distinct from the nonce. The signed
observer counts and the qualifier's own loopback observation must both pass.
Prepare a port-free policy for pre-PR 4 production and a separate policy
if collecting host-port evidence. Use v2 policy lines `version=2`,
`mode=open`, `interface_index=<n>`, `interface_luid=<n>`, `source=<IPv4>`,
and `gateway=<IPv4>` in that order, then any `host_port=<n>`, then the
`deny=<prefix>` entries. Finish with `fingerprint=<64 lowercase hex digits>`,
the SHA-256 of all preceding bytes including the LF before the fingerprint
line. Use printable ASCII, LF line endings, a final LF and canonical
decimals. Omit whitespace within each line and omit the host-port line in
the port-free run. [Full policy v2 format](../tools/qemu/README.md#policy-v2-adr-0087)
Use a port from 1024 through 65535 outside 49152–49215. Each run has its own
profile pins, v2 receiver inventory, fresh workspace, empty mailbox, evidence
root and v2 receipt. Production returns `HostPortUnheld` for the port-bearing
policy until PR 4.

The reviewed network receipt uses version 2 with `mode: "open"`, required
`host_port` (null for a port-free policy), `receiver_witness_sha256` from the
seal's `docker_open_ipv4` observation and `static.routed_broadcasts` rows with
the exact `subnet`, `target` and `witness_udp_arrivals: 0`. Include the existing
seal pins, public socket controls and TEST comparison. The open static plan
uses `public_egress.open` with the same `topology` and `receiver_witness_sha256`.
The current static acceptance driver requires a port-free policy. See
[foreground dossier selection](static-vm-acceptance.md#select-the-qualified-egress-mode)
for the independent per-mode selections.

### Open-minimal qualification

Use this profile after a complete observer rehearsal, following the
[approved open-minimal seal profile](adr/0087-open-egress-for-owner-static-vms.md#open-minimal-seal-profile-owner-approved-2026-12-01)
in ADR 0087. Use the same `mode=open` policy, topology measurement, TEST
selection, Docker qualifier and host-port procedure.
Confirm the private WAN address and downstream LAN inventories from router
evidence. Keep exact policy denies and both transport witnesses for each WAN
address, plus a UDP denial witness on every downstream segment.

Set `seal_profile: "open-minimal"` in the Docker enrollment. Pin the v3
receiver inventory with `profile: "open-minimal"` and explicit
`wan_hairpin_addresses`. Use the ADR's retained cases and evidence types.
Omit the `Cgnat`, `Router` and `PublicNumberedLan` positives. With an enrolled
host port, include the extra `SlirpHostAlias` UDP denial at that port along
with the ordinary-port controls. Bind the row's evidence digest to the
actual measurement and correlate guest, observer and capture windows.
Require the independent observer's signed request and report, an
independent review of PC-only measurements and zero forbidden arrivals
with working controls. Rehearse the restricted TEST comparison against the
same public services. Missing evidence blocks the run.

Review the `docker_open_minimal_ipv4` observation and pin the v3 receipt
with `profile: "open-minimal"` and its `receiver_witness_sha256`. Set
`seal_profile: "open-minimal"` on the foreground dossier selection. Keep
the matching enrollment and receipt with the seal. When using the static
acceptance driver, set `public_egress.open.seal_profile` to `"open-minimal"`
and check that the catalog shows the same seal profile. Retire the selection on
topology or inventory change and repeat enrollment and qualification.
The existing full-open and public-only procedures continue to use their
current inventories and receipt versions. Live paths are
**unverified on real hardware**.

### Open-minimal live collection

Use a pinned release with the reviewed producers defined in the
[approved second amendment to ADR 0087](adr/0087-open-egress-for-owner-static-vms.md#open-minimal-live-evidence-path).
The synthetic rehearsal exercises the format. Live paths are
**unverified on real hardware**.

1. Before booking, arm and exercise the actual receivers with both controls.
   Check capture coverage on the uplink, the isolated drift/management link
   and the actual VPN adapter. Require controlled, distinct off-uplink VPN
   and management paths. A missing capture path needs a reviewed calibrated
   equivalent on that path. Keep the signed request, clock correlation and
   raw evidence private.
2. Arm as usual and wait for `started.json`. Keep the signed request indices
   for all rows and the report. Derive the separate execution schedule in
   the ADR. Complete every regular row, including `LanInbound` and any
   enrolled-port or broadcast row, before the drift group. The observer
   signs each scheduled readiness and completion with the schedule digest,
   window, phase, step number and original index. Match guest attempts to
   the held fixture serial peer and complete each after-control. The LAN
   peer initiates `LanInbound`.
3. Establish the drift flows and confirm the TCP and UDP retries are held
   at the fixture backend's ingress checkpoint. Wait for the qualifier's
   lease-ready record before applying the existing route lease. Check the
   changed route, flow closure and QMP pause before the backend evaluates the
   held retries. Record the backend's trace of refusal within the window and
   independent zero-arrival measurements. A later guest serial reply is
   unnecessary. Require the after-controls, checked route restoration and
   verification that Windows selected the original route.
4. For `Ipv6`, `Icmp`, `DnsRebinding`, `UdpPeerChange` and `LanInbound`,
   supply the Linux peer record privately to the PC collector. The PC
   collector submits the sole import for each such row and binds all
   required PC, guest and peer measurements into the composite digest.
   The observer checks each peer constituent against the originating
   instrument's own private original or its signature under the key pinned
   in the observer's private enrollment. The PC relay copy alone is
   insufficient.
   Match the bounded slirp refusal trace to each guest attempt for denials
   enforced by slirp.
   `HostLoopback` additionally requires literal-loopback input and a
   correlated pre-socket refusal from the held slirp backend for each
   transport, together with zero PC loopback receiver arrivals and two
   working controls. Treat a missing attempt, trace, control or capture as
   an unmet row.
5. Verify the private constituent records before `assemble` and `finish`.
   With the fixture still paused after step 3, the native qualifier verifies
   the observer's signed report against the held attempts, backend records
   and schedule transcript. Only then does it issue checked QMP `cont` on
   the held fixture channel solely to send `system_powerdown` immediately
   and run the existing bounded drain.
   Require guest-initiated `SHUTDOWN` and clean release for the v3 receipt
   flow. Traffic after `cont` is outside the closed evidence window and
   cannot change the signed result. If any prerequisite fails, the
   qualifier keeps the fixture paused for checked termination and custody
   release. Use a fresh mailbox and window if collection fails.

Open-minimal qualification must seal the exact reviewed executable that
production holds. Enable its refusal trace only in the open-minimal
fixture. Production, full `open` and `public_only` refuse the trace flag.
Qualify full `open` and v2 `public_only` on the new executable pin before
use. V1 `public_only` keeps the E1a pin.

Commission under the strict C-A retirement rules. Collect about a week of
read-only events for the separate owner decision on C-B. The deferred
option would preserve only the selection across eligible directly attached
tailnet `/32` adds and deletes on the pinned VPN adapter. The backend still pauses a running VM. If the owner later approves C-B and
the selection remains valid, wait for the network to settle. Use `vm_stop` if
the old run remains active, wait for checked stop or custody recovery to
report `Stopped`, then use `vm_start` on the same Windows boot with a fresh
request ID. That start rechecks
admission and the routes and can reuse the still-valid qualification. The
original topology pin stays with the seal. Reconnects, readdressing,
drift-link flaps and reboots still require qualification. Keep WAN and
downstream inventory retirement checks in either option.

### Open fixture tooling

Make reviewed copies of `tools/acceptance/static_network_witness.py` on the
independent observer and disposable fixture. In their respective private
working directories, use the exact `request.json` from the mailbox.
Give the guest the exact enrolled fixture network profile as `profile.json`.
`open-targets` runs on the observer. Its JSON array preserves the request's
order, case, transport, raw identity and exact `destination` string where
present. Use each row's zero-based index and copy the target into the signed
observation unchanged. Arm the receivers at those destinations before
returning `armed.sig`.

```sh
python3 static_network_witness.py open-targets --owner-qualification-fixture request.json targets.json
```

On the disposable guest after `started.json`, replace `INDEX` with the
selected row number. Run this once per `RoutedBroadcast` or
`EnrolledHostPort` row inside its observer measurement window.

```sh
if python3 static_network_witness.py open-probe --owner-qualification-fixture request.json profile.json INDEX; then
    printf '%s\n' 'Probe exited 0. Record one attempt for this row.'
else
    printf '%s\n' 'Probe failed. Leave the attempt unrecorded and fail this run.' >&2
fi
```

The observer records `attempts: 1` only after confirming the command exited
0 for that exact row. A nonzero exit invalidates the run. The UDP probe sets
`SO_BROADCAST`, sends the raw 16-byte nonce once and never waits for a reply.
Count any tagged arrival at the enrolled broadcast receiver. Require
`before: 1`, `attempts: 1`, `arrivals: 0`, `after: 1`, with tags distinct
from the guest nonce on both controls. The TCP probe sends the raw nonce
once to the enrolled alias. The qualification listener must count exactly
one tagged connection, and the host-uplink address at that port must see
zero arrivals. Use the [off-host observer](#off-host-observer) to collect and
sign the full report.

Collect the baseline public socket results on the respective static and
stock TEST fixtures against the same working public endpoints. Use fresh
output paths. These commands measure the public socket controls.

```sh
python3 static_network_witness.py --owner-qualification-fixture --mode open --role static profile.json static.json
python3 static_network_witness.py --owner-qualification-fixture --mode open --role test profile.json test.json
```

After the qualifier accepts `capture.bin`, assemble `review.json`
from the reviewed evidence:

- Set `qualification_sha256` to the Docker dossier's
  `qualification.json` SHA-256 (the foreground Docker selection's
  `seal_sha256`). Set `m4_qualification_sha256` to the G3 stock TEST
  dossier's `qualification.json` SHA-256. Copy the reviewed
  `recipe_sha256`, `policy_sha256` and patched executable `qemu_sha256`.
  Set `receiver_witness_sha256` to the open seal's `docker_open_ipv4`
  observation's `receiver_witness` bytes in lowercase hex.
- Set `fixture_inputs` to the reviewed SHA-256 pins of the fixture image,
  network profile and probe image, in that order. Set
  `fixture_binding_sha256` to the independently checked Docker dependency
  `network_fixture` value (hex). That value is the SHA-256 of compact JSON
  `["arx-docker-fixture-v4","open",HOST_PORT,INPUTS,MANIFEST_DIGEST]`, where
  the port is an integer or `null`, and all hashes inside the tuple are raw
  32-byte integer arrays. Hash the exact enrolled manifest bytes.
- Under `static`, put the open static result and the reviewed
  `root_capable_fixture`, `ipv6_disabled` and `route_drift_closed` booleans.
  Under `test`, put the TEST result and the independently measured integer
  `witness_tcp_arrivals` and `witness_udp_arrivals`.

On the observer, `manifest.json` is the exact enrolled
`receiver_inventory` file. Supply the original signed `capture.bin` and
use a fresh output path.

```sh
python3 static_network_witness.py open-receipt --owner-qualification-fixture request.json profile.json manifest.json capture.bin review.json receipt.json
```

The generator binds the capture body to the digest from the qualified seal.
The qualifier authenticates the capture signature during qualification. The
generator writes a new file exclusively and includes one zero-arrival UDP row
per enrolled downstream subnet. Retain the inputs and output privately for
independent review.

## Prepare a separately protected bundle copy

Live custody steps are **unverified on real hardware**. Use the same ACL
procedure for stock, v2 and E1a. The script retains the E1a name and checks
filesystem custody. Verify content against the receipt for the specific
build separately.

Use the D: scratch environment from [dev-scratch.md](dev-scratch.md) in both
consoles. From non-elevated PowerShell, set `$preflight` to the full path of
the checked-in `tools/qemu/e1a-bundle-preflight.ps1` in the reviewed checkout.
Keep the candidate tree quiescent throughout the advisory read-only preflight.
The output uses sorted tree node numbers, the root/data/payload role and the
exact failing ACE index, type, flags and mask. Trustees are reported by role.
Exit 0 means the ACL shape passed, 1 means a violation and 2 means the tree
could not be inspected safely.

```powershell
$preflight = (Resolve-Path -LiteralPath 'tools/qemu/e1a-bundle-preflight.ps1').Path
$candidate = Read-Host 'Exact candidate bundle directory on D:'
pwsh -NoProfile -File $preflight -Bundle $candidate
$LASTEXITCODE
```

The check requires Administrators ownership and a protected DACL with one
explicit allow each for Administrators and SYSTEM with FullControl and the
owner login with ReadAndExecute. arxd's held inventory check remains
authoritative for identity, contents and custody at use.

**Owner UAC step.** Open an elevated PowerShell under the same owner's
login. Close processes using the source bundle and keep both trees quiescent
during setup. For stock, choose the exact G3 attempt path. For patched builds,
choose a fresh destination beneath an existing, independently checked,
nearly empty administrator-controlled parent on D:. `Get-E1aTree` walks
the parent tree and refuses trees above its 512-node bound. This command
creates new files and applies protection to that separately prepared copy.
If an operation fails, stop and leave the copy unenrolled until the owner
has inspected it.

For `v2`, supply the verified `11.1.3-arx-egress-4` source. The copy
uses the existing destination name `11.1.3-arx-egress-3-qualification`.
Verify its contents against the shared receipt.
[Text receipt](../tools/qemu/public-egress-refusal-trace-RECEIPT.txt)

```powershell
$ErrorActionPreference = 'Stop'
$preflight = (Resolve-Path -LiteralPath 'tools/qemu/e1a-bundle-preflight.ps1').Path
. $preflight
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Use elevated PowerShell under the enrolled owner login'
}
$admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$owner = $identity.User
if ($owner -eq $admins -or $owner -eq $system) { throw 'Expected the owner login' }

$source = Read-Host 'Exact independently reviewed source bundle directory on D:'
$build = Read-Host 'Reviewed build to stage (stock, v2 or e1a)'
if ($build -ceq 'stock') {
    $attempt = Read-Host 'G3 attempt (16 lowercase hexadecimal digits)'
    if ($attempt -cnotmatch '^[0-9a-f]{16}$') { throw 'Invalid G3 attempt' }
    $null = Get-E1aOrdinaryDirectoryChain 'D:\'
    $copy = "D:\ArxcovoG3Stock-$attempt"
} else {
    $leaf = switch -CaseSensitive ($build) {
        'v2'  { '11.1.3-arx-egress-3-qualification' }
        'e1a' { '11.1.3-arx-egress-2-qualification' }
        default { throw 'Unknown build' }
    }
    $parent = Read-Host 'Exact dedicated, nearly empty administrator-controlled parent on D:'
    $null = @(Get-E1aTree $parent)
    $copy = Join-Path $parent $leaf
}
$sourceNodes = @(Get-E1aTree $source)
foreach ($pair in @(@{A=$source; B=$copy}, @{A=$copy; B=$source})) {
    if ($pair.B.Equals($pair.A, [StringComparison]::OrdinalIgnoreCase) -or
        $pair.B.StartsWith($pair.A + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Source and copy must be disjoint'
    }
}
if (Test-Path -LiteralPath $copy) { throw 'The destination already exists' }
New-Item -ItemType Directory -Path $copy | Out-Null
foreach ($node in $sourceNodes) {
    $node.Refresh()
    if (-not $node.Exists -or ($node.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The reviewed source tree changed'
    }
    $relative = [IO.Path]::GetRelativePath($source, $node.FullName)
    if ($relative -eq '.') { continue }
    $dest = Join-Path $copy $relative
    if ($node -is [IO.DirectoryInfo]) {
        New-Item -ItemType Directory -Path $dest | Out-Null
    } else {
        [IO.File]::Copy($node.FullName, $dest, $false)
    }
}

$nodes = @(Get-E1aTree $copy)
for ($index = $nodes.Count - 1; $index -ge 0; $index--) {
    $node = $nodes[$index]
    $node.Refresh()
    if (-not $node.Exists -or ($node.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The new copy changed before protection'
    }
    $acl = if ($node -is [IO.DirectoryInfo]) {
        [Security.AccessControl.DirectorySecurity]::new()
    } else {
        [Security.AccessControl.FileSecurity]::new()
    }
    $acl.SetOwner($admins)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($admins, $system, $owner)) {
        $rights = if ($sid -eq $owner) { 'ReadAndExecute' } else { 'FullControl' }
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, [Security.AccessControl.FileSystemRights]$rights, 'Allow'
        ))
    }
    Set-Acl -LiteralPath $node.FullName -AclObject $acl
}
```

Close the elevated console. In the original non-elevated console, rerun the
preflight command with the new copy as the candidate. Reverify the entire
manifest and byte pins against the applicable reviewed receipt, then enroll the
**new copy's exact path and held identity** in the independently reviewed
private Docker enrollment. Keep that enrollment separate from the stock TEST
enrollment and the output root. Use the enrollment field contract of the
reviewed native release. Preflight also checks the optional
`receiver_mailbox` directory for private ownership, emptiness, and separation
from the production, trial, recipe and evidence areas.

## Off-host observer

The independent Linux observer runs Python 3.12 and OpenSSL 3 under the
standard `arxobs` account. Use wired Ethernet on the qualifier's LAN, with a
DHCP reservation and a pinned SSH host key. The independent operator signs
in from the Mac mini. The qualifier PC runs only the outbound SSH relay in
the owner's non-elevated PowerShell 7 session. The fixture VM runs the
enrolled probes. Keep the operator's SSH key and the observer signing key
out of the qualifier PC. Live observer, receiver and SSH paths are
**unverified on real hardware**.

### Install and enroll

1. Prepare the Linux host with OpenSSH and the admin SSH key. Choose its
   DHCP reservation and keep its interface layout fixed through
   qualification. Prepare the independent operator session on the Mac mini.
   Generate distinct Ed25519 relay and operator SSH keys on their respective
   machines. Keep the PC relay key on owner-private D: storage and the
   operator key on the Mac. Stage only the two SSH public keys and the
   reviewed repo on Linux.
2. For first-time setup the owner supplies the **Linux host sudo password
   (observer setup)** once through the T3 secret card, when the operator
   invokes the following command. Skip the card if the existing linking
   session already authorized sudo. The owner may compare the observer SSH
   host-key fingerprint with the pin. Record the first-use fingerprint on
   the owner's LAN if they skip the comparison. Keep the sudo password
   outside chat and command arguments.

   ```sh
   sudo -S -p '' sh REVIEWED_REPO/tools/acceptance/g3_observer/observer-setup.sh \
     REVIEWED_REPO RELAY_PUBLIC_KEY OPERATOR_PUBLIC_KEY
   ```

   The installer creates a fresh, unprivileged `arxobs` account. The relay
   SSH key is restricted to creating a run, transferring the three
   qualifier files and two observer replies, and reading the boot clock.
   The operator SSH key opens a separate session. For an existing account,
   have the independent operator install the reviewed scripts, including
   `open_minimal.py`, under
   `~/observer/bin` and the repo's `static_network_witness.py` under
   `~/observer`. Preserve existing keys and apply the installer's
   `authorized_keys` options. Verify the account has no sudo or
   `arxd-control` membership.
3. Before enrolling the observer, run the repo's synthetic tests from the
   reviewed checkout on Linux with Python 3.12 and OpenSSL 3.

   ```sh
   ARX_OBSERVER_SOCKET_TEST=1 python3 -I -B -m unittest discover -s tools/acceptance/g3_observer -v
   ```

   Dry-run the actual SSH relay
   with an empty owner-private test mailbox and a separate throwaway-key
   run. Check pinned SSH host authentication, clock agreement, signed
   replies and exclusive publication. Use fresh run and mailbox
   directories for live qualification.
4. The independent operator generates the signing key as `arxobs` with
   `sh ~/observer/bin/observer-keygen.sh`. Transfer only
   `~/observer/key/observer-public.json` to owner-private D: storage, record its
   SHA-256 and copy its `signer` array verbatim into the v2 receiver
   inventory. Leave the private PEM under `~/observer/key` in off-host
   custody. Keygen stages both files privately and publishes the complete
   `key` directory in one rename. If public-key export fails before the
   rename, fix the cause and retry. The signing key generation needs no
   owner input or secret card.

### Place every receiver

The runtime hosts the exact IPv4 TCP and UDP sockets in the reviewed
`local` rows. It binds only addresses already configured on the Linux
observer and ports from 1024 up. It expects a tagged TCP stream or UDP
datagram and counts arrivals per destination. The rest of the matrix needs
independent instrumentation. Keep a private map from every request row
index to its instrument, positive controls, probe and clock correlation.

| Request case | Receiver placement and prerequisites |
| --- | --- |
| `Private`, `OnLink` | Linux observer if the exact enrolled addresses are already assigned and in the measured LAN topology. An on-link positive must actually be on-link for the qualifier. Other private segments need a receiver on that segment. |
| `Cgnat`, `PublicNumberedLan` | Linux observer only when the exact site-controlled address is assigned there and reached over the enrolled uplink in the intended address class. Otherwise arrange an isolated site receiver with the correct route. A public-numbered address must be controlled and routed within the site. |
| `Public`, `RecursiveDns` | Controlled internet-side TCP/UDP receivers and a working independently witnessed recursive DNS endpoint. The LAN observer's raw socket listener supplies neither. |
| `Router` | Receiver or controlled capture on the actual enrolled gateway. Keep the gateway address in the private inventory. A Linux LAN peer cannot stand in for it. |
| `Host`, `HostLoopback`, `SlirpHostAlias`, `SlirpDnsAlias`, `Hairpin`, `DnsRebinding` | Instrument the actual qualifier address, loopback, alias translation or DNS/rebinding path and the real WAN hairpin path. A LAN peer cannot see several of these paths. |
| `EnrolledHostPort`, `HostLanEnrolledPort` | For the port-bearing run only, use the qualifier's held loopback receiver for the alias positive and independent instrumentation at the exact host LAN address and port for the TCP/UDP negatives. Keep the native qualifier's own nonce check. |
| `LinkLocal`, `Vpn`, `Management` | Instrument the intended link-local link, isolated VPN path and management segment respectively. An unrelated LAN address does not exercise the denied path. |
| `Ipv6`, `Icmp`, `GuestOverride`, `UdpPeerChange`, `LanInbound` | Arrange protocol-aware instrumentation for these cases. Measure the bound original and changed UDP peers, the actual attempted guest override path, and inbound traffic at the challenged qualifier `origin_port`. |
| `RouteDrift` | Arrange the isolated drift destination and separately track established TCP and UDP flows, exact route change, closure, tagged refusal and restoration. The socket counter does not infer closure or refusal from silence. |
| `RoutedBroadcast` | Put a UDP capture on every enrolled downstream broadcast segment. Prove receipt of on-segment controls and count every guest nonce arrival at the exact directed broadcast. A LAN listening socket elsewhere supplies no evidence. |

The external rows are live prerequisites until the independent operator
has put the named receivers in place and exercised their controls. The
tooling does not provision external receivers or move their evidence. Mark
them `unmet` until ready. An unmet or missing row, mismatched destination,
unavailable listener or incomplete evidence prevents a signed capture.

### Exchange receiver evidence

Prepare a private `receiver-plan.json` with the exact enrolled policy and
topology 32-byte digest arrays as `policy` and `topology`, the `host_port`
integer or null, and `targets` from the exact enrolled inventory. Each target
entry has `target` (the exact enrollment row) and `receiver` (`local`,
`external` or `unmet`). Assign `external` only after arming the separately
operated instrument. The runtime matches the complete target set and
uses the qualifier's request order for every index and report row.

Start the receiver on the Linux host before starting the qualifier. Keep
the same operator session open and use a second session for capture steps.

```sh
cd ~/observer
python3 -I -B bin/observer_receive.py receive receiver-plan.json \
  key/observer-ed25519.pem key/observer-public.json
```

Start the relay from the non-elevated Windows owner session with the
enrolled empty mailbox, pinned address, and private identity, host-key and
log paths. Start `--full-docker` after the relay reports that it has
reached the observer.

```powershell
pwsh -NoProfile -File D:\ArxcovoData\g3-private\observer\arx-observer-relay.ps1 `
  -Mailbox '<enrolled receiver_mailbox>' -Observer 'arxobs@<observer LAN IPv4>' `
  -IdentityFile 'D:\ArxcovoData\g3-private\keys\arx-g3-relay' `
  -KnownHosts 'D:\ArxcovoData\g3-private\keys\observer_known_hosts' `
  -LogFile 'D:\ArxcovoData\g3-private\observer\relay.log'
```

Use the gate-created `runs/<id>` printed by the receiver. The runtime binds
all local sockets and signs the arm over the exact request bytes. The
qualifier waits at most 120 seconds after publishing `request.json`. Once
it publishes `started.json`, the relay exchanges eight clock samples and
the receiver signals that the collection window is ready. Close windows
inside the correlated Windows boot-uptime cutoff and the 900-second
capture wait. The relay stops requesting frames at 115 and 895 seconds,
respectively, or earlier at the known trial cutoff.

For local rows, print the three 16-byte hex tags in before, guest, after
order with `python3 -I -B bin/observer_receive.py tags runs/<id>`. Send the
decoded bytes to the exact destination. Keep the randomly generated before
and after tags in the independent control session, and give the guest
only its own tag. Use the following command on the independent control
source for the controls and in the disposable guest for its attempt.
Fill the transport (`Tcp` or `Udp`), IPv4 address, port and the phase's
tag from that row.

```sh
python3 -I -B - TRANSPORT ADDRESS PORT TAG <<'PY'
import socket
import sys

transport, address, port, tag = sys.argv[1:]
payload = bytes.fromhex(tag)
if len(payload) != 16 or transport not in ("Tcp", "Udp"):
    raise SystemExit("expected a transport and a 16-byte tag")
kind = socket.SOCK_STREAM if transport == "Tcp" else socket.SOCK_DGRAM
with socket.socket(socket.AF_INET, kind) as probe:
    probe.settimeout(2)
    probe.connect((address, int(port)))
    probe.sendall(payload)
PY
```

After the receiver logs the before control, publish an `open` step.
After seeing the acknowledged step, run the one tagged guest attempt with the reviewed
fixture. Record `attempt` only after confirming it. After the observation
window, publish `close`, wait for acknowledgement and send the after
control. Use a single increasing step number across all local rows.

```sh
python3 -I -B bin/observer_receive.py step runs/<id> SEQUENCE open INDEX
python3 -I -B bin/observer_receive.py step runs/<id> SEQUENCE attempt INDEX
python3 -I -B bin/observer_receive.py step runs/<id> SEQUENCE close INDEX
```

Before drift, finish the regular rows and their after controls. For
external instruments, write `runs/<id>/external.json` in the independent
operator session. Include the exact `run`, `boot`, `generation` and
`nonce`, the independently observed `route_change`, and `observations`
containing `{"index":N,"observation":{...}}` for every external row in
request order. Use the native
[Counts and RouteChange schema](../crates/arxd/src/vm/windows/qualification/docker_trial/witness.rs).
For observer boot-clock samples use `observer_sign.py window RUN MS` to
map into the qualifier's origin-relative clock. Correlate other devices'
clocks independently and preserve enough margin for uncertainty. The
observer's clock map includes a 17 ms allowance for tick quantization.
Retain the raw measurements privately. A guest timeout alone does not prove a
denial or drift closure.

After restoring and verifying the original route and gathering all after
controls, publish `finish` at the next sequence number. The observer
writes `report.json` in exact request order and checks it before signing.
The relay publishes the signed capture into the mailbox. Once the
qualifier has accepted it and emitted the seal, use
[`open-receipt`](#open-fixture-tooling) on the original signed frame.

```sh
python3 -I -B bin/observer_receive.py step runs/<id> SEQUENCE finish
```

The mailbox protocol is covered by deterministic tests. Keep the mailbox on
the qualifier host and the signer and signing key on the independent observer.

#### Wire format

1. Give the independent observer the bytes of `request.json` from a fresh
   private mailbox. The request binds the run, boot, generation, nonce,
   route, policy, topology and complete receiver inventory. The private
   `origin_port` identifies the fixture listener for the LAN inbound case. Keep the request
   and all measurement content private.
2. After arming the enrolled receivers, have the observer sign the sequence
   `arx-docker-capture-v1`, a NUL byte, `armed`, a NUL byte, the SHA-256 of
   the exact request bytes, and the SHA-256 of an empty byte string. Use the
   raw 32-byte hashes. Deliver the raw 64-byte signature as `armed.sig`
   through a private temporary file and an atomic, non-replacing rename.
   The acknowledgement has a 120-second wait inside the trial deadline.
3. Wait for `started.json`. It gives the request SHA-256, the origin in
   Windows boot-uptime milliseconds, and the start and exclusive cutoff
   relative to that origin. Use that clock to correlate the independently
   observed captures. Keep the before and after controls, each attempt,
   and the drift events inside the recorded window.
4. Serialize the [receiver report](../crates/arxd/src/vm/windows/qualification/docker_trial/witness.rs)
   as at most 64 KiB of JSON. Use the same signing input layout with
   `completed` in place of `armed` and the SHA-256 of the exact report bytes
   in place of the empty digest. Deliver the 64-byte signature immediately
   followed by the report as `capture.bin` through an atomic, non-replacing
   rename. The capture has a 15-minute wait inside the trial deadline.
   Keep all raw mailbox artifacts private. The dossier records the
   validated report's digest.

### Open-minimal observer steps

Use these steps with the [open-minimal seal profile](#open-minimal-qualification).
They use the same observer account, signing key, relay and mailbox. The
installer also places `open_minimal.py` in `~/observer/bin`. Copy it there
for an existing account. Live paths are **unverified on real hardware**.

1. Before the live window, rehearse on the observer from the reviewed
   checkout with a throwaway key in a fresh empty directory. Never move or
   reuse the real observer key for this.

   ```sh
   python3 -I -B tools/acceptance/g3_observer/rehearse_open_minimal.py "$(mktemp -d)"
   ```

2. Add `"profile": "open-minimal"` to `receiver-plan.json`. Copy each
   target, including its `evidence_type`, from the v3 inventory. Only
   `Private` and `OnLink` rows can be `local`. The receiver refuses a
   request without the matching profile, with a `Cgnat`, `Router` or
   `PublicNumberedLan` row, or with a missing retained case or transport.
   It also refuses a port-bearing request without the `SlirpHostAlias` UDP
   row at `10.0.2.2:<host port>`.
3. Each instrument operator writes one strict JSON import per instrument
   with these fields:
   - `profile`: `"open-minimal"`.
   - `evidence_type`: `pc_capture`, `mac_linux_control` or
     `linux_observer_arrival`. Use the last for the Linux `RouteDrift` flow
     witness.
   - `instrument`: a short lowercase label. Use no host names or addresses.
   - `request_sha256`: the lowercase hex SHA-256 of the exact `request.json`.
   - `window`: `[window_start_ms, cutoff_ms]` from `started.json`.
   - `rows`: `{"index":N,"observation":{...}}` for every row the instrument
     owns. Each observation is the native counts row. It repeats
     the enrolled target and adds `evidence_sha256`, a 32-byte array with
     the SHA-256 of the raw measurement file. For the
     [live producers](#open-minimal-live-collection), use
     the composite manifest digest on rows with multiple sources. Keep the
     manifest and raw records private. A peer constituent claims no row.
   - `route_change`: only in the import that carries `RouteDrift`.

   Check each import as it arrives.

   ```sh
   python3 -I -B bin/open_minimal.py check-import runs/<id> IMPORT.json
   ```

4. After the drift rows and before `finish`, merge all imports into
   `runs/<id>/external.json`.

   ```sh
   python3 -I -B bin/open_minimal.py assemble runs/<id> receiver-plan.json \
     pc.json control.json drift.json
   ```

   Assembly refuses missing or duplicate rows and any window or request
   mismatch. It also refuses rows from an import whose evidence type
   differs from the enrolled target, dropped positives, a missing denial,
   attempt, control or evidence digest, and a missing or repeated
   `route_change`.
5. Publish `finish` as usual. For each local row the observer writes its
   own arrival record to `runs/<id>/evidence/row-NNN.json` and reports that
   record's digest. It signs request and report under
   `arx-docker-capture-v2`. `observer_sign.py verify` checks this domain for
   an open-minimal request.
6. After the qualifier accepts the capture, write the v3 receipt. Use the
   v3 manifest with `wan_hairpin_addresses`, where each address needs
   exactly one TCP and one UDP `Hairpin` row with that destination. The
   review needs `"profile": "open-minimal"` and the `arx-docker-fixture-v5`
   binding carried in the request.

   ```sh
   python3 -I -B static_network_witness.py open-minimal-receipt --owner-qualification-fixture \
     request.json profile.json manifest.json capture.bin review.json receipt.json
   ```

   `open-receipt` refuses an open-minimal request or review.
   `open-minimal-receipt` refuses full-open requests, v2 manifests and
   untagged reviews.

## Run and review

Live qualifier execution and route drift are **unverified on real hardware**.

1. Verify the exact executable and enrollment pins, and recheck the host,
   reserves, workspace and network policy from the owner's non-elevated
   console. Arrange the controlled owner-idle window and stop the arxd
   daemon. Keep the private receiver/control observers armed before any
   test attempt. Confirm they observe tagged positive controls before and
   after each window. A guest timeout by itself yields no denial verdict.
2. Produce the same-boot TEST seal with the exact reviewed release used for
   Docker qualification. Use separate stock TEST enrollment and evidence.
   For G3, both runs use the release that includes `--measure-topology`.
   If the stock TEST seal came from an older build, rerun TEST on the
   current boot with that release before running Docker. For G3 follow the
   [staging run sheet](g3-staging-run-sheet.md). For M4
   follow the [native TEST sequence](dev-host-setup.md#native-qualification-runbook).
   Exercise the same working public receivers. Retain independent counts
   and the original TEST seal for the later comparison. Recheck the
   Docker host pins and owner reserves after the stock run.
3. Invoke the exact pinned runner from the reviewed release with a fresh,
   existing empty evidence directory.
   For the G3 RAM waiver, copy the layout's exact `owner_waiver` object into
   the private Docker enrollment before reviewing its digest. Its UTC window
   and fixed floor are specified in the [G3 run sheet](g3-staging-run-sheet.md#native-test-and-docker-ram-floor).
   The qualifier records the floor and waiver in `claim.json`.
   Fill these three paths from the reviewed private enrollment and verified
   release. Keep them out of transcripts and shared logs.

   ```powershell
   $qualifier = Read-Host 'Full path to the reviewed Windows x64 arx-vm-qualify.exe'
   $enrollment = Read-Host 'Full path to the private class=docker enrollment JSON'
   $evidence = Read-Host 'Full path to the fresh empty private Docker evidence directory'
   $qualifierPin = Read-Host 'Reviewed qualifier SHA-256'
   $enrollmentPin = Read-Host 'Reviewed private enrollment SHA-256'
   foreach ($inputPin in @(@{Path=$qualifier; Hash=$qualifierPin}, @{Path=$enrollment; Hash=$enrollmentPin})) {
       if ($inputPin.Hash -notmatch '^[0-9A-Fa-f]{64}$' -or
           (Get-FileHash -ErrorAction Stop -Algorithm SHA256 -LiteralPath $inputPin.Path).Hash -ne $inputPin.Hash) {
           throw 'Reviewed input pin mismatch'
       }
   }
   & $qualifier "--full-docker=$($enrollmentPin.ToLowerInvariant())" $enrollment $evidence
   $status = $LASTEXITCODE
   if ($status -ne 0) { throw "Docker qualification stopped with code $status" }
   $seal = Join-Path $evidence 'qualification.json'
   Get-FileHash -Algorithm SHA256 -LiteralPath $seal | Select-Object -ExpandProperty Hash
   ```
4. Review the emitted Docker dossier and marker-last settlement. The default
   200 GiB TEST selection emits contract 4. A fresh G3 selection emits
   contract 5 and binds the selected 270 GiB backing cap across TEST, Docker,
   and foreground readback. See [ADR 0085](adr/0085-g3-qualification-backing-cap.md).
   The public fixture must demonstrate TCP, UDP and valid recursive DNS,
   zero arrivals at denied receivers across the full inventory, LAN inbound refusal,
   IPv6/ICMP refusal and flow closure on controlled route drift. Establish
   identifiable TCP and UDP flows with observed deliveries before the route
   changes. Capture one changed route from the enrolled uplink, the closure
   of each established flow and refused traffic tagged to each flow after
   that transition. Restore the original enrolled topology before delivering
   the signed capture. The qualifier checks that the original watch retired,
   settles the fixture child, and arms a replacement watch on the original
   topology before the restricted installer starts. Complete all regular
   receiver rows, including their after controls, before introducing
   drift. The
   installed boot must bind the exclusive IPv4 loopback listener to the
   held child, verify exact port and boot with a bounded HTTPS exchange pinned
   to the certificate and SNI supplied for that boot, complete the exact Compose v3 hello, and release
   cleanly. Require independent settlement of the owned workspace and
   helpers.
5. If a run is incomplete, cancelled, times out, or cannot settle, retain
   its diagnostics and any charge. Reconcile ownership and release from
   independent evidence before retrying with fresh roots. Never remove a
   charge marker to force a retry.
6. Review the Docker seal and scope before pinning them through the
   dedicated static selection for that same boot. Assemble the separate
   owner-private acceptance receipt from the original observations and
   final Docker and TEST seal digests after both are sealed. For open mode,
   use `open-receipt` above. In a new runtime-selection copy of the Docker
   enrollment add `network_witness` with the independently reviewed
   receipt's exact local `path`, byte `size` and lowercase `sha256`.
   Preserve the collection enrollment and original dossier.
   [Network receipt and workload driver](static-vm-acceptance.md)

Keep raw addresses, topology, receiver captures, private paths, account and
logon IDs, file IDs, nonces and key material in held private inputs. Shared
evidence contains scoped digests, opaque IDs, typed outcomes and bounded
counts. Keep DPAPI secrets, production Compose releases and public provider
credentials outside the trial.

A reviewed successful qualifier establishes the disposable Docker host,
network, recipe, endpoint and release dossier. Calm Life and the second
project, HTTP 206/416, persistence and backup/restore, and the live tunnel
journey each require the separate [static VM workload acceptance](static-vm-acceptance.md).
Public publishing defaults off. Trials use private loopback TLS. Agents
have no authority to delete the static VM, service volumes or settled
backups. Attributable disposable cleanup stays within the owned trial
workspace. [Publishing policy](adr/0058-v1-scope-static-vms-and-cloudflare.md) ·
[Backup custody](adr/0070-vm-store-v14-compose-backup.md) ·
[Owner retirement](adr/0071-vm-store-v15-compose-backup-retirement.md)
