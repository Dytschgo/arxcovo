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
  for the mode being qualified. For G3 open mode use
  `11.1.3-arx-egress-3` from the
  [policy v2 receipt](../tools/qemu/public-egress-v2-receipt.json).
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

Use the reviewed policy-v2 bundle from ADR 0087 PR 2a. Add a required
`topology` object to the pinned fixture network profile, alongside the
unchanged public TCP and DNS targets. It contains IPv4 `vpn_target` and
`management_target` addresses whose unconstrained best routes leave through
other interfaces, and a `downstream_lans` array of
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
zero arrivals. Use the existing observer procedure for the other rows and
for signing the complete report.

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

## Exchange receiver evidence

The mailbox protocol is covered by deterministic tests. Keep the mailbox on the
qualifier host and the signer and signing key on the independent observer.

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
