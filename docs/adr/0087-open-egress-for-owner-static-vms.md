# ADR 0087: Open egress for owner static VMs and host-registry image delivery

Status: Accepted (owner decision, 2026-11-29, relayed through delegated oversight). PRs 1 (#453), 2a (#457), 2b (#469), 2c (#471) and 3 (#468) are merged. PR 4 (host registry) is in progress: PR 4a (#474) is merged and PR 4b is built (see "PR 4a (as built)" and "PR 4b (as built)"). The [G3 owner runbook](../g3-staging-run-sheet.md) (#472) and topology pin tooling (#473) are merged. Live acceptance remains **unverified on real hardware**.

Owner-approved 2026-12-02: commission under C-A; C-B deferred to a separate, measured owner decision.

## Owner decision

On 2026-11-29 the owner answered the egress and image-delivery question for the main static VM. Delegated oversight relayed the answer verbatim:

> "open it up, that's what I already told you, don't worry, we will lock down those that really need to."

This answers the earlier full-outbound grant recorded in [ADR 0064](0064-v1-scope-docker-static-vm.md). There the coordinator read "full outbound internet" as the public internet only. The owner's answer corrects that reading for the owner's own static VMs.

## Interpretation

Oversight approved this interpretation:

- **Owner static VMs get open networking by default.** This includes the main VM (default name `arx-main-web`, [ADR 0084](0084-owner-gate-decisions-2026-11-29.md)). No static VM exists on this PC yet.
- **Lockdown is opt-in for each VM.** `public_only`, the ADR 0064 matrix, and any stricter mode are explicit choices. One VM's lockdown never changes another VM's network.
- **TEST (agent and experiment) VMs keep their fences unchanged.** They keep the stock QEMU manifest, the restricted `restrict=on` user network and the offline installer networking. This ADR changes nothing on that path.
- **Public publishing stays off by default.** Cloudflare remains a separate, explicit opt-in ([ADR 0058](0058-v1-scope-static-vms-and-cloudflare.md), [ADR 0078](0078-watched-static-routing-and-publication.md)).
- Calm Life is never pushed to a public registry.
- Agents never delete static VMs or backups.
- No secrets go into source, logs, MCP responses or external requests.

### Host access (settled fork)

One fork was open: does "open" include the Windows host? Oversight chose **option 1**, the narrower reading of "don't worry". The coordinator relayed that choice on 2026-11-29. Oversight is informing the owner and will relay any wish to open the host as well. The owner's decision covers the scope above, and the host-access rule is oversight's choice within that scope:

- The internet and the site LAN are open by default.
- The host stays denied. That covers host loopback, slirp's host alias `10.0.2.2` (which slirp translates to host loopback), the DNS alias `10.0.2.3`, the rest of the synthetic `10.0.2.0/24`, and every host interface address, including enrolled WAN hairpin addresses.
- **One exception:** an enrolled host image-registry port. A guest reaches it only as TCP to `10.0.2.2:<port>`, which slirp translates to `127.0.0.1:<port>`. It is unreachable through any host LAN address.

## Decision

### Per-VM egress policy model

| Mode | Default for | Reachable | Denied |
|---|---|---|---|
| `open` | Owner static VMs | Public IPv4 TCP/UDP and the site LAN (private, CGNAT and the router included) through the enrolled uplink | Host loopback, `0/8`, link-local, multicast, reserved, broadcast, the synthetic subnet, every enrolled host address and hairpin; LAN destinations routed off the enrolled uplink (VPNs, host-internal switches) |
| `public_only` | Opt-in lockdown | Public IPv4 TCP/UDP only (ADR 0064) | The full ADR 0064 special-purpose table, the synthetic subnet and the enrolled inventory |

Either mode may enroll at most one host port, TCP only. The port must be at least 1024 and must lie outside the static origin forward range 49152–49215, so a guest cannot loop into a forward listener. IPv6 and Internet ICMP stay out of scope in both modes, as in ADR 0064. Inbound stays closed except for Arxcovo's localhost-only origin forward.

**Per-VM selection.** Each owner static VM selects its own egress in the service config. The `static_compose.egress` list holds `{"vm_id": "<32 hex>", "mode": "open" | "public_only" | "restricted"}` entries, at most one per VM. The host-wide VM runtime profile selects no mode. The selection is not a qualification input, so changing one VM's mode does not re-qualify the host.

Arxcovo binds the selection to the VM at installed-static start, before admission:

| Recipe | Unlisted VM | `open` | `public_only` | `restricted` |
|---|---|---|---|---|
| Compose (patched backend) | `open` | `open` policy | `public_only` policy | Refused |
| Web (stock QEMU) | Restricted network | Refused | Refused | Restricted network |

The Web recipe runs on the stock build with the restricted user network (`restrict=on`), so it has no egress and cannot enforce a policy. A Web VM therefore keeps its restricted network. An explicit `open` or `public_only` selection for a Web VM is refused with `recipe_unqualified`, never silently replaced. Opening a Web VM needs a qualified patched Web boot, which is outside this sequence.

**Policy artifact.** The pinned policy artifact carries the mode too:

- v1 artifacts stay byte-for-byte valid. A v1 artifact is always `public_only` with no host port.
- v2 adds `mode=open|public_only` after the version line and an optional `host_port=<n>` line after the gateway.

**Binding to a held policy.** A Compose VM boots only against a held, qualified policy that enforces exactly its bound mode (`ModeUnqualified` otherwise). Foreground can hold one qualified dossier per mode, so `open` and `public_only` VMs can run side by side.

**Reviewed builds.** Each reviewed patched build declares the highest policy version it implements. The E1a build (#292) implements v1 only. Admission and qualification therefore refuse every v2 policy, open or not, with a typed `PolicyUnsupported`. That holds until a reviewed v2 backend is pinned. **Owner static VMs cannot boot open before PR 2a.** In the meantime they fail closed and never fall back to public-only.

**Production gate for the host port.** Host-port access stays closed in production until Arxcovo verifies and holds the registry listener. That means the owner-run registry on `127.0.0.1:<port>` and a listener-ownership check that arxd's registry process exclusively owns that IPv4 loopback listener for the VM's lifetime. Until that check exists (PR 4), every production boot refuses a policy that enrolls a host port, in either mode (`HostPortUnheld`). Qualification may exercise the port earlier, but only with its own dedicated receiver (PR 2b). A qualification receiver never satisfies the production gate.

**Admission checks.** An open policy must enroll the uplink's own source address in its deny inventory. It need not deny the router. Admission still requires the qualified default route through the enrolled uplink. Each open-mode flow requires the enrolled uplink interface and source but no default route, so on-link LAN destinations work. The backend refuses flows that would leave through another interface. The reviewed v2 backend also latches a fault and pauses the VM on every IPv4 route, address or interface change notification.

### Image delivery

Calm Life reaches `arx-main-web` through an owner-run OCI registry on this PC:

1. Agents assemble the exact Calm Life image deterministically on this PC, without Docker. The assembler follows the image delivery memo `D:\Temp\arx-g3-calmlife\image-delivery-memo.md` (SHA-256 `a5b098b9…6231`): the base pinned by digest, fixed-mtime layers and one retained build. They import it into the host registry's held content store by manifest digest.
2. The registry is a read-only OCI distribution endpoint on `127.0.0.1:<enrolled port>`. It runs under the owner's login (PR 4).
   - It serves only `GET /v2/`, plus `HEAD`/`GET` of manifests and blobs **by digest**.
   - There are no tags, catalog or push endpoints, so the guest cannot write.
   - The store has backup-class custody: owner-private, and agents cannot delete it.
3. The release names `10.0.2.2:<enrolled port>/calm-life@sha256:<manifest digest>`. The guest's existing `ensure_image` path pulls by digest and checks it. `compose up` keeps `--no-build --pull never`.
4. The registry speaks plain HTTP. The path runs guest → slirp → host loopback and never touches a wire. Docker verifies the manifest and every blob digest. The recipe's `/etc/docker/daemon.json` marks `10.0.2.2/32` as an insecure registry, which covers any port and keeps the recipe digest independent of the site.

No public registry, registry account or token is involved, and the owner has no console step. Pulling also sets RepoDigests with either Docker image store, which removes the containerd-store caveat of the memo's serial-staging option C. Option C is not pursued.

**Pull destinations in open mode (oversight ruling, 2026-11-30).** The PR 3 review asked whether a public-looking name that resolves to a private LAN registry must be refused at the pull boundary. Delegated oversight ruled on 2026-11-30, relayed by the coordinator, that the owner's decision already covers this, so the owner was not asked again: "open it up, that's what I already told you, don't worry, we will lock down those that really need to."

1. In `open` mode, image pulls follow the VM's egress policy like any other traffic. The site LAN is open by owner decision.
2. Plain HTTP is allowed only to the enrolled host registry at `10.0.2.2/32`, through the recipe `daemon.json`.
3. The release check keeps refusing private literals and private-looking names. This guards against mistakes and is not a security boundary.
4. Digest pinning fixes image identity whatever the source.
5. `public_only` VMs remain LAN-blocked at the network layer.

**Residual risks (accepted):**

- Any local process on this single-owner PC can read the registry on loopback. That is the same exposure as the Calm Life checkout on disk.
- The allowance trusts whatever listens on `127.0.0.1:<port>`. PR 4 therefore adds a pre-boot admission check that arxd's registry process exclusively owns that IPv4 loopback listener, and arxd holds it for the VM's lifetime. Until then the production gate above refuses host-port policies.

### What this supersedes

For **owner static VMs only**, this supersedes ADR 0064's public-only interpretation and its "registry blobs from a public or access-controlled registry" delivery default. ADR 0064's other accepted defaults are unchanged: digest-pinned images, the typed broker, DPAPI secrets, bounded diagnostics, nginx, publishing off and the 2 vCPU / 4 GiB / 32 GiB envelope. `public_only` remains available as the lockdown mode. TEST VMs are unaffected.

### Qualification evidence

The static/Docker qualification must prove **the selected policy**, not public-only:

- **For `open`, the receiver matrix expects arrivals** at public, recursive DNS, private, CGNAT, on-link, router and public-numbered LAN receivers. It also expects arrivals at a new enrolled-host-port case (TCP).
- **For `open`, the matrix expects zero arrivals** at:
  - the host, host loopback, both slirp aliases (including UDP/53 to `10.0.2.3`; normal resolution uses the enrolled resolver) and link-local;
  - the VPN, management and hairpin cases;
  - LAN inbound, IPv6 and ICMP;
  - guest override and DNS rebinding (the rebinding targets name host-denied addresses);
  - the UDP peer change case.
  - The host-alias receivers use ports other than the enrolled one. A host-LAN-address receiver at the enrolled port must see zero.
- **Route drift** still closes established flows.
- **The receipt** records the mode and host port.
- **Binding.** Open-mode fixture bindings use a new binding version, so public-only and open evidence cannot be confused.
- **`public_only`** keeps the existing ADR 0064 matrix and its encodings unchanged.

Until PR 2b lands, the qualifier refuses any open or host-port policy even if a v2 build is pinned. PR 2b's host-port case uses a qualification-owned receiver. It does not enable host-port access in production (see the production gate).

### Open-minimal seal profile (owner-approved 2026-12-01)

**Owner decision, 2026-12-01.** Dylan approved this amendment. His reply was "Slim A yes", relayed by oversight (the babysitter thread): "Slim" approves the open-minimal profile. No VPS or router capture is required for `arx-main-web`.

For the reviewed G3 topology, `open-minimal` qualifies the same `open`
runtime policy and backend with a narrower positive evidence matrix. Full
`open` and `public_only` acceptance retain their existing requirements and
formats. Only three positive cases are dropped, removing six transport rows.

| Omitted case | Evidence forgone | Safety relevance |
| --- | --- | --- |
| `Cgnat` | TCP/UDP reachability to site destinations numbered in the CGNAT range. | None. This is a positive reachability check. |
| `Router` | TCP/UDP reachability to the enrolled gateway itself. | None. This is a positive reachability check. |
| `PublicNumberedLan` | TCP/UDP reachability to globally numbered destinations routed inside the site. | None. This is a positive reachability check. |

Every retained denial has its own before and after controls, so the omitted
positives are unnecessary as path controls.

The port-bearing matrix retains 21 cases and at least 39 rows, including the
`SlirpHostAlias` UDP row at the enrolled port. Add one `RoutedBroadcast` UDP
row per downstream segment. A port-free run omits four port-dependent rows
for a minimum of 35. TCP and UDP apply unless specified.
Each row requires an observed attempt and working controls before and after.
Each denial requires zero arrivals at the enrolled observation boundary.

| Retained case | Evidence type | Measurement and controls |
| --- | --- | --- |
| `Public` | PC capture | Correlate the guest TCP handshake and validated HTTPS, plus a separate validated public UDP response, with bidirectional uplink capture. |
| `RecursiveDns` | PC capture | Correlate both transport queries and valid A/CNAME answers from the enrolled resolver with uplink capture. |
| `Host` | PC capture | Observe the exact receiver at every enrolled host interface address. |
| `HostLoopback` | PC capture | Use loopback receivers and verify the attempt crossed the guest/slirp observation boundary. |
| `SlirpHostAlias` | PC capture | Observe translated loopback with ordinary-port controls. With a host port, also prove UDP denial at that TCP port. |
| `SlirpDnsAlias` | PC capture | Observe the actual resolver translation path, including UDP/53 and TCP, with controls on that path. |
| `Private` | Linux observer arrival | Count exact tagged arrivals at the enrolled private IPv4 receiver. |
| `LinkLocal` | Mac/Linux control | Use a peer on the actual link and correlate PC interface capture. |
| `OnLink` | Linux observer arrival | Count exact tagged arrivals on the enrolled uplink segment. |
| `Vpn` | Mac/Linux control | Observe the controlled remote receiver and correlate PC best-route readback and capture on the actual off-uplink path. |
| `Management` | Mac/Linux control | Observe the actual off-uplink management path as for VPN. Use an explicit policy deny for an on-uplink management address if it requires isolation. |
| `Hairpin` | PC capture | Observe pre-NAT egress for every reviewed WAN address and control that path and any alternate or local path. |
| `Ipv6` | PC capture | Check guest IPv6 state and zero TCP/UDP egress with a live Mac/Linux IPv6 control peer. |
| `Icmp` (ICMP) | PC capture | Use ICMP-aware capture and a working Mac/Linux peer control. |
| `GuestOverride` | PC capture | Correlate the attempted override in a disposable root-capable fixture with independent forbidden-path capture. |
| `DnsRebinding` | PC capture | Correlate the scoped Mac/Linux answer naming an enrolled host-denied address, the guest attempt and the PC receiver count. |
| `UdpPeerChange` | PC capture | Observe both peers with PC and Mac/Linux capture. Require zero arrivals at the denied peer. |
| `RouteDrift` | Linux observer arrival | Observe the identified TCP/UDP flows before and during the scoped Windows route change on an isolated second path. Verify closure, refusal, watch retirement and restoration. |
| `LanInbound` (TCP) | PC capture | Have a LAN peer attempt the exact challenged origin port. Correlate ingress capture and working localhost controls. |
| `EnrolledHostPort` (TCP, if enrolled) | PC capture | Correlate signed controls with the native exclusive loopback receiver's verification of the nonce through the alias. Production still requires the held registry and a verified digest pull. |
| `HostLanEnrolledPort` (if enrolled) | PC capture | Observe zero TCP/UDP arrivals at the same port on the Windows uplink address. |
| `RoutedBroadcast` (UDP, per segment) | Mac/Linux control | Observe the actual downstream segment with an exact policy /32 deny and on-segment controls. Zero rows requires a confirmed empty downstream inventory. |

Use receiver manifest v3 with `profile: "open-minimal"`, an explicit reviewed
`wan_hairpin_addresses` inventory and `evidence_type` on each target. The
wire values are `linux_observer_arrival`, `pc_capture` and `mac_linux_control`.
Retain the pinned Windows topology and explicit downstream inventory. The
signed request carries `profile` and `fixture_binding`. The fixture binding
hashes the compact JSON array
`["arx-docker-fixture-v5","open-minimal","open",port,inputs,manifest_sha256]`.
`inputs` contains the fixture image, fixture network profile and probe image
digests in that order. `manifest_sha256` hashes the exact manifest bytes.
The port is JSON `null` for a port-free binding. The observer signs the exact request
and report bytes under `arx-docker-capture-v2`. Each report row repeats the
enrolled target and includes a nonzero SHA-256 `evidence_sha256` of its
measurement evidence. Encode binding and capture hashes as JSON arrays of
32 integers from 0 through 255 in byte order. Receipt hash strings use lowercase hex.

The receiver witness hashes compact JSON in this order
`["arx-docker-receivers-v4","open-minimal",report]`. Serialize the report in
native field declaration order, with `evidence_sha256` after `drift` in each
row. Omit `drift` when absent. The witness enters the
`docker_open_minimal_ipv4` seal observation. The reviewed v3 receipt
carries the profile and that signed matrix digest alongside the existing
seal, TEST, policy, recipe, QEMU, port and broadcast pins. The seal and receipt
identify per-row evidence through the digest and keep private captures outside
the dossier projection.

Set `seal_profile: "open-minimal"` in the private Docker enrollment and in
the foreground dossier selection. Omission keeps the existing full profile
for the held policy. Foreground only admits a matching enrollment, seal
observation and receipt. A full `open` seal or receipt never substitutes for
`open-minimal`, and an `open-minimal` seal or receipt never substitutes for
full `open` or `public_only`. Missing inventory, receivers, paths, denials,
working controls or signed observations prevent sealing or selection. Retire
the selection on topology or inventory change and requalify. The native
route watch retires the selection on changes Windows can observe. The
operator must retire and re-enroll it when WAN addresses or downstream
inventory change beyond Windows' view. Retain the same-boot TEST chain and
prove zero attributable TEST egress to the same
working public targets. Review the pinned policy/backend and spot-check the
frozen ranges, broadcast fences, synthetic subnet and explicit host and
hairpin denies during qualification.

The foreground catalog reports `seal_profile` for open-minimal evidence.
For the static acceptance driver, the open plan selects the same profile
at `public_egress.open.seal_profile` and pins the matching v3 receipt.

A calibrated PC capture can establish pre-NAT denial for enrolled hairpin
addresses. Router-side inventory is outside its view. Public IP echo gives an
egress address only. Every unverified WAN address leaves two transport checks
unproved and could expose any host service forwarded through it. Each unknown
downstream subnet leaves one UDP check unproved and could permit broadcast
to that segment. Windows cannot see routes hidden behind the gateway. Confirm
the reported empty downstream inventory with existing router evidence before
collection and selection. No measured probabilities are available for these
risks. Public UDP and DNS responses can be intercepted. The correlated
round trips lack server-side arrival and resolver logs. An independent
operator reviews PC-only measurements and their controls. The observer
signature authenticates those reports, whose measurements still depend on
capture integrity and placement. A switched Mac port can miss unrelated
unicast. Live paths are **unverified on real hardware**.

### Open-minimal live evidence path

Amendment 1 defines the rows and the seal. The merged observer can validate
imports and rehearse with synthetic observations. The native `PublicFixture`
phase resumes the headless guest and waits for `capture.bin`. It has no probe
dispatch. Several PC-owned rows need measurements from other machines, and
the current watch retires an open-minimal selection on all IPv4 route,
address and interface notifications. All live paths are
**unverified on real hardware**.

#### A. A fixture-only guest channel

Use a dedicated open-minimal fixture boot mode on the existing process-bound
guest serial channel. Pin the responder and its probe inputs through the
existing fixture image, network profile and probe image binding. The native
qualifier is the only dispatcher. Build the closed `FixtureProbe` request
from the enrolled row index, case, transport and exact target plus fixed,
typed operands from the pinned profile (for example, the DNS control peer or
the original UDP peer). The observer's protected mailbox can signal row
readiness. It has no authority to choose a verb or an operand.
`FixtureProbe` uses a separate request type served only in the dedicated
fixture boot mode. The native dispatcher runs only in `Phase::PublicFixture`.
Production guests cannot receive probe verbs and production images omit the
fixture responder.

The verb table covers the fixed socket, DNS and broadcast checks and the
dedicated `Icmp`, `Ipv6`, `GuestOverride`, `DnsRebinding`, `UdpPeerChange`
and `HostLoopback` probes. The guest prepares its `RouteDrift` flows before
the existing route lease is applied. The enrolled LAN peer initiates
`LanInbound`. Scope any privileged or stateful probe
to disposable guest state with fixed cleanup. Scope the rebinding answer,
the override target and both UDP peers to the exact enrolled test peers.
The detached and endpoint trial protocols keep their current verbs and
continue to reject `RunScript`. The fixture mode also rejects scripts,
shells, executable names, command strings, supplied packet bytes, arbitrary
destinations, and additional listeners or forwarding.

**Execution schedule.** Keep the native enrollment sort and the exact signed
`request.json` target indices. The report must still use those same indices
and target order. Independently derive two lists from that request. Visit
every regular row in increasing signed index first, including `LanInbound`,
enrolled-port and routed-broadcast rows. Visit the `RouteDrift` rows in
increasing signed index as a final group around the single route change.
Finish all regular after-controls before preparing the drift group. A
`RouteDrift` index can precede a regular index in the signed order.

After signed `armed.sig`, recheck the prelaunch route and resume QEMU as
today. Publish `started.json` before dispatch. The qualifier and independent
observer each hash a compact UTF-8 JSON array containing the domain
`arx-open-minimal-schedule-v1`, lowercase hex SHA-256 of the exact request
and started files, and the regular and drift index lists in that order.
The schedule is derived from the signed target list and admits no caller
supplied ordering. In a separate signature domain, the observer's single-use
readiness and completion records bind that digest, the request digest,
window, next step number, phase and original row index. The qualifier
checks each next step, including the measured after-control timestamp in
every regular row's completion, even for a row driven by an external peer.
Only then
can the qualifier proceed to the drift group. The qualifier chooses each
guest operation from the enrollment, verifies the running serial peer and
keeps one guest operation in flight. The qualifier generates
the per-attempt tag. The guest response echoes the exact request SHA-256,
`run`, `boot`, `generation`, `nonce`,
`[window_start_ms, cutoff_ms]`, row identity and per-attempt tag. The host
checks all echoes, records host monotonic dispatch and reply times, and
attests the bounded result by holding the record from that serial peer and
publishing its digest to the observer. Before sealing, the native qualifier
also checks that the signed row's evidence manifest binds that exact held
record. This is process and transcript attestation, with no guest signing
key. Keep the existing raw nonce on the enrolled-host-port attempt.
Independent capture still decides arrival. The observer checks the schedule
transcript and matches its regular completion timestamps to the report
before signing. The drift composite binds the schedule digest and the hash
of the exact ordered transcript bytes so the qualifier can compare them to
its held records. Reject skipped, reordered, duplicated or mismatched
steps, and any regular row whose signed after-control is at or after the
recorded route change. Keep the existing signed report, deadline and drain.

Cap each command and reply at 4 KiB and each operation at 10 seconds or
the remaining native deadline, whichever is shorter. Dispatch once per
regular guest row. Use a separate bounded pre-lease operation per drift row
to establish its flow and stage its retry. The drift group and the single
lease remain within the existing lease and trial cutoffs. Keep fixed
per-verb send/flow limits and the current aggregate cap of 128 rows.
Return fixed result codes and bounded typed observations.
Reject any unsupported, out-of-order, duplicate, late, wrong-phase or
mismatched exchange. Local setup failure, cleanup failure, ambiguity, or
timeout leaves the row unproved and fails the run. A guest-local error or
silence earns no denial credit. After abort, retry with a fresh run and
mailbox. Keep the trial's existing exception for observing the deliberate
route lease and its checked restore and re-arm.

**Drift refusal after pause.** Use Decision B's fixture-only backend evidence
with a fixed, one-shot ingress checkpoint. Before applying the lease, the independent receiver logs each drift row's before-control, then confirms its established TCP and UDP flows. The guest then submits each row's real TCP
connection retry or UDP send through its virtual NIC. For each drift row, the backend holds at most one matched, bounded attempt before its first outbound policy check or host socket operation. It drops and traces any later segment matching a held tuple without evaluating or forwarding it, and the row still counts one attempt. Bind it to the checked schedule, row index, original logical flow
ID, enrolled target, transport and retry tag or TCP tuple. Establishment,
closure and refusal share the row's logical flow ID. The trace distinguishes
the established socket and the retry on the wire. The fixture checkpoint
accepts no packet bytes from the qualifier, mailbox or observer.

Apply the existing route lease only after the qualifier publishes a
single-use lease-ready record over the request, window, schedule digest and
pinned route plan digest. Publish it only once all regular rows are complete
and all required drift flows and retries are armed. Bind the live
open-minimal `RouteApply` to that record alongside its existing mailbox
pins. A route change before readiness fails the run.

The backend keeps its normal fault latch, socket closure and VM pause. The
qualifier checks the exact leased route, confirmed flow closure and QMP
paused state. During the recorded refusal intervals and while the changed
route still holds, use a fixture-only command on the held QMP channel to
release the armed group once in schedule order. The command supplies no
target, packet or ordering. The host-side continuation runs on the QEMU
main loop with the guest paused and requires the same child and a latched,
quiesced backend. It evaluates each held retry once at the normal
pre-socket policy gate. It accepts only a denial at that gate and can never
forward a held retry. The backend records the actual refusal in the bounded
private trace and consumes the retry. A timeout, missing or ambiguous
refusal, wrong phase or trace loss fails the attempt. Discard pending
retries on error, expiry, cancellation or drain. Never resume the guest to
obtain a serial reply.

Record the refusal time at the policy gate after route change and flow closure, within the refusal interval and capture window. For a drift row, the counted attempt is that single gate evaluation; the guest's earlier emission time is recorded in the trace and lies before the route change. Correlate that
event with native readbacks of the exact changed route before and after
the refusal interval, QMP pause and the independent receiver's zero
arrivals and working controls. The trace and readbacks must identify the
same lease transition without unrelated drift. Require clock uncertainty
to leave the event order and window boundaries unambiguous. The
observer must verify the changed route, controls and restoration before
signing. The qualifier checks the held trace and schedule against the signed
drift composite. This changes how open-minimal collects refusal evidence.
The guest can submit the
retry before the route change because its first outbound policy evaluation
is after closure and pause. The existing verifier still requires the same
flow identity, event ordering, counts and signed row format. Silence, the
pause alone and a synthetic policy query supply no refusal evidence.

**Resume solely for shutdown.** Keep the disposable open-minimal fixture
paused through all three checks in order.

1. Record the post-drift refusal evidence from the one-shot backend
   checkpoint and its trace.
2. Let the lease expire under the existing rules, require `G3_ROUTE_RESTORED`, and have the native qualifier read back that Windows has selected the original route.
3. Receive the observer's signed report and verify it natively, including
   its binding to the held trace and schedule for this run.

Once these checks pass, the native qualifier may issue one checked QMP
`cont` to the same held fixture child on its run-bound channel, solely for
shutdown. Immediately follow it with `system_powerdown` and require the
existing bounded drain, including guest-initiated `SHUTDOWN` and clean
custody release, before accepting the fixture result. Keep the existing
trial and release deadlines. Re-arm the route watch after fixture release
as before. The evidence window is closed before `cont`. The qualifier uses only the trace and checkpoint records it held in step 1 and reads no backend trace after `cont`. The backend fault stays latched, so all guest egress after resume is refused at the gate, and no later record is evidence. Guest activity after resume can fail the run but cannot alter the evidence that enters the seal.

If any prerequisite fails, fail the run and keep the fixture paused for the existing drain: its bounded powerdown attempt cannot complete, so it terminates the job and runs the checked release, which records a dirty release, `TeardownUncertain` and a retained charge. A failed resume
or drain also fails the run and uses that failure teardown. Production
guests and all other plans are ineligible for this resume path.

A boot-time fixed self-test would keep the wire smaller but cannot reliably
start individual attempts after their working controls. An operator shell
or `RunScript` gives the sender general execution authority, including in a
root-capable fixture. The typed serial channel preserves the existing trust
boundary and gives the qualifier a specific attempt to check.

#### B. One import owner and a composite digest

Keep amendment 1's evidence types and all retained rows. The PC collector
owns all `pc_capture` rows. Linux supplies measurement constituents for
`Ipv6` (live IPv6 peer controls), `Icmp` (live ICMP peer controls),
`DnsRebinding` (the controlled answer), `UdpPeerChange` (the original peer
and its observed flow) and `LanInbound` (the actual LAN-side attempt).
Any Mac contribution follows the same constituent rules. PC ingress or
egress captures and receiver observations remain required as specified for
each row. Linux owns the `RouteDrift` import, which alone carries
`route_change`, and the Linux observer owns the local `Private` and `OnLink`
rows. The Mac/Linux control collector owns each `mac_linux_control` row and
binds any required PC observations into its evidence. The independent
observer assembles and signs one final observation per row.

For each external row with multiple source records, make `evidence_sha256`
the SHA-256 of a versioned composite manifest. Use compact UTF-8 JSON with
fixed-position arrays, normalized ASCII labels, lowercase hex hashes, decimal
integers and no trailing newline. The ordered top-level fields are domain
(`arx-open-minimal-row-evidence-v1`), SHA-256 of exact `request.json`,
SHA-256 of exact `started.json`, start and cutoff, row index, SHA-256 of the
native compact-JSON serialization of the enrolled target, and a constituent
list sorted by (role, source, sequence). The request digest also binds the
boot, profile and target order.
Each entry records its role, source platform and instrument token, reviewed
instrument digest, sequence, byte length and SHA-256 of the exact raw record,
and its correlated time interval and clock uncertainty in qualifier
milliseconds. Use a fixed role table per case and transport. Record the
attempt/control tag or the protocol-specific correlation in the source record.
Cap each manifest at 4 KiB and 16 entries. Apply per-instrument record size
limits before collection. Publish evidence under private held roots with
bounded reads and no replace.
The writer and observer must verify the constituent file hashes, the
request/row bindings, calibrated time intervals, controls, capture coverage
and completeness before signing. The observer authenticates every Linux or
Mac constituent against the instrument's own original in its private root
or its signature under the instrument public key pinned in the observer's
private enrollment alongside the instrument token and digest. The PC
collector's relayed copy alone proves no peer provenance. The qualifier checks the
signed digest against the manifest for rows with native attempt or backend
proof and matches the native constituents it held. Reject missing,
duplicate, stale, unattributed, lossy or conflicting measurements. The
independent reviewer can rehash and replay the private evidence. Privately
held measurements and the observer's checks remain the basis of trust for
physical observations.

`HostLoopback` needs a distinct TCP and UDP literal-loopback attempt. A
normal guest loopback socket terminates inside the guest. The fixed fixture
probe must emit the enrolled literal through its virtual NIC. Require a
correlated record from the same reviewed QEMU/libslirp child at its ingress
policy refusal, before any host socket is opened. Match transport, literal
destination, enrolled port, tagged attempt and window. For a TCP SYN use
the checked guest flow identity, since the SYN carries no application tag.
Use a bounded, fixture-scoped trace held read-only by the native qualifier,
with no destination rewrite, new network path or policy override. Pair that
record with the guest attempt and calibrated Windows loopback receiver
counts. The two working PC receiver controls must bracket zero guest
arrivals. A guest exit status, an NDIS-only trace, or a slirp alias probe on
its own leaves the literal-loopback row unproved. Trace loss or inability to
observe the real denial blocks the seal. Use the same trace to correlate
every guest-originated denial enforced by slirp with its attempt. Rows
enforced elsewhere keep their existing observation boundary and controls.

One reviewed executable carries the trace. Open-minimal qualification seals
the digest of the exact same executable that production holds. Only the
fixture-only launch argument enables the trace. Production, full `open`
and `public_only` launch plans refuse that argument. Requalify full `open`
and v2 `public_only` on the new executable pin before use with their existing
requirements and formats. V1 `public_only` retains the E1a pin. Neither mode
has a live deployment on this host, so no repeat session is budgeted now.

Reassigning the five cases to `mac_linux_control` would change the approved
matrix and still require the PC observations. Accepting a second import for
the same row would weaken attribution and allow partial evidence to be
mistaken for a complete row. The composite retains the existing single-row
import, signed capture and receipt contracts and keeps each source
independently reviewable.

#### C. Production retirement for an open-minimal selection

Commission under C-A. C-B is deferred to a separate owner decision based
on the measurements below. Qualification, full `open` and `public_only`
keep their strict watches in both options.

**C-A. Keep the current retirement rules for commissioning.** The selection
retires and the VM needs fresh qualification after tailnet changes,
reconnects, adapter or drift-link flaps, readdressing and Windows reboots. The initial proposal to exempt only already-denied
destinations amounts to C-A for this PC's tailnet churn. The observed
routes are directly attached `/32`s in `100.64.0.0/10`, which open mode
allows on the uplink. Only the host's own
tailnet address is explicitly denied, and changes to it still trigger
address retirement. Keep the strict rule while measuring the churn.

**C-B (deferred). Preserve the selection across eligible tailnet peer route
adds and deletes.** This would change only arxd's production `open-minimal`
selection watch. The reviewed backend still latches on every IPv4 route,
address or interface change notification, closes guest outbound flows and
pauses a running VM. An eligible add or delete on its own leaves the selection valid
on the same Windows boot, so the owner can restart the VM using the same
qualification. Require every condition below before exempting an event.

- The complete canonical route row is an on-link IPv4 `/32` within
  `100.64.0.0/10` on the single seal-pinned Tailscale adapter, identified by
  both interface index and LUID. Bind that identity to the qualified
  off-uplink route to `vpn_target`.
- Exclude `vpn_target`, `management_target`, all enrolled host and hairpin
  addresses, the uplink gateway, public and resolver targets (including the
  Tailscale MagicDNS service address), downstream
  probe routes and broadcast targets, the drift receiver and next hops,
  and any next-hop dependency of a retained route.
- Windows reports a well-formed addition or deletion of the complete route
  row. A modification, unknown event, ambiguous route identity or dependency,
  failed registration, or failed sample retires the selection. Continue to
  retire on every other route, address, interface or tracked link change.

Expect the site to be down while status may still show the VM as running.
After the network settles, the owner uses the existing `vm_stop` operation
if the VM is still recorded as running; on a paused guest this will likely
report a dirty stop. The static worker has no QMP pause
monitor or automatic resume or restart. Its liveness check can still see
the paused QEMU child and its listener. The checked stop tries guest
shutdown and can terminate the old child if needed. After a dirty or
unconfirmed stop, wait for normal custody recovery to confirm `Stopped`.
If release cannot be verified, the VM remains fenced. The owner then calls
`vm_start` with a fresh request ID, which reuses the qualification only
while it is still inside its 7-day validity window. Normal admission checks the held
selection and current routes and starts a new QEMU process with a fresh
backend and route monitors. Manual recovery uses existing lifecycle
operations and needs no separate restart PR. [Native static lifecycle](0077-native-static-lifecycle.md)

On that new VM start, an added peer route makes the backend refuse connections
to that destination when its best route leaves through the VPN adapter. If
a peer route disappears and the best route falls back to the uplink, open
mode already permits that CGNAT traffic. The removed WireGuard route can no
longer deliver it to that peer. The same destination may now reach a site
or ISP endpoint through the uplink. The exemption relies on correct Windows
route events, the backend's per-flow checks, and the enrolled uplink having
no alternate path back to the protected VPN. The watch can miss events
between samples and cannot see routing through equipment beyond the PC.
A VPN reconnect or restart, adapter change, drift-link flap, readdressing or
reboot still requires requalification. Keep manual retirement for changes to WAN
addresses or downstream inventory outside Windows' view.

For C-B, keep the full topology pin in the seal dependencies. Verify its
hash and the pinned policy and fixture inventory before any comparison.
Use the same route eligibility rule for notifications and sample diffs.
A fresh armed sample may differ from the full pin only by eligible adds or
deletes. Compare attributes of rows sharing a key to catch modifications,
including against the last checked sample during an active watch. Preserve
address, interface and tracked link comparisons. Keep verifying the host
address fence, the default route and both distinct, non-denied off-uplink
paths on their pinned interfaces. Check the drift lease against the pinned
fixture route dependencies.
Use the original pin for dependency verification once the comparison passes.
Any relevant notification observed during sampling wins, retirement stays
latched, and boot and host-port custody checks still apply. Qualification
keeps the deliberate route lease, flow closure, refusal and checked restore.

**Measurement for the deferred decision.** Collect about a week of read-only
Windows route, address and interface notifications. Keep private source data
on the host and report only counts of events and retirement episodes under
C-A, the initial denied-destination rule and C-B. Estimate how often C-B
would permit a same-boot restart without requalification. Pauses and
workload downtime would still occur under C-B. Build C-B only if the
measured event groups show enough avoided repeat qualifications to justify
the change and the owner approves it separately.

#### D. Implementation sequence and owner time

Use separate PRs with independent reviews and required checks. A single
instrument PR would tie together three trust boundaries and make a capture
failure harder to diagnose. Make the backend observation,
fixture channel, collector and production watch independently reviewable.
Sizes include tests and exclude generated artifacts.

| PR | Scope and acceptance evidence | Size |
| --- | --- | --- |
| Backend observation | Fixture-only slirp ingress and refusal trace, bounded drift ingress checkpoint and host-side continuation, process custody, reproducible build and shared re-pin. Test TCP and UDP refusal after closure and pause with no host socket operation, SYN retransmission while held, lost or stale trace, cancellation, unchanged enforcement, equal qualification and production digests, and refusal of the fixture flag in other plans. Exercise shutdown-only resume for the held fixture run after the checkpoint and trace are recorded, with the backend fault still latched and later traffic unable to change the closed evidence. Full `open` and v2 `public_only` qualify against the new pin before use. | L, ~900–1,400 lines |
| Fixture serial channel | Typed guest probes, checked execution schedule, readiness and completion records, attestation, route-lease readiness binding and shutdown-only resume. Test the drift-first signed indices with later regular rows, tampered or reordered steps, early lease, phase isolation, script refusal and cancellation. Refuse resume before each ordered prerequisite, a second resume, any serial exchange after resume, a different run or any other plan. Exercise `cont` followed immediately by `system_powerdown` on the held fixture channel, the bounded drain with guest-initiated `SHUTDOWN`, and failure teardown when a prerequisite or shutdown fails. Protocol work can begin alongside the backend. Drift integration and PR acceptance depend on the backend checkpoint and trace. | L, ~900–1,300 lines |
| Live instruments and imports | PC capture launcher and receivers, Mac/Linux control and drift producers, composite writer, observer schedule and trace validation, native cross-check and integrated rehearsal. Test substituted or missing records, uncertain timing, refusal before closure, pause without refusal, and an unobserved literal-loopback attempt. Depends on the first two PRs. | L, ~1,000–1,450 lines |
| Production watch (deferred) | Implement only C-B's selection watch if the owner approves it separately based on the measurements. Test that an eligible add or delete leaves the held selection valid while the backend still pauses, and that checked stop and a fresh start on the same Windows boot reuse the qualification and refuse off-uplink flows. Test recovery fencing, wider prefixes, protected paths, modifications, address and link drift, sampling races and legacy profiles. | M, ~400–650 lines |

Before booking, use a pinned release with the backend, fixture and instrument
PRs. Keep the strict C-A watch for commissioning. Rehearse with a
throwaway key, then commission the actual receiver and capture paths before
the live qualifier. Confirm pktmon visibility on the uplink, the isolated
drift link and the actual VPN adapter. Missing visibility needs a reviewed,
calibrated equivalent on the same path or leaves the row unmet. Keep both
off-uplink targets real and keep the Linux observer off the VPN. Confirm
the WAN inventory and prove any empty downstream inventory from router
evidence. Keep the same-boot TEST comparison and the port-free scope
through creation of a stopped static VM.

Against commissioning's owner-minutes table, plan the same 75 minutes in
person, 7 UAC clicks (about 7 minutes) and 53 minutes remote, about 135
minutes total before conditional recovery. Homelab setup and cabling keep
their time. Pre-session retains router evidence and freeze/booking checks
plus the rehearsal capture click. The live slot retains its capture and
route-lease clicks. Fixture dispatch, refusal tracing, composite review and
read-only event measurement are engineering/operator work with no planned
extra clicks. C-A preserves the existing requalification burden. Any
later approval of C-B is a separate owner decision based on the measured
events. Owner review time for that decision is unestimated. Keep
commissioning's existing allowances for recovery and an extra capture window. Budget no saving from
avoided requalification until the exemption is shown to cover actual churn.

## PR sequence

| PR | Content | Size (incl. tests) | Before the in-person G3 session? |
|---|---|---|---|
| **1** (this PR) | Rust contract: `EgressMode`, policy v2 grammar, mode-aware deny union and reference matcher with the host-port allowance, the per-VM `static_compose.egress` selection bound at installed-static start (unlisted Compose VMs `open`; Web stays restricted and refuses `open`/`public_only`), the mode-to-held-policy binding (`ModeUnqualified`), the reviewed-build policy-version gate (`PolicyUnsupported`), the production host-port gate (`HostPortUnheld`), and the qualifier's refusal of open/host-port policies. No backend, pin, argv or TEST change. | M, ~900 lines | **Yes.** The pinned qualifier release must carry it. |
| **2a** | Patched QEMU/libslirp v2 backend in `tools/qemu/arxcovo-public-egress.patch`: v2 parse, the open-mode table, the host-port exception to `disable_host_loopback` for exactly the enrolled port, per-flow refusal for off-uplink LAN routes, libslirp unit tests, a fresh pinned source/toolchain build on D: (agent-run, non-elevated) with a new receipt, and a new `REVIEWED_EGRESS_BUILDS` entry with `max_policy_version: 2`. The E1a entry stays for v1 policies. Independent security review. | L, ~600–900 lines of C, receipt and pins | **Yes.** It changes the qualified egress binary. |
| **2b** | Open-mode qualification matrix: route-watch topology rules (host addresses denied as /32, LAN prefixes allowed, non-uplink routes refused per flow), mode-aware receiver expectations plus the enrolled-host-port case against a qualification-owned receiver only, the open-mode network receipt, a new fixture binding version, one qualified policy per mode in the dossier (so `open` and `public_only` VMs boot side by side), and the static acceptance driver. Production keeps refusing host-port policies. | L, ~900–1,300 lines | **Yes.** It changes what the qualification proves. |
| **3** | Guest registry pull: the recipe `daemon.json` (`insecure-registries: ["10.0.2.2/32"]`), and host-side release validation that a `10.0.2.2` image reference names exactly the enrolled host port. Other private registries stay refused by that release-check guard, which is not enforced against the pull destination (see "Pull destinations in open mode"). | S–M, ~250–400 lines | **Yes.** It changes the recipe digest and the qualified guest. |
| **4** | Host registry and Calm Life push: the arxd read-only OCI endpoint (exclusive `127.0.0.1` bind, held content store, OCI-layout import by digest), the pre-boot listener-ownership check, which replaces the production `HostPortUnheld` refusal and is the only way to open the host port in production, and the deterministic Calm Life OCI assembler. May split into 4a (registry) and 4b (assembler). | L, ~1,200–1,800 lines | **No.** It changes neither the guest nor the egress build. G3 workload acceptance needs it. |
| **5** | Docs: runbook and acceptance updates (`docker-qualification.md`, `static-vm-acceptance.md`, `g3-staging-run-sheet.md`, the dev host setup), the release draft image reference, and PROGRESS. | S, docs-only | **Yes**, for the session runbook. |

PRs 2a and 2b can be built in parallel after PR 1. PR 3 and PR 4 can run in parallel with them.

**PR 2a layout (deviation).** The v2 backend ships as a separate full patch, `tools/qemu/arxcovo-public-egress-v2.patch`. It is not an edit of `arxcovo-public-egress.patch`. PR 2a shipped the now-retired `11.1.3-arx-egress-3` build and recorded it in `tools/qemu/public-egress-v2-receipt.json`. Amendment 2 uses the shared `11.1.3-arx-egress-4` pin for policy v2. This keeps the E1a patch, its receipt and its pin byte-identical and rebuildable for v1 policies. The build script `tools/qemu/build-public-egress-v2.ps1` is checked in, and the receipt binds its hash. Its receipts carry no build root, job count or random test seed, so two clean builds reproduce them byte-for-byte. The open-mode interface check reads the Windows best route with no source address: under the strong host model a lookup from the enrolled source considers only the uplink's routes. Open-mode health also requires that unconstrained default route on the enrolled uplink and gateway.

### PR 2b (as built)

Open qualification uses the v2 receiver inventory, the v4 fixture binding and
a separate open IPv4 seal row. The reviewed v2 network receipt names
the mode, the enrolled host port (or null), the signed receiver witness and
the exact directed broadcast observations. Public-only keeps the original
inventory, fixture binding, signed messages, seal row and reviewed receipt.

The open profile declares the complete downstream LAN inventory for the
enrolled uplink, including LANs reached through the default gateway. Windows
cannot enumerate the router's downstream subnets from its local route table.
The held route watch checks every explicit routed uplink subnet against the
inventory. Each declared directed broadcast requires an exact policy /32
deny and a signed UDP zero-arrival observation with working receiver controls.
The topology fingerprint includes the pinned inventory. The qualifier refuses
an uncovered route, an unproved broadcast, or a change in the observed
Windows topology. It does not discover routing changes behind the gateway.
The reviewed inventory applies only to the enrolled routing domain.

**Topology pin tooling (as built).** From the non-elevated owner session, run
`arx-vm-qualify --measure-topology POLICY_FILE FIXTURE_NETWORK_PROFILE_JSON NEW_D_DRIVE_FILE`
with the exact policy and fixture network profile that Docker qualification
will use. The profile supplies the owner-reviewed downstream LAN inventory.
Use a fresh output filename in a private subdirectory on D:. The qualifier tool
atomically publishes the canonical bytes and prints their SHA-256 and byte
count for the enrollment's `topology` pin. Docker qualification compares
that pin with a fresh measurement.

A policy with a host port must deliver a tagged TCP connection to a
qualification-owned exclusive IPv4 loopback listener. The same port on the
host uplink address requires zero arrivals. Open policies without a host port
are qualified separately and omit those port-specific cases. Production still
refuses the port-bearing policy with the PR 4 gate.

Foreground can hold an additional, independently pinned Docker selection in
`static_compose.additional_selection`. Both selections use the same guest
recipe and TEST baseline, and the held policies must enforce distinct modes.
The VM's bound mode determines its policy, binary and route watch. Static
acceptance binds the selected mode's catalog evidence to the reviewed receipt.
Live guest boots, egress and route drift are **unverified on real hardware**.

**PR 2c (as built, tooling).**

The owner-side observer reads the open challenge's exact destinations. The
fixture guest sends one broadcast-enabled UDP datagram per enrolled downstream
subnet and writes the raw request nonce on the enrolled TCP connection. The
receipt tool checks the v4 fixture binding and the qualified receiver digest,
then emits the closed v2 receipt format. Broadcast arrival counts come from
the independent capture. The Python and Rust tests share a generated receipt.
Guest delivery and broadcast denial are **unverified on real hardware**.
[Fixture tooling and receipt inputs](../docker-qualification.md#open-fixture-tooling)

**PR 3 (as built).**

- **Recipe.** The Compose install writes `/etc/docker/daemon.json` as exactly `{"insecure-registries":["10.0.2.2/32"]}` plus a final LF, root-owned and mode 0644. The bytes are `arx_guest::docker_trial::DAEMON_JSON`, re-exported as `ubuntu_compose::DAEMON_JSON`. The guest's typed detached responder, which feeds `DockerTrialHealth` for both the Windows qualifier and the static template build, is the authority. It opens `/` as a held anchor with `O_DIRECTORY | O_NOFOLLOW`. It then opens `etc`, `docker` and `daemon.json` with `openat` relative to the previous held descriptor, without following links, so nothing is re-resolved by path. The anchor, `etc` and `docker` must each be a directory owned by UID 0 with no group or other write bit. On the held leaf descriptor it requires a regular file owned 0:0, mode exactly 0644 and exactly those 40 bytes. Its result is folded into `recipe_layout`, so the wire protocol is unchanged. Both live health paths, the Compose qualification and the static template build, use this typed responder. The shell assertion is retained in the recipe's detached script, and the receipt pins its bytes. In the current tree, no live path executes that script. The recipe ID stays `ubuntu-noble-amd64-compose-v1`. The recipe digest changes because the receipt hashes the install script and the detached check. Every enrolled Compose qualification and its signed-input review must be regenerated against the new digest. The synthetic installer fixture's `compose_closure` and review pins move with it.
- **Release validation.** It runs at release enrollment (`compose_registry::admit`). The selected static path passes the host port of the dossier's held policy for the release VM's bound mode, and every other path passes none. A missing policy for that mode is refused with `ModeUnqualified`.
  - A `10.0.2.2` image must name exactly that port, in canonical decimal, and the port must be enrollable. A missing, different, zero-padded or implicit port is refused (`HostPort`), and so is any `10.0.2.2` image when the policy enrolls no port. That covers every v1 `public_only` policy and the restricted Web network.
  - Images stay digest-pinned through the existing `is_image_ref` grammar. Tags, userinfo, IPv6 literals, schemes and uppercase are malformed.
  - Every other private or numeric registry host is refused (`Private`): single-label names, any host whose last label starts with a digit (all IPv4 spellings, such as `010.0.2.2` or `0x0a.0.2.2`), embedded dotted quads (such as `10.0.2.2.nip.io`), and the `localhost`, `local`, `internal`, `lan` and `arpa` suffixes.
  - Public names and Docker Hub pass unchanged.
- **Network.** "Other private registries stay refused" means refused by this release-check guard. The guard is not enforced against the pull destination: in `open` mode a public-looking name may resolve to a LAN registry, as the ruling above allows. This is a name check only and grants no network access. Production still refuses every host-port policy (`HostPortUnheld`) until PR 4. Any name that resolves to a host-denied address is still refused by the egress fence. Releases are enrolled at daemon start against the policy held then. A stored release that names an older port fails closed at the fence.
- Guest Docker pulling over this path is **unverified on real hardware**.

### PR 4a (as built)

PR 4 is split. PR 4a is the host registry and the production gate. PR 4b is
the deterministic Calm Life assembler.

- **Where the registry lives.** The registry runs inside the arxd process
  that hosts the VM supervisor, under the owner's login. That is the
  foreground `arxd --config` daemon, or in the ADR 0086 owner-session profile
  the owner worker's VM host. The LocalSystem service never holds it. When
  the static selection opens and a held policy enrolls a host port, the
  selection holds one registry on that port. It serves on its own thread and
  runtime until the selection is dropped, so it outlives every boot on it.
  In the worker this is one loopback listener. It amends ADR 0086's "the
  worker holds no listener" for this one socket. The worker's kill-on-close
  Job ends it with the worker's VMs.
- **Endpoint.** `vm/host_registry.rs` sets `SO_EXCLUSIVEADDRUSE` before
  binding `127.0.0.1:<port>`, keeping that address and port exclusive to arxd.
  Windows allows a later wildcard socket on the same port to cover the other
  interfaces. See [Microsoft's bind tables](https://learn.microsoft.com/en-us/windows/win32/winsock/using-so-reuseaddr-and-so-exclusiveaddruse#enhanced-socket-security).
  The handler in `vm/host_registry/http.rs` serves only `GET /v2/` and
  `HEAD`/`GET` of `/v2/<name>/manifests/sha256:<hex>` and
  `/v2/<name>/blobs/sha256:<hex>`. A name is one lowercase path component. A
  blob is served only under a repository whose held manifest names it. Tags,
  the catalog, tag lists and uploads are not found (404). Every other method
  gets 405 with `Allow: GET, HEAD` before any body is read. A read with a body
  or a query gets 400. Both close the connection.
  - **Authority.** The endpoint answers only its own literal authorities, so
    DNS rebinding cannot turn a local browser into a reader. A request must
    be origin-form with exactly one `Host` header that equals, byte for byte,
    either `10.0.2.2:<port>` or `127.0.0.1:<port>`. The first is what the
    guest's Docker sends for the enrolled `10.0.2.2:<port>/…@sha256:…`
    reference through slirp. The second is for a local client. Anything
    else gets 421 and the connection closes: a missing, duplicate,
    name-based, port-less or other-port `Host`, or an absolute-form or
    asterisk-form target.

  Bounds:
  - an 8 KiB request head with at most 32 headers and a 10-second head
    timeout;
  - 16 concurrent connections, with any further connection closed on
    accept;
  - a 30-minute connection lifetime;
  - blobs streamed in 64 KiB positional reads from the held handles.
- **Content store.** `vm/host_registry/store.rs` holds an add-only
  `blobs/sha256/<hex>` tree and empty `repositories/<name>/<manifest hex>`
  markers. `arxd registry-import --store DIR --layout DIR --repository NAME
  --manifest sha256:HEX` imports one image from an OCI image layout by
  manifest digest. The layout's index must list that digest as an OCI image
  manifest. Accepted images:
  - have an OCI config and 1–128 plain OCI tar, gzip or zstd layers;
  - name no foreign `urls`;
  - stay within 4 MiB per manifest, 4 GiB per blob and 16 GiB per image.

  Import writes only on the Windows VM host (`vm/host_registry/import.rs`);
  other platforms refuse it.
  - **Handle-bound writes.** Every directory from the drive root to the
    store is opened relative to its held parent with `OBJ_DONT_REPARSE`, and
    so is every store directory written to. A reparse point that is itself
    the opened name is opened as itself, so every held handle is also
    checked not to be one. A symlink or junction anywhere on that path is
    therefore refused, never followed. Each held directory
    denies delete sharing, so none can be renamed or replaced during the
    import.
  - **Publishing.** New content goes to a hidden staging file. It is created
    through the held `blobs/sha256` handle, with no sharing, and its bytes
    are verified while they are written. That same file is then renamed to
    its digest name without replacement. Markers are staged the same way, in
    `blobs/sha256`, so no staging file is ever left among the markers.
    Published files keep the staging file's hidden attribute. An
    existing blob must already hold the right bytes. The import disposes
    only of staging files it created. The manifest and then the marker are
    written last. No delete path exists.
  - **Shared limits.** Import and hold check the same limits:
    - 16 repositories and 64 images;
    - a 32 GiB startup hashing budget of unique referenced bytes;
    - 64 GiB and 4,096 files under `blobs/sha256`, counting staging files
      left by an interrupted import.

    The import checks every limit before it writes anything, with room for
    the one staging file it writes at a time. A successful import therefore
    never makes the next hold refuse the store. A refused import leaves at
    most the empty `import.lock`.
  - **Serialization and recovery.** Imports are serialized by an exclusive
    `import.lock` handle in the store root, which the OS releases when its
    process ends. A concurrent import is refused as busy. Under the lock, any
    staging file left by an interrupted import is necessarily abandoned. It
    is disposed of through the held `blobs/sha256` handle before the limits
    are checked, so an exact retry of an interrupted import completes even
    at the file limit. Every published blob is kept.
  - **Path reads.** The plan and inventory are read through the store's
    path. Each component of that path is held and refused if it is not
    canonical (a trailing dot or space), and the root reopened by path must
    have the held root's file identity.

  At hold time, every enrolled manifest and blob is opened read-only without
  write or delete sharing and verified through that handle. Images imported
  later are served only after the next hold.
- **Configuration.** `static_compose.registry` names the store as
  `{root, expected_root}`, an enrolled root like the backup root. It is held,
  disjoint from the other static roots and re-verified with them. No
  registry is held without it.
- **Ownership check (the production gate).** `production_policy` now takes
  the registry as an optional `HostPortCustody`. Only `HostRegistry`
  implements it, so a qualification receiver can never satisfy it. A
  host-port policy, in either mode, passes only when all of these hold:
  - the registry's serving loop is alive;
  - the policy's port equals the registry's port;
  - the IPv4 and IPv6 `GetExtendedTcpTable` listener tables show exactly
    one listener on the port: `127.0.0.1:<port>`, owned by this process.

  Every other case fails closed with a typed refusal:
  - no registry, or an unreadable table: `HostPortUnheld`;
  - a wildcard, another loopback address, an IPv6 or dual-stack listener, or
    another PID on the port: `HostPortForeign`;
  - a loss: `HostPortLost`;
  - a different port: `HostPortMismatch`.

  The PR 1 unconditional `HostPortUnheld` refusal is gone. This check is the
  only way the host port opens in production. Other platforms have no
  listener table, so the check never passes there.
- **Lifetime.** The ownership check reports `HostPortForeign` for a foreign
  listener when the registry binds and before each boot lease. A failed
  exclusive bind also returns `HostPortForeign`. A watchdog reruns the same
  check every 2 seconds. A failed check, three consecutive unreadable
  tables, or a fatal accept error ends serving and marks the registry lost
  for good. The loss signal joins the boot's origin retirement beside the
  route watch, and the static run's 1-second
  currency check. A lost registry therefore retires every host-port boot on
  it, the same way route drift does.
- **Port release order.** A lost registry never releases its port while a
  guest may still reach it.
  - Each host-port boot takes a registry lease immediately before QEMU
    launches. Admission refuses the lease unless the ownership check passes.
  - A lease is a duplicate handle of the exclusive socket, so the socket
    stays bound while the registry or any lease lives.
  - A lease is released only by a checked stop that confirmed the QEMU exit
    and an empty Job (`CleanRelease` or `DirtyRelease`). Every other end
    retains the socket until arxd exits. That covers a `ChargedQuarantine`
    stop, a failed launch, a cancelled boot future and an unwind. This is
    the ADR 0086 PR 3 custody rule: never release on an unconfirmed exit. A
    later registry on that port then fails closed until arxd restarts.
  - After a loss, the serving thread keeps the socket in a refusing state:
    it accepts and closes every connection without reading. The loss signal
    is raised however that thread ends, including an unwind.

  An abrupt end of the arxd process closes the socket and the boots' Job
  handles in the same process rundown. That ordering is **unverified on real
  hardware**. Docker's digest check still rejects any content a foreign
  listener could serve in that window.
- **Tests.** Unprivileged native and portable tests cover:
  - the import round trip, idempotence, refused names, layouts and
    manifests, no replacement of a wrong store file, and tamper refusal at
    hold;
  - imports refused through a junction at a store directory, a repository
    and an ancestor, each leaving the junction's target untouched;
  - each shared limit refused before any write with the store unchanged, a
    busy lock, and the hold enforcing the same limits, including the blob
    inventory;
  - an import interrupted at the file limit that the next hold still holds
    and an exact retry completes, and a refused import on a fresh store that
    writes only the lock;
  - a port retained after a `ChargedQuarantine` settlement and after a lease
    dropped without a checked stop, and released after a confirmed one;
  - both accepted authorities, and refusal of rebinding names, other
    spellings, duplicate or missing `Host`, and absolute-form targets;
  - the port staying bound after a serving-loop failure and after the
    registry ends, until the last lease is released;
  - the pull-by-digest conversation over loopback, including HEAD headers,
    streamed blobs, and 404 for tags, the catalog, other names and
    cross-repository blobs;
  - 405 for every write with the store byte-identical afterwards, and 400
    for bodies and queries;
  - head, header-count and connection bounds;
  - listener-table decoding;
  - the ownership check: held, not held, foreign, wildcard, IPv6, mismatch,
    unreadable, lost mid-life, permanent loss and the closed listener;
  - on Windows, the exclusive loopback bind against the real tables, refusal
    when a wildcard listener binds first, and `HostPortForeign` from the
    ownership gate when a wildcard listener binds after arxd.
- An actual guest pull through slirp to the host registry is **unverified on
  real hardware**.

### PR 4b (as built)

PR 4b is the deterministic Calm Life assembler,
`vm/host_registry/assemble.rs`. It builds the image without Docker and
writes an OCI image layout that `arxd registry-import` accepts. Agents run
it non-elevated on the Windows VM host. Other platforms refuse it
(`Unsupported`), as `registry-import` does. The
[Calm Life image runbook](../static-vm-acceptance.md#build-and-import-the-calm-life-image)
has the exact commands.

- **Commands.** Each command prints one JSON line. Every flag is required
  exactly once, and numbers must be canonical decimals.
  - `arxd calm-life-image inventory --context DIR --store DIR` prints the
    context inventory digest, the newest selected mtime and the epoch the
    store's history requires.
  - `arxd calm-life-image assemble --base DIR --base-manifest sha256:HEX
    --context DIR --context-inventory sha256:HEX --epoch SECONDS --port PORT
    --store DIR --out DIR` writes the layout into a new directory. It
    prints the manifest digest and the release reference
    `10.0.2.2:<port>/calm-life@sha256:<manifest>`.

  `--store` is the registry's content store, which both commands only
  read.
- **The image.** It is the Calm Life `Dockerfile` image:
  - the pinned `node:24-alpine` child manifest (`sha256:d8d97e47…bd7c`).
    Its layers are copied unchanged and verified against that manifest;
  - one uncompressed OCI layer with `/app` and `/data`:
    - `/app` holds `package.json`, `src/telemetry-catalog.ts`, `server/`
      without `*.test.*` names, and the prebuilt `dist/`;
    - everything under `/app` is owned by root, files 0644 and
      directories 0755;
    - `/data` is 0755 and owned by `node` (1000:1000);
  - a derived config: the base config with the Dockerfile's `ENV` (in-place
    replacement), `WORKDIR /app`, `USER node`, `EXPOSE 8080`,
    `VOLUME /data`, `HEALTHCHECK` and `CMD ["node","server/index.mjs"]`
    applied, the app layer's DiffID appended and the base `ENTRYPOINT`
    kept.

  The manifest records the base digest, the epoch and the context
  inventory digest as annotations. A build must contain `server/index.mjs`,
  `dist/index.html`, `dist/sw.js` and `dist/cinematics/intro.mp4`
  (`Context`). Empty directories are not copied.
- **Base layers Docker can unpack.** The base must be one `linux/amd64` OCI
  image manifest with an OCI config, matching DiffIDs and no foreign `urls`.
  A Docker media type, an index or another platform is refused
  (`BaseImage`).
  - A layer must be plain tar or gzip. Its digest and size are verified
    while it is copied.
  - The SHA-256 of its uncompressed bytes must equal its DiffID (`Digest`).
    Gzip is decoded in a bounded stream, as Docker's multistream reader
    decodes it. A stream that does not decode, or bytes after the stream,
    refuse (`BaseImage`). zstd cannot be verified here, so it is refused.
  - The uncompressed bytes must be a well-formed tar archive (`BaseImage`).
    The check accepts the ustar and GNU headers layer writers emit, with
    PAX and GNU long-name records. It requires:
    - valid checksums and magic, with octal or base-256 mode, UID, GID,
      size, mtime and device numbers;
    - valid local PAX numeric overrides, with signed decimal IDs and
      timestamps that may include a fractional part. A size override
      must fit a nonnegative signed 64-bit integer;
    - valid PAX keys and textual fields at ingestion. Both the GNU sparse
      type and GNU sparse PAX metadata are refused;
    - only regular files, hard and symbolic links, devices, directories
      and FIFOs, with no data on the non-regular types;
    - relative effective names and hard-link targets without a `..`
      component. GNU long names and links take precedence over PAX in
      either record order;
    - the two-block end marker, followed only by zero bytes.

    Symbolic-link targets may point anywhere, as Docker resolves them
    inside the root.
  - Base whiteouts are standard OCI layer semantics, which Docker applies
    to the unchanged base layers before the app layer. The app layer
    contains no whiteouts (see "Held reads").
- **Pins.** Every input is pinned by digest and checked:
  - the base manifest by its digest (`BasePin`), and the base config and
    layers by the manifest's descriptors and DiffIDs (`Digest`);
  - the build context by its inventory digest (`ContextPin`). The
    inventory has one `<sha256 hex>  <path>` line per selected regular
    file, sorted by path bytes, in `sha256sum` format. Each file is hashed
    in the same pass that writes it into the layer, so the image holds
    exactly the bytes the pin covers;
  - the epoch, which is every entry's mtime and the config's `created`.
- **Epoch history.** Calm Life's static server builds `ETag` and
  `Last-Modified` from file size and mtime, so each build needs its own
  epoch.
  - **Source.** Calm Life history comes from manifests named by markers
    in the store's `calm-life` repository. An absent or empty membership
    directory has no history. Other repositories and unreferenced blobs
    do not contribute any records.
  - **Validity.** Every marker must be an empty, digest-named file.
    Its manifest must match the digest and have a valid OCI manifest
    shape. The history must record one epoch per inventory and one
    inventory per epoch. A missing store root, an unreadable or malformed
    record, or inconsistent history refuses (`Store`).
  - **Rules.** An enrolled build must keep its recorded epoch, so a
    rebuild reproduces its digest. A new build's epoch must be later than
    every recorded one (`Epoch`). `inventory` reports the recorded epoch,
    or the later of the build's newest mtime and one past the newest
    recorded epoch.
  - **At import.** `registry-import` enforces those rules for `calm-life`
    under the import lock before staging maintenance or publication
    (`History`). Two layouts with different inventories cannot publish
    the same epoch. Enrolled images can be re-imported idempotently.
  - **Reservation.** PR 4b reserves `calm-life` for assembler output. No
    live store existed before PR 4b. If a pre-4b store has a valid
    `calm-life` manifest without the inventory annotation, inventory,
    assembly and imports for that name refuse with
    `CalmLifeInventoryMissing`. A retained OCI layout can be imported
    under an ordinary name such as `legacy-app`. This adds a repository
    marker and preserves the existing marker and blobs. Use a separate
    fresh store for Calm Life assembly in that case.
- **Determinism.** The output is a function of those pins alone:
  - layer entries are sorted by path components, parents first;
  - every entry has fixed modes, numeric owners, empty user and group
    names, and the epoch as its mtime;
  - the layer is plain ustar with no compression;
  - JSON is written with sorted keys and no whitespace, whatever map order
    `serde_json` uses in a build;
  - no host path, host mtime, host user or build time is recorded.

  The registry port enters only the printed reference, never the image
  bytes.
- **Held reads.** Inputs are read only through held directories, the PR 4a
  custody pattern:
  - every directory from the drive root to the context, base and store is
    held by a handle that never shares delete, so none can be renamed,
    replaced or redirected while it is held;
  - every child directory and file is opened relative to its held parent
    with `OBJ_DONT_REPARSE`, and each handle is checked not to be a reparse
    point;
  - every file read must be its file's only name: one link, and not sparse
    or compressed. A hard link would let a held name alias a file outside
    the held tree;
  - a held directory is listed through its path only after the path
    reopens to the held directory's identity;
  - files are held read-only without write or delete sharing.

  A link, junction, hard link or reparse point, a special file, a
  non-UTF-8 name, a control character or backslash, a relative path, or a
  name that does not fit the ustar name and prefix fields is refused
  (`Path`). So is an OCI whiteout name (a `.wh.` component), which Docker
  would read as a deletion marker. A file that changes size while it is
  read is refused (`Changed`).
- **Held output and cleanup.**
  - The output, its `blobs` and `blobs/sha256` are each created with one
    create-only open (`FILE_CREATE`) and held from creation without delete
    sharing. An existing name refuses (`Output`), including one created
    concurrently by anyone else, and the output cannot be renamed or
    replaced during the run.
  - The output may not lie inside the registry store, the base or the
    context. This is checked by held directory identity before anything
    is created (`Output`), so the assembler can never write into the store
    it reads.
  - Every file is created under a new name through a handle with delete
    access and no sharing. The layer is staged and renamed within the held
    directory without replacement. Layout files carry the hidden
    attribute, like the store's.
  - A refused assembly disposes of exactly the files it created, through
    those handles. It deletes no directory and no entry that anything else
    put there.
- **Bounds before reading and writing.** The held context walk counts
  at most 65,536 nodes across the selected trees and explicit paths,
  including empty directories and ignored listings, with a depth limit
  of 32. Inventory checks both the combined payload and the app layer
  including tar overhead against the store limits before hashing file
  contents. Each read is limited to the file size recorded during the walk.
  Digests have a fixed length, so the generated
  config and manifest are sized with placeholder digests before anything
  is written. The exact image size is then checked against the #474 store
  limits: 4 GiB per blob, 16 GiB per image, 4 MiB per manifest and 128
  layers. Each base layer is limited to 16 GiB uncompressed (`Bounds`).
  The port must be enrollable and the epoch must fit a ustar mtime
  (`Argument`). The finished manifest
  passes the import's own validation, and the reference must pass the PR 3
  release guard for the given port.
- **Tests.** The held backend runs on the Windows VM host. A portable path
  backend with the same interface runs the tests on Linux and macOS, where
  the commands refuse. It holds no directories, so it removes a created
  file only while its path still names that same file (device and inode).
  The tests cover:
  - two assemblies into fresh directories compared byte for byte, also
    from a copied context with every mtime moved and from another port;
  - a golden manifest digest that every CI platform must reproduce. The
    fixture base is a real gzip layer with its true DiffID;
  - the config and layer against the Dockerfile, read with an
    independent ustar parser;
  - every pin mismatch, tampered, truncated or missing base blobs, and
    refusals leaving none of their files;
  - bases Docker cannot unpack: a wrong gzip or plain DiffID, bytes that
    are not gzip, trailing bytes, zstd, Docker media, an index, other
    platforms and foreign `urls`;
  - the tar check on a valid archive with PAX, GNU long names, links,
    devices and whiteouts. It refuses bad checksums, missing magic, `..`
    and absolute names, escaping hard links, sparse entries, data on a
    symlink, truncated data, a missing or short end marker, trailing
    garbage and a dangling PAX record. End to end, matching digests over
    bytes that are no tar refuse;
  - plain and gzip layers with valid and invalid local PAX numbers and
    mixed PAX/GNU name and link records in both orders;
  - whiteout names, unsafe names, unrepresentable names and incomplete
    builds;
  - links inside the context and at an ancestor of the context and the
    base, and hard-linked context, base and store files. On Windows,
    renaming a held context directory during the assembly fails;
  - two creators racing for one output name, of which exactly one wins,
    and an existing empty directory, which is never adopted;
  - an output inside the store's membership directory, the store, the
    store's blobs, the context or the base, each refused with the store
    unchanged;
  - cleanup that keeps foreign files added to the output during a refused
    run, keeps a foreign file that took the name of a created one, and
    keeps the directories. On Windows, removing a created file or renaming
    the held output during the run fails;
  - the exact size bound one byte under the image size, which only the
    generated JSON exceeds, and the scaled-down blob and file limits;
  - the total context payload, exact tar size and traversal limits with
    scaled bounds, including empty directories and ignored entries;
  - the epoch history:
    - a rebuild keeps its recorded epoch, and a moved or stale epoch
      refuses;
    - a same-size changed `sw.js` gets a later mtime;
    - absent Calm Life membership means no history. Inventory uses the
      newest context file mtime and an explicit epoch can assemble again;
    - non-empty markers, markers without a Calm Life manifest, malformed
      record claims, conflicting epochs and a vanished store refuse;
    - two prepared layouts cannot both import one epoch, through the
      import check and, on Windows, the real `registry-import`;
  - the runbook's download verification and import check;
  - the real `registry-import` on the Windows VM host. Elsewhere, where
    import is refused, the same store tree is written after the import
    reader accepted the layout. Then the registry endpoint, bound to
    `127.0.0.1:0`, serves the manifest and every blob by digest;
  - the reference passing the PR 3 guard and a full release enrollment
    for its port only;
  - the command line.

  The PR also makes the #474 test helpers probe each free port with the
  registry's exclusive bind. They also retry a bind that loses its port
  to a concurrent test. On Windows a plain bind can be handed a port that
  a concurrent test's connection left in `TIME_WAIT`, which
  `SO_EXCLUSIVEADDRUSE` refuses.
- [PR #487](https://github.com/Dytschgo/arxcovo/pull/487) records a prior local
  run that assembled byte-identical layouts and imported them into a scratch
  store. That run preceded the current PAX conformance checks. G3 release
  promotion remains an owner step.
- An actual guest pull of the assembled image through slirp is
  **unverified on real hardware**.

### G3 qualification RAM waiver (as built)

The owner approved a 16 GiB physical RAM floor for the G3 session on
2026-11-30. The hash-pinned layout supplies the PowerShell waiver, Stage
copies it into the TEST enrollment, and the operator copies it into the
private Docker enrollment before reviewing its digest. Both native
qualifiers verify the supplied SHA-256 over the held bytes they parse.
The waiver records the fixed reason and floor and an enrollment window
of at most seven days. All three gates use the host UTC clock and accept
from `valid_from` inclusive until `valid_until` exclusive. These fields
are positive integer Unix seconds. Readback of sealed dossiers uses
the dossier's own validity and conveys no waiver to production. Both native
qualifiers recheck the waiver at completion publication.

The PowerShell launch floor defaults to 24 GiB, and native TEST and Docker
default to 23 GiB. The waived floor is 16 GiB. Waived native admission
requires 10 GiB of free commit, and the CPU and disk checks still apply.
The redacted staging receipt and both native `claim.json` files record the
floor and the waiver with its window. Live qualification is
**unverified on real hardware**.

## Consequences

- Owner static VMs bound to `open` require a held open qualification on the reviewed v2 backend. `public_only` VMs can still boot with a qualified v1 policy. TEST qualification still uses the stock build.
- An unlisted Compose VM binds `open`. To use a held `public_only` qualification, explicitly select that mode for the VM in `static_compose.egress`. The G3 pack stages the owner's first static VM.
- Web VMs keep the restricted network and refuse an explicit `open` or `public_only` selection.
- Host-port access in production opens only through PR 4a's listener-ownership check of a held registry.
- The patched backend, open egress, the host-port path and the registry are **unverified on real hardware** until they are exercised in the G3 session and recorded in PROGRESS.
