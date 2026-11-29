# ADR 0087: Open egress for owner static VMs and host-registry image delivery

Status: Accepted (owner decision, 2026-11-29, relayed through delegated oversight). Implementation in progress: PR 1 of the sequence below.

## Owner decision

On 2026-11-29 the owner answered the egress and image-delivery question for the main static VM. Delegated oversight relayed the answer verbatim:

> "open it up, that's what I already told you, don't worry, we will lock down those that really need to."

This answers the earlier full-outbound grant recorded in [ADR 0064](0064-v1-scope-docker-static-vm.md). There the coordinator read "full outbound internet" as the public internet only. The owner's answer corrects that reading for the owner's own static VMs.

## Interpretation

Oversight approved this interpretation:

- **Owner static VMs get open networking by default.** This includes the main VM (default name `arx-main-web`, [ADR 0084](0084-owner-gate-decisions-2026-11-29.md)). No static VM exists on this PC yet.
- **Lockdown is opt-in for each VM.** `public_only`, the ADR 0064 matrix, and any stricter mode are explicit choices.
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

**Profile.** `public_egress.mode` in the VM runtime profile selects the mode. An omitted field means `open`.

**Policy artifact.** The pinned policy artifact carries the mode too:

- v1 artifacts stay byte-for-byte valid. A v1 artifact is always `public_only` with no host port.
- v2 adds `mode=open|public_only` after the version line and an optional `host_port=<n>` line after the gateway.

Admission and qualification refuse a held policy whose mode differs from the profile's selection.

**Reviewed builds.** Each reviewed patched build declares the highest policy version it implements. The E1a build (#292) implements v1 only. Admission and qualification therefore refuse every v2 policy, open or not, with a typed `PolicyUnsupported`. That holds until a reviewed v2 backend is pinned. **Owner static VMs cannot boot open before PR 2a.** In the meantime they fail closed and never fall back to public-only.

**Admission checks.** An open policy must enroll the uplink's own source address in its deny inventory. It need not deny the router. Admission still requires the qualified default route through the enrolled uplink. Each open-mode flow requires the enrolled uplink interface and source but no default route, so on-link LAN destinations work. A flow that would leave through another interface is refused, not admitted. If the default route itself drifts, the VM still pauses, as in ADR 0064.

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

**Residual risks (accepted):**

- Any local process on this single-owner PC can read the registry on loopback. That is the same exposure as the Calm Life checkout on disk.
- The allowance trusts whatever listens on `127.0.0.1:<port>`. PR 4 therefore adds a pre-boot admission check that arxd's registry process exclusively owns that IPv4 loopback listener, and arxd holds it for the VM's lifetime.

### What this supersedes

For **owner static VMs only**, this supersedes ADR 0064's public-only interpretation and its "registry blobs from a public or access-controlled registry" delivery default. ADR 0064's other accepted defaults are unchanged: digest-pinned images, the typed broker, DPAPI secrets, bounded diagnostics, nginx, publishing off and the 2 vCPU / 4 GiB / 32 GiB envelope. `public_only` remains available as the lockdown mode. TEST VMs are unaffected.

### Qualification evidence

The static/Docker qualification must prove **the selected policy**, not public-only:

- **For `open`, the receiver matrix expects arrivals** at public, recursive DNS, private, CGNAT, on-link, router and public-numbered LAN receivers. It also expects arrivals at a new enrolled-host-port case (TCP).
- **For `open`, the matrix expects zero arrivals** at:
  - the host, host loopback, both slirp aliases and link-local;
  - the VPN, management and hairpin cases;
  - LAN inbound, IPv6 and ICMP;
  - guest override and DNS rebinding (the rebinding targets name host-denied addresses);
  - the UDP peer change case.
  - The host-alias receivers use ports other than the enrolled one. A host-LAN-address receiver at the enrolled port must see zero.
- **Route drift** still closes established flows.
- **The receipt** records the mode and host port.
- **Binding.** Open-mode fixture bindings use a new binding version, so public-only and open evidence cannot be confused.
- **`public_only`** keeps the existing ADR 0064 matrix and its encodings unchanged.

Until PR 2b lands, the qualifier refuses any open or host-port policy even if a v2 build is pinned.

## PR sequence

| PR | Content | Size (incl. tests) | Before the in-person G3 session? |
|---|---|---|---|
| **1** (this PR) | Rust contract: `EgressMode`, policy v2 grammar, mode-aware deny union and reference matcher with the host-port allowance, `public_egress.mode` (default `open`), the reviewed-build policy-version gate (`PolicyUnsupported`), and the qualifier's refusal of open/host-port policies. No backend, pin, argv or TEST change. | M, ~700 lines | **Yes.** The pinned qualifier release must carry it. |
| **2a** | Patched QEMU/libslirp v2 backend in `tools/qemu/arxcovo-public-egress.patch`: v2 parse, the open-mode table, the host-port exception to `disable_host_loopback` for exactly the enrolled port, per-flow refusal for off-uplink LAN routes, libslirp unit tests, a fresh pinned source/toolchain build on D: (agent-run, non-elevated) with a new receipt, and a new `REVIEWED_EGRESS_BUILDS` entry with `max_policy_version: 2`. The E1a entry stays for v1 policies. Independent security review. | L, ~600–900 lines of C, receipt and pins | **Yes.** It changes the qualified egress binary. |
| **2b** | Open-mode qualification matrix: route-watch topology rules (host addresses denied as /32, LAN prefixes allowed, non-uplink routes refused per flow), mode-aware receiver expectations plus the enrolled-host-port case, the open-mode network receipt, a new fixture binding version, and the static acceptance driver. | L, ~900–1,300 lines | **Yes.** It changes what the qualification proves. |
| **3** | Guest registry pull: the recipe `daemon.json` (`insecure-registries: ["10.0.2.2/32"]`), and host-side release validation that a `10.0.2.2` image reference names exactly the enrolled host port. Other private registries stay refused. | S–M, ~250–400 lines | **Yes.** It changes the recipe digest and the qualified guest. |
| **4** | Host registry and Calm Life push: the arxd read-only OCI endpoint (exclusive `127.0.0.1` bind, held content store, OCI-layout import by digest), the pre-boot listener-ownership check, and the deterministic Calm Life OCI assembler. May split into 4a (registry) and 4b (assembler). | L, ~1,200–1,800 lines | **No.** It changes neither the guest nor the egress build. G3 workload acceptance needs it. |
| **5** | Docs: runbook and acceptance updates (`docker-qualification.md`, `static-vm-acceptance.md`, `g3-staging-run-sheet.md`, the dev host setup), the release draft image reference, and PROGRESS. | S, docs-only | **Yes**, for the session runbook. |

PRs 2a and 2b can be built in parallel after PR 1. PR 3 and PR 4 can run in parallel with them.

## Consequences

- Owner static VMs fail closed until PRs 2a and 2b merge. The TEST qualification path, stock pins and E1a pins are untouched.
- A profile that enrolls a v1 policy must now set `"mode": "public_only"` explicitly, because the omitted default is `open`. No such profile exists on this PC. The fresh G3 pack is generated after this ADR.
- The patched backend, open egress, the host-port path and the registry are **unverified on real hardware** until they are exercised in the G3 session and recorded in PROGRESS.
