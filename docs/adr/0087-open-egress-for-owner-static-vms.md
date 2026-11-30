# ADR 0087: Open egress for owner static VMs and host-registry image delivery

Status: Accepted (owner decision, 2026-11-29, relayed through delegated oversight). PRs 1 (#453), 2a (#457), 2b (#469), 2c (#471) and 3 (#468) are merged. PR 4 (host registry) is in progress: PR 4a (#474) is merged and PR 4b is built (see "PR 4a (as built)" and "PR 4b (as built)"). The [G3 owner runbook](../g3-staging-run-sheet.md) (#472) and topology pin tooling (#473) are merged. Live acceptance remains **unverified on real hardware**.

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

**PR 2a layout (deviation).** The v2 backend ships as a separate full patch, `tools/qemu/arxcovo-public-egress-v2.patch`. It is not an edit of `arxcovo-public-egress.patch`. The new build is `11.1.3-arx-egress-3` and its receipt is `tools/qemu/public-egress-v2-receipt.json`. This keeps the E1a patch, its receipt and its pin byte-identical and rebuildable for v1 policies. The build script `tools/qemu/build-public-egress-v2.ps1` is checked in, and the receipt binds its hash. Its receipts carry no build root, job count or random test seed, so two clean builds reproduce them byte-for-byte. The open-mode interface check reads the Windows best route with no source address: under the strong host model a lookup from the enrolled source considers only the uplink's routes. Open-mode health also requires that unconstrained default route on the enrolled uplink and gateway.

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
    - only regular files, hard and symbolic links, devices, directories
      and FIFOs, with no data on the non-regular types;
    - relative names and hard-link targets without a `..` component;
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
- **Bounds before writing.** Digests have a fixed length, so the generated
  config and manifest are sized with placeholder digests before anything
  is written. The exact image size is then checked against the #474 store
  limits: 4 GiB per blob, 16 GiB per image, 4 MiB per manifest and 128
  layers. The context is limited to 65,536 files and 32 levels, and each
  base layer to 16 GiB uncompressed (`Bounds`). The port must be enrollable
  and the epoch must fit a ustar mtime (`Argument`). The finished manifest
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
  - the epoch history:
    - a rebuild keeps its recorded epoch, and a moved or stale epoch
      refuses;
    - a same-size changed `sw.js` gets a later mtime;
    - the floor survives losing the membership tree;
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
- **Real inputs (local evidence, not a promoted release).** The PR's
  builder ran the binary twice on this PC against the real pinned base,
  with an empty scratch store. It used a `dist/` built from the verified
  bundle (`faa8538d`, lockfile `322c12ec…78e7`). Both runs produced
  byte-identical layouts:
  - manifest `sha256:ee2fd775a0fcd4f63bdeb58f9f76b754a1f486c9fc447bfe3e6fd5d6aeb3e352`;
  - 141,559,913 image bytes;
  - context inventory `sha256:2c0a1613…9902`, 145 files.

  The real base's gzip DiffIDs verified, and all four of its layers passed
  the tar check.

  Then:
  - the real `registry-import` accepted the layout into the scratch store,
    and an import of the second, identical layout passed the history
    check;
  - `inventory` required the recorded epoch, a moved epoch was refused,
    and the recorded epoch reproduced the same manifest;
  - an output inside the store's membership directory was refused.

  A verbatim run of the runbook commands, including the verified base
  download, also passed. That run's second `dist/` build of the same
  commit had a different inventory, as the image delivery memo predicts
  for the mtime-based service worker cache name. A release therefore pins
  its one retained build. None of these builds is the promoted G3 release.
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
