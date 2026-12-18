# Installed Linux TEST stage manifest schema (private package source)

The private Linux x86-64 package entry `arxd linux-test-stage-install`
writes a v4 set. Ordinary daemon startup never stages files. The reader lives
in `service/native/linux_test_selection/stage.rs` and the installer in
`stage/install.rs`. Sentinel, live systemd and installed Linux paths remain
**unverified on real hardware**.

## Stage set

Five fixed siblings of `arxd.json` make up the stage set:

- `linux-test-candidate.json`
- `linux-test-distribution.json`
- `linux-test-host.json`
- `linux-test-release.json`
- `linux-test-preparation.json`

They are read as one coherent generation under the same pinned parent and
shared publisher lock as the inventory and the public selection.

Each leaf must be:

- root-owned, a regular single-link file, mode `0600`;
- at most 16,384 bytes. The reader reads one extra byte to detect overflow, and
  verifies the file again after parsing.

The JSON is strict: unknown fields, duplicate keys and trailing data refuse.
Hashes are lowercase, nonzero hex. A `Pin` is `{length, sha256}`.

Each file binds the next by length and digest. A partial set refuses, and an
absent set is "no stage". Startup with an inactive selection reads no private
stage. Host, release and preparation must all have version 4. A mixed set
or a record from any earlier version refuses.

## Private installer contract

The entry takes no arguments or path overrides. It requires real and effective
UID and GID zero and verifies the installed running image and all three
`release.sha256` entries. It measures the existing
`/usr/local/libexec/arxcovo/arxd` and never replaces a binary. Sentinel root
operations remain under Path A.

The package provides `/etc/arxcovo/linux-test-input` beside the inventory.
Both directories must already be root:root `0700`, with no access or default
POSIX ACL. Use the five names above inside the input directory, with the
same file protections and byte limit as the outputs. Supply candidate and
distribution verbatim. For each of the other three JSON objects, supply
all fields **except** the following installer-owned fields. Including one
of them, even with a null value, fails validation.

| Input | Fields filled by the installer |
| --- | --- |
| Host | `distribution`, `assets.launch_closure`, `assets.p0_manager`, `assets.writer_manager`, `guest.publisher` |
| Release | `candidate`, `host`, `expected_elf`, `recovery_key`, `public_preimage` |
| Preparation | `release`, `candidate_sha256`, `nonce`, `invocation`, `boot`, `public_preimage` |

### Stop before replace and publish last

1. The package must first stop `arxd.service`, `arxcovo-p0-manager.service`
   and `arxcovo-writer-manager.service`. The installer requires all three
   units loaded, inactive and dead with a successful result, no queued job
   and zero main and control PIDs. It checks each fixed cgroup under the
   verified cgroup v2 `system.slice`. An existing group must have empty
   `cgroup.procs` and `populated 0` in `cgroup.events`, covering descendants.
   Only an absent final group under the verified slice counts as removed.
   Failure to establish any stop or emptiness condition leaves every file
   unchanged.
2. With exclusive locks on the input and config directories, validate the
   chain, inactive public preimage, old targets and recovery custody before
   mutation. Remove and sync away any previous preparation first.
3. Install the two manager units, `arxcovo.slice`,
   `arxcovo-writer-provision.socket` and `arxcovo-writer-provision@.service`
   in root:root `0755` `/etc/systemd/system`. The socket keeps `Accept=yes`
   and its matching per-connection provisioner. For each workload and
   designated probe scope, render `arxcovo-linux-test-quota-observer-{scope}.service`,
   `arxcovo-linux-test-quota-observer-bound-{scope}.service` and
   `arxcovo-linux-test-writer-{scope}.service`. Use the 32 lowercase hex
   digits of the scope id, the owner UID and GID and that scope's claim GID.
   Set `ARXCOVO_OBSERVER_SCOPE` in both observer units and `ARXCOVO_WRITER_SCOPE`
   in the writer unit to those same 32 hex digits. All three use `arxcovo.slice`.
   Verify the length and SHA-256 of each
   installed `0644` unit against the embedded package or rendered bytes.
4. Keep the input lock and release the config lock for daemon startup.
   Reload systemd and start both managers before starting `arxd.service`.
   Reacquire the exclusive config lock and recheck directories, units,
   custody, inventory and inactive selection. Bind the preparation to the
   new running service invocation, current boot and a fresh random nonce.
5. Under that parent lock publish candidate, distribution, host and release
   in order. For every file create an exclusive no-follow temporary, check
   ownership, mode, link count and ACL, write and fsync, check the names,
   rename atomically, sync the parent and read back. Compare all four files
   again and recheck the invocation before publishing preparation last by
   the same protocol. A failure after withdrawal and before that rename
   leaves no usable preparation. Retrying requires the stopped state again.

### Recovery custody

The installer creates a 32-byte random Ed25519 seed once at
`/etc/arxcovo/linux-test-recovery.seed`, outside the stage set. It requires
a root:root single-link regular file, mode `0400`, no access ACL and exact
length. The installer never overwrites this file and zeroizes seed buffers
on drop. An existing release requires a matching stored key. Missing,
mismatched, zero or malformed custody refuses. Only the lowercase hex of the
32-byte raw public key enters the release. The recovery owner signs the
domain-separated exact payload used by `ReadbackRequest::verify`.
No private key belongs in a template, command line, log or deployment record.

## Output records

### `linux-test-release.json`

| Field | Rule |
| --- | --- |
| `version` | `4` |
| `transaction`, `deployment` | 16-byte ids |
| `candidate`, `host` | `Pin` of those files |
| `expected_elf` | SHA-256 of the measured non-test `arxd` ELF; also the Role 4 image of `assets.launch_closure` |
| `source_revision`, `policy_fingerprint`, `recovery_key` | 32-byte hex; `recovery_key` is the Ed25519 public key |
| `clock_domain` | `"clock_monotonic"` only |
| `cutoffs.qualify_ms` | `1..=60000` |
| `cutoffs.activate_ms` | `1..=15000` |
| `cutoffs.revoke_ms` | `1..=15000` |
| `public_preimage` | `"absent"` or `{"disabled": Pin}` |

### `linux-test-preparation.json`

| Field | Rule |
| --- | --- |
| `version`, `purpose` | `4`, `"prepare"` |
| `transaction`, `deployment` | equal the release's |
| `release` | `Pin` of the release file |
| `candidate_sha256` | the candidate file digest |
| `nonce` | 32 bytes; one use, insert-unique in `release.sqlite3` |
| `invocation`, `boot` | the current manager invocation and boot |
| `enrolled_peer` | `{uid, gid, principal}`; must equal the candidate's non-root owner and principal |
| `public_preimage` | equals the release's |
| `deadline_utc_ms`, `deadline_monotonic_ms` | the staging deadline |

### `linux-test-host.json`

| Field | Rule |
| --- | --- |
| `version`, `deployment`, `host`, `enrollment_generation` | `4`, ids, nonzero generation |
| `distribution` | `Pin` of the distribution file |
| `identities.owner_uid`, `identities.owner_gid` | nonzero; equal the candidate's |
| `identities.service_unit` | `"arxd.service"` |
| `identities.actor_leaf` | exactly `"actor/process"`: two fixed components beneath the manager's unit cgroup. Absolute paths, empty, `.` or `..` components, other leaves and the retired `actor_unit` field refuse |
| `identities.roles` | exactly `qualifier, guest, storage, observer, watchdog`, each once |
| `assets.{qemu,seabios,ovmf_code,bootstrap,b1_attestor}` | `{length > 0, sha256, verity_sha256}`; `b1_attestor` is the static `arxcovo-b1` image |
| `assets.qualifier_closure` | 32-byte hex. Under the pinned `exe`-only closure rule it is the SHA-256 of the exact `usr/bin/qemu-system-x86_64` member of the pinned Arch QEMU package, so it equals `assets.qemu.sha256`. Compute it offline from that package. Storage custody refuses at P3 unless the two are equal. See the [ADR 0100 X06 addendum](../../../docs/adr/0100-linux-test-v1-composition-and-userspace-producers.md#x06-addendum-2026-12-18-installed-qualifier-contracts), contract 1 |
| `assets.guest_closure` | 32-byte hex |
| `assets.p0_manager` | `ManagerPin` with `sha256` equal to the measured release ELF and numeric `capability_bounding_set` 524293 (`0x80005`, CAP_CHOWN, CAP_DAC_READ_SEARCH and CAP_SYS_PTRACE) |
| `assets.writer_manager` | `ManagerPin` with the same ELF `sha256` and numeric `capability_bounding_set` 524292 (`0x80004`, CAP_DAC_READ_SEARCH and CAP_SYS_PTRACE) |
| `assets.publisher`, `guest.publisher` | The identical strict `PublisherPin` below. The installer copies the supplied assets pin into the standalone publisher's guest view |
| `assets.launch_closure` | the canonical launch closure below over `assets.b1_attestor.sha256` and the release's `expected_elf` |
| `golden.recipe` | 32-byte hex |
| `golden.template`, `golden.generation` | 16-byte ids |
| `golden.media_generation` | nonzero |
| `golden.disk_length`, `golden.vars_length` | exact nonzero lengths in bytes |
| `golden.disk_sha256`, `golden.vars_sha256` | distinct 32-byte digests |
| `storage.{quota,probe}_{bytes,objects}` | nonzero; each probe below its quota |
| `storage_profile`, `workload` | the staged role, quota and workload pins in the stage profile schema |
| `custody`, `guest` | required v2 objects defined in [ADR 0100's private-stage pins](../../../docs/adr/0100-linux-test-v1-composition-and-userspace-producers.md#private-stage-pins-step-3c-1) |
| `qualifier` | required `{charge_bytes, limits: {pids, memory, swap}}` with no unknown fields. `pids` and `memory` are nonzero, `swap` is `0` and `charge_bytes == memory + swap`. Storage custody refuses unless every value equals the budget derived from the reviewed paused-qualifier argv: `charge_bytes` and `memory` `536870912` (`-m 256M` plus 256 MiB overhead), `pids` `64` and `swap` `0`. See the [ADR 0100 X05 addendum](../../../docs/adr/0100-linux-test-v1-composition-and-userspace-producers.md#x05-addendum-2026-12-17-qualifier-plan-inputs) |
| `policy.{workload,network,hierarchy}` | 32-byte hex |

### PublisherPin

`PrivateStage::publisher_pins()` returns the same type as the standalone
guest publisher's `guest_config::Pins`. Both views are mandatory and must
compare equal. All fourteen fields are required. Unknown fields refuse.

| Fields | Rule |
| --- | --- |
| `binary`, `service`, `socket`, `kernel`, `initramfs`, `resolver` | Six nonzero lowercase SHA-256 hex strings for the publisher executable, service, socket, probe boot files and resolver view |
| `agents` | Up to 32 exact service or scope unit names of at most 128 bytes |
| `cpus` | Nonempty CPU selection string up to 256 bytes |
| `tasks`, `inodes`, `external_overhead` | Unsigned 64-bit values. Tasks and inodes must be positive |
| `management`, `lan`, `lan6` | Distinct management and LAN IPv4 witnesses outside the guest subnet, and a native IPv6 LAN witness, subject to the publisher address checks |

The reviewed private package supplies these pins. The standalone publisher
checks the deployed images and units. Its binary stays outside the three-entry
release manifest.

### Storage provisioning

Provision the enrolled outer Btrfs directory with root as owner, the installing
owner’s primary group as group, and mode `0750`. Its only entries are the two
enrolled backing images. Root owns both files. Set the workspace image to
`0600` and the golden image to `0400`. The helper uses its primary group to
reopen the pinned directory for reading. The outer directory must have no extended
access ACL or default POSIX ACL. The Linux host setup package must verify both are absent.

The candidate and distribution files keep their existing enrollment schemas.

## Launch closure (`assets.launch_closure`)

The private U generator and the reader (`crates/arxd/src/service/launch/closure.rs`)
use this exact encoding. Digests are the raw full-image SHA-256 bytes, arguments
are ASCII without NUL, the order is fixed, and each role ends with one zero byte
for its empty-only environment. There is no padding or newline.

```text
flag = ASCII("--unit-abi=d2-2")
arg(x) = u16be(byte_length(x)) || x
role(r,h,v) = u8(r) || h[32] || u8(count(v)) || concat(arg(x) for x in v) || 0x00
preimage = ASCII("arxcovo/launch-closure/v3") || 0x00
        || role(3, manifest.b1,   ["arxcovo-b1", flag])
        || role(4, manifest.arxd, ["arxd", "b1-actor", flag])
launch_closure = lowercase_hex(SHA256(preimage))
```

Golden vector: with B1 bytes `00…1f` and `arxd` bytes `20…3f`, the preimage is
158 bytes and the closure is
`5f40233a51788cda09da5cf8acc47d5bf50644dfa32825a7eb915340533373e5`.

The reader refuses a closure that is not the closure of the staged B1 and the
release's `arxd`. PR C1 provides the helpers that derive the closure
independently from the verified `release.sha256` and compare it with the staged
value; the C2 launch controller wires that comparison into pre-start and
staged-use enforcement, and until then nothing enforces it at those points. The
daemon never generates the stage. Roles 1 and 2, the unit, its drop-ins, environment profiles
and lookup are bound separately.

## Owner enrollment record (`owner-enrollment.v1`, 364 bytes, little endian)

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | magic `ARXENRL1` |
| 8 | 4 | version `1` |
| 12 | 4 | owner uid |
| 16 | 4 | owner primary gid |
| 20 | 16 | peer id |
| 36 | 16 | session id |
| 52 | 16 | enrollment id |
| 68 | 16 | issuer epoch |
| 84 | 56 | service invocation: id[16], birth id[16], image volume u64, image file[16] |
| 140 | 56 | actor invocation: same layout |
| 196 | 16 | boot id |
| 212 | 16 | pid namespace |
| 228 | 16 | user namespace |
| 244 | 16 | cgroup namespace |
| 260 | 16 | mount namespace |
| 276 | 8 | policy generation |
| 284 | 32 | workload policy digest |
| 316 | 16 | writer epoch |
| 332 | 8 | service pid u32, then actor pid u32 |
| 340 | 16 | service start ticks u64, then actor start ticks u64 |
| 356 | 8 | service ids u32 ×2 |

Birth id is the pid (u32 LE) followed by the start ticks (u64 LE), padded with
zeros to 16 bytes.

The issuer refuses the record if any of the following holds:

- either pid is 0, or the two pids are equal;
- either start time is 0;
- a birth id does not match its pid and start time;
- the file is not root-owned when the issuer requires root;
- the mode is not `0400`/`0440`;
- the link count is not 1;
- the length is not exactly 364.

## Placeholders the protected package fills

| Placeholder | Source |
| --- | --- |
| `@ARXD_ELF_SHA256@` | the measured non-test Linux x86-64 `arxd` ELF |
| B1 asset pin and launch closure | the measured static `arxcovo-b1` image and the closure above |
| `@OWNER_UID@` / `@OWNER_GID@` | the installing owner (ADR 0094) |
| asset/golden/policy hashes | the reviewed private release inputs |

No placeholder may be satisfied by a test fixture, environment override or
synthetic value.
