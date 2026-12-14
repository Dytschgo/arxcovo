# Installed Linux TEST stage manifest schema (private package source)

Status: **schema, not a staged set.** The protected private U installer writes
the real files; the daemon never writes `/etc`. The reader and its strict
validation are `service/native/linux_test_selection/stage.rs`. Every row is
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
stage. The host, release and preparation records all require version 3
together (ADR 0101 M1). A mixed set, or any version-1 or version-2 record,
refuses; the installer must stage the whole set again.

The private U installer publishes the set under the same parent's exclusive
writer lock, using this order:

1. private temporaries;
2. rights check;
3. sync;
4. checked renames;
5. parent sync;
6. readback;
7. the preparation, published last.

### `linux-test-release.json`

| Field | Rule |
| --- | --- |
| `version` | `3` |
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
| `version`, `purpose` | `3`, `"prepare"` |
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
| `version`, `deployment`, `host`, `enrollment_generation` | `3`, ids, nonzero generation |
| `distribution` | `Pin` of the distribution file |
| `identities.owner_uid`, `identities.owner_gid` | nonzero; equal the candidate's |
| `identities.service_unit` | `"arxd.service"` |
| `identities.actor_leaf` | exactly `"actor/process"`: two fixed components beneath the manager's unit cgroup. Absolute paths, empty, `.` or `..` components, other leaves and the retired `actor_unit` field refuse |
| `identities.roles` | exactly `qualifier, guest, storage, observer, watchdog`, each once |
| `assets.{qemu,seabios,ovmf_code,bootstrap,b1_attestor}` | `{length > 0, sha256, verity_sha256}`; `b1_attestor` is the static `arxcovo-b1` image |
| `assets.{qualifier_closure,guest_closure}` | 32-byte hex |
| `assets.launch_closure` | the canonical launch closure below over `assets.b1_attestor.sha256` and the release's `expected_elf` |
| `golden.recipe` | 32-byte hex |
| `golden.template`, `golden.generation` | 16-byte ids |
| `golden.media_generation` | nonzero |
| `golden.disk_length`, `golden.vars_length` | exact nonzero lengths in bytes |
| `golden.disk_sha256`, `golden.vars_sha256` | distinct 32-byte digests |
| `storage.{quota,probe}_{bytes,objects}` | nonzero; each probe below its quota |
| `storage_profile`, `workload` | the staged role, quota and workload pins in the stage profile schema |
| `custody`, `guest` | required v2 objects defined in [ADR 0100's private-stage pins](../../../docs/adr/0100-linux-test-v1-composition-and-userspace-producers.md#private-stage-pins-step-3c-1) |
| `policy.{workload,network,hierarchy}` | 32-byte hex |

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
