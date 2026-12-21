# Shipping credential history

**Unverified on real hardware.** The tests use synthetic CPU stops. No Sentinel
boot, shipping qualification, deployment or real kernel layout is included.
Live collection requires Linux, Python 3.11+, one x86-64 TCG CPU and a reviewed
release-specific manifest. Offline tests use only the standard library. On Linux
with `gcc` they also compile the real plugin source against `plugin/mock` and run it.

```sh
python -I -B -m unittest discover -s tools/shipping_trace -p 'test_*.py' -v
```

## Trust boundary

The deployment authority supplies the **independently approved** SHA-256 of
the manifest and controls QEMU, the observer, and the sealed guest boot media.
Audit the exact static PIEs, entry paths, service unit, manager profile,
shipping P0/P1 producers, kernel and root image together. Pin the filesystem
device and inode mapping of the two measured files on that immutable image.
The observer hashes host copies and checks those identities, sizes, modes and
owners at exec and after exec. It does not rehash the guest disk or establish
the provenance of a caller-supplied manifest. Protect the reviewed mapping and
the media for the entire run. Never substitute the CI storage fixture.

The trace starts at reset, observes PID 1 and its direct children, and follows
the service from the kernel's filename or held-file exec through the actor
handover and P3. It uses a single connection, matches task address, start time,
TID and thread group, and checks the observed credential-changing operations
in order. The release-specific success PCs must be independently established
from the reviewed shipping binaries. No guest event log or replay input is
accepted by the CLI. `--publish` reads only the observer's own private bundle
and never replays it.

Linux 6.18 can place `start_kernel` in executable `.init.text` within a writable
`PT_LOAD` segment. The observer accepts this boot hook when the entire section
is file-backed by one load segment, and requires an executable segment for every
runtime hook.

### Two observers, one judge

| Transport | Use |
| --- | --- |
| **TCG plugin** (`--plugin`) | The `N-trace` observer. `plugin/shipping_trace_plugin.c` runs inside the pinned QEMU and records each hook without stopping the guest. |
| gdbstub (`--socket`) | The original all-stop observer. It is far too slow for the service's own deadlines, and stays as the reference the plugin is tested against. |

Both supply the same ordered registers and guest bytes to the same `Trace`, and
`verifier.py` alone decides. The plugin only reads: it has no code that writes guest
registers or memory, and it makes no pass or fail decision. It selects what to report
from facts it proves itself: PID 1, the direct children PID 1 creates, the service task
and every task born from it, by task address, start time, TID and thread group. A task
that shares a tracked thread group or has a tracked parent is always reported, and the
verifier refuses it. If the plugin leaves out something the verifier needs, the read
refuses with `uncaptured guest memory` or `uncaptured register`.

Every record has a sequence number. Any problem inside the plugin becomes one `FATAL`
record and ends the observation: a full buffer, an unreadable register or byte, a hook
that starts in the middle of an instruction, a second vCPU, or a full tracking table.
The plugin syncs the stream before and after it writes the trailer. If a sync or the
final close fails, QEMU exits with status 70 and the run refuses, whatever the stream
holds. The run passes only if QEMU exits with status 0 after a `TRAILER` that confirms
the exact record count, a clean close and the translation of every expected kernel hook
(`int80` and `fast32` never run, so they are not expected). The stream header binds
the launch nonce, manifest digest, QEMU digest and plugin ABI. The CLI takes no stream
path: it reads only what its own QEMU child writes into a fresh `0700` directory.

User markers are matched when the service runs them, not when they are translated. QEMU
shares translated code between processes, so the plugin checks that the running address
is `mm.start_code + offset` and that the current task is tracked. The same bytes in
another process or mapping add nothing.

### The execveat path

The observer does not read the user-space `execveat` path at syscall entry. A fresh
`clone3` child may not have that page mapped yet, so the read could fail on an honest
run, and the user could still change the bytes afterwards. The required check is at
`do_execveat_common`, on the **kernel's own copy** of the filename: it must be empty, the
descriptor must match, and `verifier.py` refuses an exec without that evidence. Every
other failed read still refuses the run.

### PR_GET_AUXV

Rust's standard library calls `prctl(PR_GET_AUXV, buffer, size, 0, 0)` early in each
image. It copies the process's own auxiliary vector out and changes nothing. It is
accepted only from main after its filter is installed, from B1 before it registers and
from the actor, only at a reviewed `sites.<role>["157"]` offset, only with size 512 and
only with the exact result 416, the size of the pinned kernel's saved vector. Any other
result refuses, so a kernel change needs a new review of that number. The call must leave
credentials unchanged like any other. The evidence keeps the option and size. The larger
retry that the library makes after a short buffer refuses.

Other PID 1 children are not decoded unless they exec the measured daemon path.
The ADR 0100 writer and quota-observer units start with
`ExecStart=!/usr/bin/setpriv ... -- /usr/local/libexec/arxcovo/arxd <entry>`.
The trace ignores the `setpriv` image, whether started by path or held fd, and
does not attest its credential transition; the release audit and role-entry
attestation cover that. Each child task may exec one exact producer argv from
`record.PRODUCERS`. The one exception is `linux-test-observer-activation`,
which may re-exec once on the same task into `linux-test-quota-observer`. An
orphan, repeated or reversed producer exec refuses, as does a producer task
that later execs the service command.

Ordinary `worker` births are a bounded count, not a list: Tokio's blocking pool
(10-second keep-alive across the 10-minute cold idle) and the per-resolve
`arxd-owner-check` thread make the exact sequence unknowable before a run. Each
birth must come from the ordinary thread or a worker after the handoff, through
`clone` (56) at a reviewed `sites.<role>["56"]` offset (musl `__clone`) with one of
the two pthread flag sets. `clone3`, fork, other flags, an unreviewed site or one
birth more than `worker_births.max` refuses, as does a finished run with fewer than
`worker_births.min` births.

An accounted ordinary `worker` may retire before P3 only through `SYS_exit(0)`
at a reviewed `sites.worker["60"]` offset, unchanged from the ordinary profile,
followed by `do_exit(0)`. musl has two such sites, `__unmapself` (detached
threads) and the `pthread_exit` loop (joinable threads); list both. `exit_group`, a non-zero code, termination without
that syscall, any activity after it, and any exit by main, the first ordinary
thread or the B1 actor refuse. A retired worker keeps its full record in
`History.retired`. P3 checks the surviving roster, which must still contain
main, the first ordinary thread and the actor.

`setxattr` (188) and `fsetxattr` (190) write the POSIX access ACL of the actor
listener (`ListenerCustody::bind`) and of the P2 enrollment record (`publish`).
They are accepted only from the ordinary thread or a worker, only after the
handoff, only at reviewed `sites.ordinary` or `sites.worker` offsets and only with
unchanged credentials. Main, the B1 child, B1 and the actor refuse them.
`membarrier` (324) is not approved. musl's first `pthread_create` may issue it;
add it only if the pinned release disassembly shows it is reached, through a
separate review.

## Evidence bundle, then reviewed publication

A passing run does **not** publish the record. It keeps the ordered history of
every tracked task from the service exec through P3: each syscall entry (number,
reviewed site offset and integer arguments only), each kernel observation
(capability words, committed credentials, clone arguments, filter digest), each
birth, return, worker exit and marker. Each event has a sequence number, TID and
role. No pointer, path or buffer byte is kept. The history is bounded to
`verifier.EVENT_LIMIT` events of at most `LINE_LIMIT` bytes; a run that would
exceed either refuses. Nothing is dropped. The run writes it once, owner-private
(`0600`), as `shipping-trace-evidence.v1.jsonl` in the output directory, with a
header that binds the approved manifest SHA-256, the pins, the event count and
digest, and the record the run computed. It prints the bundle's SHA-256.

An independent reviewer reviews that bundle against ADR 0101. If they approve
it, they write a 4 KiB-bounded JSON approval with exactly `version` 1, `kind`
`shipping-trace-approval`, `decision` `approved`, `bundle_sha256`,
`manifest_sha256` and `events`, and give its SHA-256 to the deployment
authority through an independent channel. Create the approval file owner-only
with a single link, for example `(umask 077; cat > "$APPROVAL")`, giving mode
`0600`. `--publish` refuses it on that same open descriptor if the caller does
not own it, if its mode is anything but exactly `0600` (a group, other,
execute, setuid, setgid or sticky bit, or read-only `0400`), or if it has more
than one link. Only then does `--publish` run. It
reads the private, single-link bundle from the output directory and checks the
approval against its exact bytes. It checks the header, the event digest and
count, contiguous sequence numbers, canonical sanitized events and the complete
`handoff`, `closed`, `registered`, `p3` marker order, and that the stored record
matches the pins. Then it publishes `shipping-credential-history.v1`
exclusively. It never replays or reinterprets the events, so it is not a replay
path.

## What the four supervisor PCs establish

The manifest reviewer must map each PC to a success-only instruction in the
measured `arxd`. A function entry shared by success and cleanup paths is
insufficient. Review the control flow of that exact build against ADR 0101
Option 2 and `linux_test_installed/native/compose.rs`.

| PC | Required success edge | Evidence checked at that edge |
| --- | --- | --- |
| `handoff` | Main releases the first ordinary thread after the bootstrap barrier | Two original TIDs, supervisor filter installed, ordinary P8 drop and readback |
| `closed` | Original main publishes irreversible launch closure | One B1 birth and main P8 removal with readback |
| `registered` | `registered_pair` succeeded through `register_launch` and `LivePair::open` | An ordinary supervisor TID observes the PID of the original child after its two verified execs |
| `p3` | The joined session succeeded, immediately before the shipping publication gate | Same actor PID, live tracked roster, closure, policy digests and generation |

The kernel trace establishes task identity, credential history, image transitions
and syscall results. The PCs establish that the audited supervisor reached the
corresponding edges. P0 storage qualification and P1 writer binding are
prerequisites of the reviewed launch path. The supervisor authenticates the
pair, performs P2 enrollment and joins issuer-ready with P3, including the B2
witness, attested ledger, journal, custody qualifier and refreshed admission.
The observer does not independently rerun these protocols. Qualify only when
the release audit establishes the real shipping producers and all these
prerequisites on every path to the selected edges. A successful trace stops
before TEST publication and proves no KVM execution.

## Running a qualification

Use fresh, private absolute paths without symlinks. Use a short socket path.
Set the variables below to the approved inputs. Check inputs first in Bash.

```sh
umask 077
mkdir -m 700 "$RUN"
mkdir -m 700 "$RUN/out"
inputs=(--manifest "$MANIFEST" --manifest-sha256 "$APPROVED_SHA256"
        --vmlinux "$VMLINUX" --arxd "$ARXD" --arxcovo-b1 "$B1")
python3 -I -B tools/shipping_trace/trace_guest.py "${inputs[@]}" --dry-run
```

Supply the audited machine, boot media, root device, writable state and remaining
kernel arguments for that release. Use `systemd.firstboot=no` to skip interactive
first-boot setup on fresh Arch trace images. Keep the guest isolated and the root
image sealed. Use the shipping service under PID 1 with **no installed shipping
record**. The publication gate follows P3.

### With the TCG plugin

Build the plugin without root, on the trace host, in a new private directory:

```sh
umask 077
mkdir -m 700 "$BUILD"
python3 -I -B tools/shipping_trace/build_plugin.py --out-dir "$BUILD"
```

`build_plugin.py` refuses unless the compiler, linker, `qemu-plugin.h`, `glib.h` and
`glibconfig.h` have the reviewed digests in its `SENTINEL` table. It builds twice in
different directories, requires identical bytes, and writes `shipping_trace_plugin.so`
and `plugin-pins.v1.json`. The pins cover the source, the plugin, those five inputs and
`/usr/bin/qemu-system-x86_64`. An independent reviewer rebuilds with
`--expect-pins-sha256` and approves the SHA-256 of that pin file. Then run:

```sh
python3 -I -B tools/shipping_trace/trace_guest.py "${inputs[@]}" \
  --plugin "$BUILD/shipping_trace_plugin.so" --plugin-pins "$BUILD/plugin-pins.v1.json" \
  --plugin-pins-sha256 "$APPROVED_PINS_SHA256" --qemu /usr/bin/qemu-system-x86_64 \
  --output "$RUN/out" -- \
  -kernel "$KERNEL" -initrd "$INITRD" -append "nokaslr systemd.firstboot=no $APPEND" \
  "${AUDITED_GUEST_ARGS[@]}"
```

The observer checks the pins, copies the verified plugin bytes into its private
directory and starts exactly the QEMU file it hashed, with
`-accel tcg,tb-size=512 -cpu max,-la57 -smp 1 -m 4G -plugin ...`. The arguments after
`--` may only name media and devices from a fixed list. Anything that could change the
CPU, memory, accelerator, clock (`-icount`), debug stub, plugins or saved state refuses.
So does anything that could open a QEMU monitor or load guest memory: `-serial` takes only
`none`, `null`, `stdio` or `file:<path>` without a comma, `-display` and `-monitor` only
`none`, and `-device` and `-object` only the names listed in `plugin_stream.py`. KVM is
not possible.

The buffer between the CPU and the stream writer is 256 MiB and overflowing it refuses
the run. The stream needs about 1 GB of free space. It holds raw guest memory: it is
`0600`, deleted after a pass and kept with `qemu.log` after a refusal, for diagnosis only.
Nothing can read it back in. Delete that directory when the diagnosis is done.

### With the gdbstub

In a second terminal with the same private run path and umask, start the
disposable qualification guest.

```sh
umask 077
qemu-system-x86_64 -accel tcg -cpu max -smp 1 -S -no-reboot \
  -gdb "unix:$RUN/qemu.sock,server=on,wait=on" \
  -kernel "$KERNEL" -initrd "$INITRD" -append "nokaslr systemd.firstboot=no $APPEND" \
  "${AUDITED_GUEST_ARGS[@]}"
```

Back in the first terminal, run once while stopped at reset.

```sh
python3 -I -B tools/shipping_trace/trace_guest.py "${inputs[@]}" \
  --socket "$RUN/qemu.sock" --output "$RUN/out"
```

See [QEMU system debugging](https://www.qemu.org/docs/master/system/gdb.html)
for the Unix socket transport. Only the observer should connect. A reservation
file in the socket directory prevents reconnects. Any refusal, lost stop,
unknown ABI, unreadable memory, trace budget exhaustion or incomplete P3
requires a fresh run. The session allows 3,600 seconds and five million stops.
Only continue (`c`) can wait for the entire remaining session while the guest
is idle. All other requests have a 30-second cap within the same deadline.
The CLI exits nonzero with a JSON diagnostic on stderr. It never replaces
existing output. A passing run detaches and exclusively writes the evidence
bundle, then prints `{"status":"observed","bundle_sha256":...}`. After the
independent review, publish the record in the same output directory:

```sh
python3 -I -B tools/shipping_trace/trace_guest.py --publish --output "$RUN/out" \
  --manifest-sha256 "$APPROVED_SHA256" \
  --approval "$APPROVAL" --approval-sha256 "$APPROVAL_SHA256"
```

The protected installation of the record is a separate deployment-authority
operation.

## Manifest v1

Use strict UTF-8 JSON with unique keys, at most 64 KiB, integer addresses in
decimal, lowercase nonzero hex digests, and no extra fields. The complete field
sets and widths are in `symbols.py` (`LAYOUT`, `HOOKS`, `MARKERS`, `OPERANDS`).
`fixture.manifest()` illustrates the shape with deliberately synthetic values.

| Field | Required evidence |
| --- | --- |
| `version`, `provenance` | Integer 1 and `shipping` |
| `pins` | Full-image SHA-256 values `arxd` and `arxcovo_b1`, Stage v3 `launch_closure`, audited manager `environment`, `workload_policy`, `network_policy`, `hierarchy_policy`, and nonzero u64 `policy_generation`. The closure and environment use the exact formulas in `record.py`. |
| `files` | Each of `arxd`, `arxcovo_b1` maps to `dev` (kernel s_dev), `ino`, `size` on the sealed guest filesystem. |
| `owner`, `groups` | Expected nonroot [UID, GID] and the initial ordered supplementary GIDs of the root service |
| `entry_effective`, `entry_permitted` | Exact reviewed pre-exec masks as decimal integers. Only bits 0–40 are valid. Effective must be a subset of permitted, and permitted must contain `0x1c1` under NNP. |
| `entry_dumpable`, `suid_dumpable` | Reviewed pre-service-exec dumpability and the guest's pinned fs.suid_dumpable value, each an integer from 0 through 2 |
| `vmlinux`, `build_id` | ELF SHA-256 and 20-byte GNU build ID. The live ID must match the pinned ELF note. |
| `symbols` | Each hook address plus the runtime CPU 0 `current_task` pointer slot and the first byte of the GNU note descriptor at `build_id` |
| `offsets`, `regs_offset`, `nnp_bit` | Per-structure offsets from matching debug information, task stack base to saved pt_regs in bytes, and the no-new-privs bit of atomic_flags. Nested seccomp fields are relative to task_struct. |
| `sites` | Per-role maps for `main`, `ordinary`, `worker`, `child` (before first exec), `b1`, `actor`. Each decimal syscall number string maps to an array of approved saved return IP offsets from mm.start_code for credential, readback, birth, filter and exec calls. |
| `worker_births` | `min` and `max` (0–256) ordinary worker births. Bootstrap and B1 are accounted for separately. Each birth needs its parent role's reviewed `__clone` site under `sites.<role>["56"]`. A worker that returns needs a reviewed `SYS_exit` site under `sites.worker["60"]`. |
| `markers` | Offsets from mm.start_code of the entries of the four `trace_marker` functions in `crates/arxd/src/service/trace_marker.rs`: bootstrap `handoff`, main launch slot `closed`, authenticated actor `registered`, and successful `p3` before the publication gate |
| `operands`, `capset_pid_reg` | Memory locations below and the register containing the kernel-read pid at `capset_target` |

Review symbol addresses and any compiler-specific instruction sites in the
pinned disassembly. Use function entries at the named System V ABI functions.
Place `syscall_exit` exclusively on the `do_syscall_64` return path with the
saved ax final, including successful exec. Avoid `syscall_exit_to_user_mode`
because [ret_from_fork](https://github.com/torvalds/linux/blob/v6.18/arch/x86/kernel/process.c)
also reaches it. `int80` and `fast32` cover the compat entries.
`capset_target` is after the kernel reads the target PID. `capset_copy` is
after the complete v3 copy and **before** kernel masking. The separate
[security_capset](https://github.com/torvalds/linux/blob/v6.18/security/security.c)
hook observes the effective, inheritable and permitted kernel arguments.
`seccomp_copy` observes the copied classic BPF before translation.

Each operand is an array like `["sp", 64, 8]`. Add the first displacement to
the register, then read a little-endian pointer and add the next displacement
for every remaining element. Use kernel locations for the raw two-word
`capset_copy` buffer, `seccomp_copy` filter and u16 `filter_count`. Use
supervisor locations for the u32 actor PID at `registered`, then `actor_pid`,
four raw 32-byte closure and policy digests and u64 `policy_generation` at P3.
Use the register names in `rsp.REGS`. The marker functions are `extern "C"` and
take every value by reference, so the user operands are `registered` and
`actor_pid` `["di", 0]`, `launch_closure` `["si", 0]`, `workload_policy`
`["dx", 0]`, `network_policy` `["cx", 0]`, `hierarchy_policy` `["r8", 0]` and
`policy_generation` `["r9", 0]`.

## Generating the release manifest

`generate_manifest.py` resolves the user-space half from the exact pinned
release images. Release builds keep `.symtab` (the entry audit already needs
it), and the marker names stay mangled, so they are matched by identifier.

```sh
python3 -I -B tools/shipping_trace/generate_manifest.py --base "$BASE" --plan "$PLAN" \
  --arxd "$ARXD" --arxcovo-b1 "$B1" --objdump /usr/bin/objdump --output "$MANIFEST"
```

`--base` is the reviewed manifest without `markers`, `sites` and
`worker_births`, and with only the kernel operands. `--plan` holds `version` 1,
`worker_births` and, per role, the syscall numbers mapped to a list of reviewed
functions: `{"symbol": "<exact .symtab name>"}` or `{"rust": "<identifier>"}`,
each with `"select": "nr"` (only `syscall` instructions after an immediate load
of that number into eax) or `"all"` (register-number wrappers such as
`__syscall_cp_asm`). The tool requires both image pins and sizes. It requires a
unique function symbol in executable code, the `0f 05` bytes at every listed
`syscall`, at least one site per entry, the mandatory per-role sites, both ACL
writes and, when births are allowed, ordinary 56 and worker 60. Every thread
birth (56) must be exactly `{"symbol": "__clone", "select": "nr"}`.

musl's assembly functions (`__clone`, `__unmapself`) carry no `.size`. Such a
symbol ends at the next symbol address in its own executable section, at most
256 bytes later; a symbol that is last in its section, further away, or inside
a sized symbol refuses. For `"nr"` the tool follows eax through the reviewed
loads (`mov`/`movl`/`movq` immediates, `xor %eax,%eax` then `mov $0x38,%al`)
and selects only the `syscall` with that number, so `__clone`'s second
`SYS_exit` syscall is never a birth site. The number survives only a short
allowlist of instructions proven not to write rax, eax, ax, al or ah: `nop`,
`endbr64`, `test`, `cmp`, `push`, conditional direct jumps, `pop` into another
general register, and `mov`/`lea`/`and`/`or`/`xor`/`add`/`sub` (and the
`movz`/`movs` extensions) whose destination is another general register or
memory. Every other instruction, recognized or not (`xlat`, `inc`, `cmov`, a
call), makes the number unknown, as do a direct jump or call target inside the
function; an indirect jump refuses the whole entry.

The command runs only on Linux and takes absolute paths without `..`.
It reads every input once by a no-follow walk from `/` (no symlink in any
component), as a regular file whose size is checked before at most that many
bytes are read. The image bytes must match their pins. Each image is copied
into an anonymous memfd sealed with `F_SEAL_WRITE`, `F_SEAL_GROW`,
`F_SEAL_SHRINK` and `F_SEAL_SEAL`, so nothing, not even objdump or a transient
swap of a path, can change it; without sealing the tool refuses. objdump
inherits only that descriptor and reads `/proc/self/fd/<n>`, the ELF checks read
the same descriptor, and its bytes are compared again before the manifest is
written. Objdump output is capped while it
is read, and the tool is killed past the cap. `--objdump` names the trusted
tool itself and may be a link such as `/usr/bin/objdump`. The output parent
must be an owner-private (`0700`) directory reached without links; the manifest
is written there exclusively, mode `0600`, never over an existing file. The tool
prints its SHA-256. Resolution does not replace the independent review of the
manifest, which approves that SHA-256.

Immediately before service exec, [systemd](https://github.com/systemd/systemd/blob/v259/src/core/exec-invoke.c)
has [narrowed the bounding set](https://github.com/systemd/systemd/blob/v259/src/basic/capability-util.c)
to `0x1c1`. Effective and permitted must still match the reviewed PID 1 pair,
for example `2199023255551` (`0x1ffffffffff`) each for the full set. At both
the exec credential commit and syscall return, effective, permitted and
bounding must each be exactly `0x1c1`. Inheritable, ambient and securebits
remain zero on both sides of exec.

NNP must be set throughout. The main TID starts with seccomp disabled and
a null filter through its E8 drop and readback. Before any clone it must
install the exact 26-instruction supervisor filter with TSYNC. The observer
checks the copied BPF, syscall success, transition to mode 2 and inheritance
of the same filter pointer through P3.

The low two bits of `mm_struct.flags` track dumpability. On the reviewed
readable, non-set-ID images, [exec](https://github.com/torvalds/linux/blob/v6.18/fs/exec.c)
sets SUID_DUMP_USER before commit. B1's GID and UID changes reset it to
the pinned sysctl inside [commit_creds](https://github.com/torvalds/linux/blob/v6.18/kernel/cred.c).
Any PR_SET_DUMPABLE call refuses. The supported kernel has cap_last_cap 40.
B1 reads each bounding bit in order, deferring SETPCAP until last and
dropping each remaining set bit immediately after its positive read.

Add the `PR_GET_AUXV` wrapper to the plan for `main`, `b1` and `actor` under `"157"`:
`{"rust": "pr_get_auxv_dynamic", "select": "all"}`. `"nr"` cannot be used there, because
the function contains an indirect jump.

Only qualify builds with all reviewed sites present and observable and
readable kernel mappings at the user markers.
A different kernel layout, filter, launch sequence, ABI or unavailable
observation needs independent review. The offline tests cannot establish live
hook coverage or guest timing.
