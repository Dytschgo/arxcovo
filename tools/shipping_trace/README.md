# Shipping credential history

**Unverified on real hardware.** The tests use synthetic CPU stops. No Sentinel
boot, shipping qualification, deployment or real kernel layout is included.
Live collection requires Linux, Python 3.11+, one x86-64 TCG CPU and a reviewed
release-specific manifest. Offline tests use only the standard library.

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
accepted by the CLI.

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

In a second terminal with the same private run path and umask, start the
disposable qualification guest. Supply the audited machine, boot media,
root device, writable state and remaining kernel arguments for that release.
Keep the guest isolated and the root image sealed. Use the shipping service
under PID 1 with **no installed shipping record**. The publication gate follows P3.

```sh
umask 077
qemu-system-x86_64 -accel tcg -cpu max -smp 1 -S -no-reboot \
  -gdb "unix:$RUN/qemu.sock,server=on,wait=on" \
  -kernel "$KERNEL" -initrd "$INITRD" -append "nokaslr $APPEND" \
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
unknown ABI, unreadable memory, trace budget exhaustion (30 seconds per packet,
1,800 seconds total, two million stops) or incomplete P3 requires a fresh run.
The CLI exits nonzero with a JSON diagnostic on stderr. It never replaces
existing output. A passing run detaches and exclusively publishes
`shipping-credential-history.v1` in the output directory. The protected
installation of this file is a separate deployment-authority operation.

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
| `vmlinux`, `build_id` | ELF SHA-256 and 20-byte GNU build ID. The live ID must match the pinned ELF note. |
| `symbols` | Each hook address plus the runtime CPU 0 `current_task` pointer slot and the first byte of the GNU note descriptor at `build_id` |
| `offsets`, `regs_offset`, `nnp_bit` | Per-structure offsets from matching debug information, task stack base to saved pt_regs in bytes, and the no-new-privs bit of atomic_flags. Nested seccomp fields are relative to task_struct. |
| `sites` | Per-role maps for `main`, `ordinary`, `worker`, `child` (before first exec), `b1`, `actor`. Each decimal syscall number string maps to an array of approved saved return IP offsets from mm.start_code for credential, readback, birth, filter and exec calls. |
| `workers` | Ordered list of allowed ordinary worker clone return IP offsets, one per expected birth. Bootstrap and B1 are accounted for separately. |
| `markers` | Supervisor offsets from mm.start_code for successful bootstrap `handoff`, main launch slot `closed`, authenticated actor `registered`, and successful `p3` before the publication gate |
| `operands`, `capset_pid_reg` | Memory locations below and the register containing the kernel-read pid at `capset_target` |

Review symbol addresses and any compiler-specific instruction sites in the
pinned disassembly. Use function entries at the named System V ABI functions.
`syscall_exit` must cover every native syscall return with the saved ax final,
including successful exec. `int80` and `fast32` cover the compat entries.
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
Use the register names in `rsp.REGS`.

Only qualify builds with all reviewed sites present and observable, readable
kernel mappings at the user markers, active seccomp and NNP at service exec,
and the pinned supervisor filter installed before the first ordinary clone.
A different kernel layout, filter, launch sequence, ABI or unavailable
observation needs independent review. The offline tests cannot establish live
breakpoint coverage or guest timing.
