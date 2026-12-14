# Installed Linux TEST private rehearsal (repeatable)

Status: **procedure, not a result.** Nothing below has been executed. Every
step is **unverified on real hardware** until a separately authorized rehearsal
records its output. Root steps use Sentinel Path A one-use cards (ADR 0094).
They are never run by agents without that card.

Record for every run:

- host, kernel and systemd versions;
- the measured `arxd` ELF SHA-256 and the main commit;
- for each step: the command, exit code and the readback below.

## 0. Preconditions (read-only)

1. The public sibling is absent or disabled before, during and after the run.
2. Confirm the service with `systemctl show arxd.service -p ActiveState`.
3. Confirm the owner's ids with `id -u` and `id -g`. They must be non-root and
   equal `linux-test-host.json` `identities`.
4. Check `/run/arxcovo/installed` is absent before step 2 (pristine).

## 1. Negative controls: ordinary shell

Run `/usr/local/libexec/arxcovo/arxd linux-test-actor` as the owner from a
login shell.

- Expected: exit `6`. M1 retired this route; the word stays reserved and
  refuses in every environment.
- No socket is opened and no file is created.
- `/run/arxcovo/installed` stays absent.

Run `arxd linux-test-actor extra`.

- Expected: exit `2`.

Run `arxd --linux-test-bootstrap` from a terminal.

- Expected: exit `2`, because fd 0 is not `SOCK_SEQPACKET`.

Run `arxd service status`.

- Expected: output byte-for-byte equal to the pre-F-3 baseline capture.

## 2. Stage (root, Path A card)

1. Install the v3 stage set through the private U installer. There is no actor
   unit (M1); a host that still has `arxcovo-linux-test-actor.service` removes it
   first through the installer's attributable restore.
2. Read back:
   - the file bytes and their SHA-256;
   - owner and mode;
   - `systemctl show arxd.service -p DelegateControllers -p DelegateSubgroup`: the four
     controllers `cpu cpuset memory pids` and `supervisor`.

## 3. Actor launch and profile

The M1 launch controller is pending (D2-2 PR C2), and production launch stays
closed. Record **M1 launch not composed**, not a pass. Once composed, read back:

- `/proc/<pid>/status`: `NoNewPrivs: 1`, empty `Groups`, all five capability
  sets `0000000000000000`, and uid/gid equal to the owner.
- `/proc/<pid>/cgroup`: `0::<arxd.service cgroup>/actor/process`.
- the M1 tree and ownership in `actors.md`.

## 4. Enrollment record (after composition only)

1. Check `stat -c '%U %a %h %s' /run/arxcovo/installed/owner-enrollment.v1`.
   - Expected: `root 440 1 364`.
2. Read back the exact access ACL from the held inode. Verify root ownership,
   a single named reader for the enrolled UID, a read-only mask and zero group
   and other entries.
3. Decode the record with the issuer. Compare its fields with the independently
   registered role identities, namespace handles, boot and P1 writer epoch.

## 5. Store failure degrade (§4.4)

1. With an enabled selection, make the TEST state directory unusable (root,
   Path A card, on a disposable host only).
2. Restart the service.
3. Expected:
   - the service is active;
   - the journal shows exactly `arxd: linux-test-store`;
   - `tools/list` lists four tools;
   - the seven VM tools return `-32602` with zero activity rows;
   - ARXQ is refused before `ACK`.
4. Restore the directory and restart.

## 6. Teardown (root, Path A card)

1. Remove the stage set through the private U installer's attributable restore.
2. Verify the following after restart.

   - No actor unit is installed.
   - The D2-2 unit uses `service run --unit-abi=d2-2`, and READY returns only
     after the live `arx-lookup` agreement, with TEST closed.
   - The manager preserves `/run/arxcovo/installed` if present, and any
     disputed private socket retains its device and inode.
   - The public files are unchanged.

## Unverified on real hardware (all steps)

- systemd delegation of `cpu cpuset memory pids` and the M1 tree.
- `SO_PEERCRED`, pidfd and cgroup v2 placement.
- KVM, QMP, Btrfs/ext4 quotas and fs-verity.
- The SQLite POSIX lock behaviour.
- Every Sentinel step.
