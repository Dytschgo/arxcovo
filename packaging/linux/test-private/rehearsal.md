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

## 1. Negative controls: no unit, ordinary shell

Run `/usr/local/libexec/arxcovo/arxd linux-test-actor` as the owner from a
login shell.

- Expected: exit `6`, because the shell has `NoNewPrivs: 0`.
- No socket is opened and no file is created.
- `/run/arxcovo/installed` stays absent.

Run `arxd linux-test-actor extra`.

- Expected: exit `2`.

Run `arxd --linux-test-bootstrap` from a terminal.

- Expected: exit `2`, because fd 0 is not `SOCK_SEQPACKET`.

Run `arxd service status`.

- Expected: output byte-for-byte equal to the pre-F-3 baseline capture.

## 2. Stage (root, Path A card)

1. Install the generated actor unit from `actors.md`, with its pinned hash, and
   the stage set through the private U installer.
2. Run `systemctl daemon-reload`.
3. Read back:
   - the file bytes and their SHA-256;
   - owner and mode;
   - `systemd-analyze verify arxcovo-linux-test-actor.service`.

## 3. Actor start and profile

Start the unit with `systemctl start arxcovo-linux-test-actor.service` (root,
Path A card).

Read back:

- `/proc/<pid>/status`: `NoNewPrivs: 1`, empty `Groups`, all five capability
  sets `0000000000000000`, and uid/gid equal to the owner.
- `/proc/<pid>/cgroup`: `0::/system.slice/arxcovo-linux-test-actor.service/actor`.

Expected while the actor socket is not composed:

- the actor exits `8`;
- the service keeps serving its four tools;
- the unit is inactive.

Record this result as **actor route not composed**, not as a pass.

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

1. Stop and disable the actor unit.
2. Remove it through the private U installer's attributable restore.
3. Run `systemctl daemon-reload`.
4. Verify the following after restart.

   - The actor unit is absent.
   - The D2-2 unit uses `service run --unit-abi=d2-2`, and READY returns only
     after the live `arx-lookup` agreement, with TEST closed.
   - The manager preserves `/run/arxcovo/installed` if present, and any
     disputed private socket retains its device and inode.
   - The public files are unchanged.

## Unverified on real hardware (all steps)

- systemd unit semantics: `BindsTo` and delegation.
- `SO_PEERCRED`, pidfd and cgroup v2 placement.
- KVM, QMP, Btrfs/ext4 quotas and fs-verity.
- The SQLite POSIX lock behaviour.
- Every Sentinel step.
