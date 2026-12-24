# Session 2 scoped root runner

**Unverified on real hardware.** Nothing here has run on Sentinel. The tests use
fakes, temporary trees and an unprivileged test build of the wrapper.

**The design is accepted, no card is approved.** On 2026-12-24 Dylan accepted several grants
instead of one for the smaller first session: `G1` and `G2` below. The rule text is the
ADR 0093 amendment of 2026-12-24 in [PR #1128](https://github.com/Dytschgo/arxcovo/pull/1128).
Each grant needs Dylan's own typed approval, and a later grant its own decision. This
version can no longer build the single grant of 2026-12-21.

Session 1 and every recovery card stay per-card Path A. The workflow is in the
[Step 6 runbook](../../docs/sentinel-step6-runbook.md#session-2-single-approval-workflow).

```sh
python -I -B -m unittest discover -s tools/session2_runner -p 'test_*.py' -v
```

On Linux with `gcc` the wrapper tests compile and run the real C source. `root_test.py` runs
real mounts, sudo and systemd as root, only on a disposable CI runner
(`.github/workflows/session2-root-test.yml`). Never run it on a machine you keep.

## Pieces

| File | Role |
| --- | --- |
| `plan_schema.py` | `session2-plan.v2.json` schema; the table of plan shapes; literal checks for `<owner-login>` and `<sudo-host>`; the issued-versus-review line diff; the check of what a card's text names |
| `shared_blocks.py` | Text that cards carry byte for byte, such as `take_owner_file` and `detach_test_volume`; `shared_blocks.py NAME` prints one to paste |
| `session2_runner.py` | Root state machine: `next`, `revoke`, `--timer-expire`, `--boot-cleanup` |
| `runner_wrapper.c` | ELF that sudo executes by descriptor; checks root, verb, boot, expiry and the SHA-256 of the runner and plan on open descriptors, then executes `python3 -I -B /proc/self/fd/<n> <verb>` |
| `build_runner.py` | Bundles `plan_schema.py` into the runner, writes `runner_pins.h`, compiles the hardened ELF and writes `runner-pins.v1.json` |
| `card_output.py` | Non-root consumer of `next`'s output copy: parses the frame and writes the card's output only when it is complete and `next` exited `0` |
| `render_grant.py` | Renders the sudoers drop-in, the `S6-session2-grant-install.sh` Path A card, the `S6-session2-grant-revoke.sh` fallback and `approval.txt`; `audit-cards` scans review cards for sudoers checks |

## Plan shapes

A plan names one shape and lists exactly its cards, in order. `plan_schema.SHAPES` is
the only table of shapes. A further grant is a new entry there, in its own reviewed
change.

| Shape | Cards | Continue after a stop |
| --- | --- | --- |
| `G1`, install and measure | `S6-05`, `S6-06`, `S6-07`, `S6-08` | Yes, from the first card that did not complete |
| `G2`, closed-state test | `S6-08-handover`, `S6-09`, `S6-10`, `S6-10-n1`, `S6-10-close`, `S6-14-restore-timer` | No: the rest would skip the card that measures again |

The table also fixes each card's recovery card. `S6-08-handover`, `S6-10-n1`,
`S6-10-close`, `S6-05-rollback`, `S6-06-rollback` and `S6-05-reattach` are the
planned names of cards that do not exist yet.

**The test directory.** `S6-08-handover` gives `/srv/test` to the owner login. From then on
no card may name it, or its second name `/srv/quota-view`, outside the shared block
`detach_test_volume`, whose digest `plan_schema.py` pins. The states that block can leave, the
card that ends each and what it may claim are in one table in the
ADR 0093 amendment of 2026-12-24, "Taking the test directory back"
([PR #1128](https://github.com/Dytschgo/arxcovo/pull/1128)).
`S6-10-close` and `S6-05-reattach` call the block with `strict`, `S6-10-stop-recovery` with
`report`. A recovery card holds fixed mount IDs too: after an ID has changed it needs new
values. After a reboot, run `S6-05-reattach` before a `G1` plan that continues.

## Inputs, open values and clocks

- **Inputs.** The plan lists every file its cards need: name, SHA-256 and size. The
  install card copies each one from `<bundle-dir>/inputs/` into
  `/var/lib/arxcovo-session2-inputs` (large images into `/var/lib/arxcovo-session2-large`)
  and checks the copy. A plan card may read only those copies, by their full path. They
  are removed when the grant ends.
- **Open values.** Only `CARD_NONCE_HEX`, `CURRENT_BOOT_UUID` and `ISSUED_UTC_SECONDS`
  may differ between a review copy and its issued card. Anything else, an audit note
  included, is fixed text in the reviewed card or the plan.
- **What a card may name.** Cards run in `/`. `check_card_text` accepts only absolute,
  normalized paths below a short list of system directories. It refuses a path the owner
  login can write, an undeclared input, the shipping record and `sign-activation`. The
  renderer runs it before the approval, and the runner runs it again on the root-owned review
  copy before each start. It finds mistakes and is not a security boundary; the card review
  is. It also refuses some harmless text, comments included: `\./` in a pattern (write
  `[.]/`), `/proc/self/fd/N`, `/dev/stdin`, and `mktemp` without a literal directory.
  It misses, among others, a relative path without a final slash (`ls srv/test`), a path
  glued to a digit or a long option (`-2/home/x`, `--file/home/x`) and `/proc/<pid>/mem`.
- **The issued card** is the one owner file read after the install. It is opened without
  following links and without blocking, and must be one regular file with one link,
  mode `0600` and at most 1 MiB.
- **Clocks.** The plan holds the start as UTC and as seconds since boot. The wrapper,
  the runner and the install card first confirm the boot and then check both. Setting
  the wall clock back gains no time. A grant lasts at most 4 h and a card at most 4 h,
  whatever the plan says.
- **Deadlines in a card.** A line `NAME=seconds` whose name says that it is a deadline
  (`PREPARATION_LIFETIME_SECONDS`) must end within the grant even if this card and all before
  it take their full `max_runtime_seconds`; otherwise nothing is rendered and the first card
  does not start. `S6-10` must have this line. A deadline that is computed or stands in an
  input is not seen: `S6-10` itself must compare the one in the preparation file with its
  line. Check that when you review the card.

## Build, pin and render

1. Write the private plan: the shape, the current `boot_id`, `issued_utc_epoch`,
   `issued_boottime_s` (whole seconds from `CLOCK_BOOTTIME`, read at the same moment),
   `expires_utc_epoch` (at most 4 h later), the owner login, UID and GID, the sudo host,
   the machine-id digest, the bundle and issued directories, the fixed paths,
   `reviewed_evidence_sha256`, the inputs, and one entry per card in the shape's order.
   A card entry holds only its ID, its review digest and `max_runtime_seconds`. The TTL
   starts at plan time, so review promptly. A `G1` plan that continues after a stop adds
   a `continuation` block (`prior_plan_sha256`, `prior_audit_sha256`,
   `prior_plan_cards`, `completed_cards`). The completed cards must be an exact prefix
   of the shape, and `cards` must be exactly the rest. If the host already gives the login
   passwordless rules, add `known_sudo_rules` ([below](#known-passwordless-sudo-rules)).
2. On a reviewed Linux build host, run
   `python3 -I -B build_runner.py --plan PLAN --out DIR`. The production build
   never defines `ARXCOVO_TEST_ALLOW_NONROOT` and refuses an ELF carrying the
   test marker.
3. Run `python3 -I -B render_grant.py render --plan PLAN --pins DIR/runner-pins.v1.json --cards CARDS --out OUT`.
   `CARDS` holds the review copies as `<card-id>.sh`. `OUT/approval.txt` is the text the
   owner approves; do not write one by hand.
4. Run `python3 -I -B render_grant.py audit-cards <review cards>`. Fix only the
   flagged lines during the Sentinel card re-audit. The standard
   `/etc/sudoers.d` before/after trap is always flagged with
   `adjustment: session2_trap`: replace it with the static line printed by
   `python3 -I -B render_grant.py review-trap` (also rendered as
   `session2-review-trap.txt`). At exit it reads the pinned drop-in digest from
   `<state-dir>/grant.sha256`, which the install card writes (`root:root` `0400`,
   one link, inside the `0700` state directory). It accepts that entry present
   before and present or absent after, and nothing else; a missing or loose
   digest file refuses. The line carries no digest, so the build order is
   acyclic: adjust the review cards, write the plan, build the runner, then
   render the drop-in and install card.
5. Copy `session2-runner`, `session2_runner.py`, `session2-plan.v2.json`,
   `review/<card-id>.sh` and `inputs/<name>` into the owner bundle directory. Independently review
   the rendered install card and pin its digest. Run its `--check` without root.

Rendered files, plan values and pins are owner-private. Keep them out of the
repository and of agent output.

### Known passwordless sudo rules

Dylan accepted this exception on 2026-12-24 for `G1` and `G2` only (ADR 0093, "Exception:
passwordless rules the host already has"). It covers a rule only while its target and all parent
directories belong to root and the login cannot write them. If that fails for a rule, stop and go
back to Dylan. It approves no card.

A desktop package may already give the login passwordless rules. Without `known_sudo_rules`
the install card refuses them. With it, the login must have exactly these rules, in this order,
plus at most the `arxd service status` rule. One line more, less or different refuses.

```json
"known_sudo_rules": {
  "lines": ["    (root) NOPASSWD: /usr/local/bin/example-dns ^(DHCP|Custom [0-9., ]+)$",
            "    (root) !/usr/local/bin/example-dns *..*"],
  "files": [{"name": "/usr/local/bin/example-dns", "path": "/usr/local/lib/example/dns", "sha256": "..."}]
}
```

- **`lines`** come from the reviewed output of card `S6-04`, unchanged, with their four leading
  spaces and in sudo's order: every line with `NOPASSWD` and every line with a denied command
  (`!`). `S6-04` must print them through a pipe, `sudo -l -U LOGIN | cat`. Into a file or a
  terminal, sudo breaks long lines.
- **`files`** says what is behind the lines. `name` is the command as the line spells it, `path`
  the file after all links, `sha256` its digest. Every allowed command needs an entry. Add one
  more for each file that such a script sources; nothing finds those for you.
- **The install card checks each file as root** before it publishes: the resolved path and the
  digest, that the file and every directory on the way belong to root, and that no group and
  nobody else may write them. `--check` does the same without root and also compares the lines,
  so a package update refuses there and not after the approval. What the login may not read
  shows there as `unknown … (root only)`. The install itself leaves nothing open: what root
  cannot read refuses.
- **Not pinned**: shared libraries, configuration and other commands that an allowed program
  loads or starts. Not seen: access lists that are not POSIX ones (NFSv4), and a directory on
  the way that root mounted from a file system whose content can change by itself, such as FUSE
  or a network share. The reviewer looks for these.
- **An interrupted DNS or language change** through such a rule can leave those settings damaged,
  with or without a grant.
- **Not checked again during the grant.** Do not update packages while a grant is open. After an
  update, review the lines and files again and write a new plan.
- **A person reviews the lines and the files.** `plan_schema.py` refuses a few things whatever the
  plan says: `ALL`, a pattern or a directory as the command (they cannot be named in `files`), a
  shell or an interpreter, a program that starts others (`env`, `sudo`, `su`, `pkexec`, `find`,
  `xargs`, `systemd-run` and a few more), anything of Arxcovo's in `/usr/local/libexec`,
  `SETENV` and `!authenticate`. That is only a safety net. It does not know what a script does,
  and it misses, for example, an editor or a package manager.

## Security notes

- The sudoers drop-in holds two `sha256:`-pinned rules, `next` and `revoke`, with
  no free arguments. `Defaults!` sets `env_reset`, `!setenv`, `secure_path` and
  `fdexec=always`. `sudo -n -k -- /usr/bin/true` must still refuse.
- **`next` either runs exactly the reviewed card or removes the grant**, whatever goes wrong
  in between; the tests inject a fault at each step. A killed `next` cannot act, so the card is
  recorded before it starts, and the following `next`, `revoke`, timer or boot cleanup settles
  it. Only `runner_busy` keeps the grant without running a card.
- **While a card may still run that nobody has settled, only the grant goes.** The record, the
  runner and both cleanup units stay, the command ends with `76`, and the audit says
  `revocation=incomplete` and `unsettled`. The timer's service starts at once and, while it
  fails, starts again after a minute and in the end once an hour. A state file that cannot be
  read counts as such a card, so then the runner's files stay until a reboot. The fallback
  revoke card does the same and says `card_in_flight`.
- **A damaged state file and the next install.** While the runner's directory is there, the
  install card refuses. It goes when every card is settled, or with a restart of the host. So
  restart the host if the state file cannot be read. Then the next install archives that file
  as it is. If the disk cannot even copy it, the install refuses and a separate card is needed.
- The install card compares the login's passwordless sudo rules, as `sudo -l -U` prints them,
  with the expected ones line by line. The format is that of sudo 1.9.15 to 1.9.17; another
  one refuses the install and leaves no grant. The card also asks `cvtsudoers` for `Defaults`
  for a command or a target user and refuses any with `authenticate`, `exempt_group` or
  `pam_service`. Others, such as `setenv` for the runner, it does not refuse.
- If `bash` is replaced while a card runs and `next` dies before it recorded the card's PID, the
  card is not recognised and counts as ended. Do not update the host during a grant.
- Nothing is written to the caller before the grant is settled and the lock is free, and each
  write is cut off after 10 s (standard output) or 2 s. The timer waits at most 10 minutes for a
  lock whose holder shows no card within its limit; then it goes on without the lock.
- If the install card fails after it published the drop-in, it withdraws the grant, keeps the
  state and logs, and starts the timer's service, which settles a card that may be running.
  Its output then says `session2_grant=install_interrupted_after_publish`.
- The wrapper fails closed. If `next` runs on the wrong boot, after expiry or
  with any integrity failure, it unlinks the drop-in before exiting.
- `revoke` removes the grant in the wrapper, in C, before Python starts. So a full disk,
  a full `/run`, too little memory, a missing runner or a card that hangs cannot keep
  the grant alive. The cleanup after it may then be incomplete and says so.
- The runner takes `flock` on `runner.lock` and keeps `state.json` (`0600`,
  atomic write and fsync), `audit.jsonl` and a card log. It runs only
  `plan.cards[next_index]`. The issued card must match the root review copy
  line for line, except for the three open values, with a fresh nonce. Then come `bash -n` and the card's `--check` as the owner
  (fed on stdin, so the copy stays `0600 root:root`). The card itself runs in
  its own session with `LC_ALL=C PATH=/usr/bin` and `umask 077`.
- A refusal, a non-zero exit, a change to `/etc/sudoers.d` or a runtime overrun
  aborts the session and revokes the grant. The only excused change is the
  removal of exactly the pinned `arxcovo-session2` entry once the expiry marker
  exists (`sudoers_d_status` `session2_grant_revoked`). An overrun, or a failed card that leaves
  a child in its group, sends
  `SIGTERM` to the verified process group, waits the full 5 s while any
  non-zombie member lives, then sends `SIGKILL`.
- `next` and `revoke` absorb the signals a terminal can send, stop signals included. While
  it runs, each card writes to `<state-dir>/output/<card-id>.<nonce-prefix>.log` (`0600`),
  never directly to the caller. Afterwards `next` prints a [copy](#card-output-copy). A
  stale in-flight card left by a dead `next` is settled by the next `next`, the timer or
  `revoke`: grant removed, card allowed to its limit, group stopped and seen to be gone,
  `aborted_mid_card` recorded, grant revoked.
- The `--check` output is read incrementally and capped at 1 MiB; a longer or
  slower check is killed and refused. Every line must be `pass NAME` or
  `unknown NAME`, at least one must be a `pass`, and the last must be whole. Empty,
  cut-off or framed output and any other line refuse.
- At expiry the timer unit marks expiry, then removes the grant immediately, but
  never kills a card inside its own `max_runtime_seconds`. The boot cleanup unit
  removes the grant and any leftover runner files after any reboot.
- Each card start is rechecked under the lock immediately before launch:
  no revoke marker, state not expired, same boot, the
  pinned drop-in present in `/etc/sudoers.d` as `root:root` `0440`, and last
  both clocks against the deadline; the checked UTC time is the recorded start.
  Every path that removes the grant writes `<state-dir>/expired` first: the
  runner (including boot cleanup and the plan-error fail-closed path), the
  first `ExecStartPre=` of the timer and boot-cleanup units, the wrapper on
  expiry, wrong boot or integrity failure, and the fallback card.
- Reinstalling after a revoked run archives the previous state and logs into a
  new `0700` timestamped directory under `<state-dir>-archive/` with a
  `.ARCHIVE.sha256` manifest that also hashes any nested file of that name.
  It refuses on any symlink or special file in either tree, on any state entry
  not `root:root`, on any log entry not owned by root with the root or
  cards-log group, on a loose archive root, and while a grant or the
  earlier runner remains. It copies into a hidden `.staging-*` directory,
  verifies, publishes with one rename and only then removes the originals.
- The units are named `step6-session2-*`, so they never match `arxcovo-*` or
  `arxd` unit checks.

## Card output copy

After `next` has finished with a card it started and has released the lock, it writes the
card's log to its standard output, whatever the exit code. It reads the log through the
descriptor opened when the log was created.

```text
session2-output-begin card=<id> log=<file> result=<exit> status=<status> log_bytes=<n or -> copied=<m> sha256=<hex or ->
<the copied bytes>
session2-output-end card=<id> … the same fields again
```

A relayed line that starts with `session2-output-` or `\` gets one more `\` in front, the
`--check` output before the frame included. So only the runner writes a frame line, and no
card output can forge one. `result` is `next`'s exit code. `status` is `complete` (the whole
log, at most 1 MiB) or `truncated_tail` (whole lines from the end of a longer log, for
reading only). With `writers_live`, `custody`, `changed` or `unreadable` nothing is copied.

### Using a hand-off value

A value is usable only when `card_output.py` exits `0`: a whole frame, `complete`, the right
digest, and exit status `0` from `next`. It runs without root and writes `OUT` as `0600`. On a
refusal it removes `OUT`. This pipeline stops under `set -e` on a refusal:

```sh
set -eu
umask 077
d=$(mktemp -d)
rc=0
sudo -n -- /usr/local/libexec/arxcovo-session2/session2-runner next > "$d/next.out" || rc=$?
python3 -I -B tools/session2_runner/card_output.py "$d/next.out" "$rc" "$d/card.out"
```

Capture only standard output. The copy may hold private host data, so `$d` stays owner-only.

### Limits

- The copy is not evidence of the outcome. The record is the root-only `state.json` and
  `audit.jsonl`; the exit status and `cards.log` alone do not show that the grant is gone.
- It is tried once. A reader that closes or does not drain for 10 s loses it, and the output
  stays in the root-only log. A one-use value lost this way cannot be produced again in this
  plan: stop with `revoke` and recover through Path A.
- Any process under the login can call `next` first and take that card's output.
- A process that a card started in a new session is not seen as a live writer.
- The owner login controls the issued card's directory. A file system it mounts there can
  stall the read before a card starts, with the lock held. `revoke` and the timer still remove
  the grant.
- The expiry timer runs on a clock that stops while the host sleeps. The check before each
  start does not, so no card starts late, but the drop-in can stay in place longer.
