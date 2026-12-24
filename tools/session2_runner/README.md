# Session 2 scoped root runner

**Unverified on real hardware.** Nothing here has run on Sentinel. The tests use
fakes, temporary trees and an unprivileged test build of the wrapper.

**Proposed, not approved.** This version splits Step 6 Session 2 into several grants.
That needs the owner's decision
([ADR 0093, proposed amendment of 2026-12-24](../../docs/adr/0093-sentinel-scoped-passwordless-sudo.md#amendment-2026-12-24-several-grants-instead-of-one-proposed)).
Do not build or install it before then. The approved design is one grant for
`S6-05` to `S6-14-restore-timer`
([amendment of 2026-12-21](../../docs/adr/0093-sentinel-scoped-passwordless-sudo.md#amendment-2026-12-21-session-2-single-approval-runner));
this version can no longer build that one.

Session 1 and every recovery card stay per-card Path A. The workflow is in the
[Step 6 runbook](../../docs/sentinel-step6-runbook.md#session-2-single-approval-workflow).

```sh
python -I -B -m unittest discover -s tools/session2_runner -p 'test_*.py' -v
```

On Linux with `gcc` the wrapper tests compile and run the real C source.

## Pieces

| File | Role |
| --- | --- |
| `plan_schema.py` | `session2-plan.v2.json` schema; the table of plan shapes; literal checks for `<owner-login>` and `<sudo-host>`; the issued-versus-review line diff; the check of what a card's text names |
| `shared_blocks.py` | Text that cards carry byte for byte, such as `take_owner_file` and `require_all` |
| `lint_cards.py` | Checks the whole card set before any review (see [Card-set lint](#card-set-lint)) |
| `session2_runner.py` | Root state machine: `next`, `revoke`, `--timer-expire`, `--boot-cleanup` |
| `runner_wrapper.c` | ELF that sudo executes by descriptor; checks root, verb, boot, expiry and the SHA-256 of the runner and plan on open descriptors, then executes `python3 -I -B /proc/self/fd/<n> <verb>` |
| `build_runner.py` | Bundles `plan_schema.py` into the runner, writes `runner_pins.h`, compiles the hardened ELF and writes `runner-pins.v1.json` |
| `card_output.py` | Non-root consumer of `next`'s output copy: parses the frame and writes the card's output only when it is complete and `next` exited `0` (proposed, not approved) |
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
`S6-10-close`, `S6-05-rollback`, `S6-06-rollback` and `S6-05-reattach` are proposed
names for cards that do not exist yet.

**The test directory.** `S6-08-handover` gives `/srv/test` to the owner login. From then on
no card may name it, or its second name `/srv/quota-view`, outside the shared block
`detach_test_volume`. Only `S6-10-close` and `S6-10-stop-recovery` may carry that block, and
`plan_schema.py` pins its digest. The block ends with the volume detached, checked and
root-only; its steps and its hold states are in the
[proposed amendment](../../docs/adr/0093-sentinel-scoped-passwordless-sudo.md#taking-the-test-directory-back).

| It prints | State |
| --- | --- |
| `pass … volume=detached audit=clean` | Detached; the content is as expected |
| `pass … volume=not_attached audit=none` | Nothing was attached, as after a reboot; nothing was checked |
| `refuse …:audit:N findings` | Detached and root-only; a person looks at the findings |
| `refuse …:busy` or `…:still_in_use` | Hold: a process still uses the volume. End it, then run `S6-10-stop-recovery` |
| `refuse …:mounts` or `…:mounted_again` | Hold: an unexpected mount. Remove it, then run `S6-10-stop-recovery` |
| Any other `refuse` | Hold: read the reason before anything else |

## Inputs, open values and clocks

- **Inputs.** The plan lists every file its cards need: name, SHA-256 and size. The
  install card copies each one from `<bundle-dir>/inputs/` into
  `/var/lib/arxcovo-session2-inputs` (large images into `/var/lib/arxcovo-session2-large`)
  and checks the copy. A plan card may read only those copies, by their full path. They
  are removed when the grant ends.
- **Open values.** Only `CARD_NONCE_HEX`, `CURRENT_BOOT_UUID` and `ISSUED_UTC_SECONDS`
  may differ between a review copy and its issued card. Anything else, an audit note
  included, is fixed text in the reviewed card or the plan.
- **What a card may name.** `check_card_text` refuses a card that names a path the owner
  login can write, an undeclared input, a path outside a short list of system
  directories, or `sign-activation`. The renderer runs it before the approval, and the
  runner runs it again on the root-owned review copy before each start.
- **The issued card** is the one owner file read after the install. It is opened without
  following links and without blocking, and must be one regular file with one link,
  mode `0600` and at most 1 MiB.
- **Clocks.** The plan holds the start as UTC and as seconds since boot. The wrapper,
  the runner and the install card first confirm the boot and then check both. Setting
  the wall clock back gains no time. A grant lasts at most 4 h and a card at most 4 h,
  whatever the plan says. If a card sets a deadline of its own, `next` starts it only while
  its `max_runtime_seconds` plus that deadline still fit into the grant.

## Build, pin and render

0. Run the [card-set lint](#card-set-lint) until it passes.
1. Write the private plan: the shape, the current `boot_id`, `issued_utc_epoch`,
   `issued_boottime_s` (whole seconds from `CLOCK_BOOTTIME`, read at the same moment),
   `expires_utc_epoch` (at most 4 h later), the owner login, UID and GID, the sudo host,
   the machine-id digest, the bundle and issued directories, the fixed paths,
   `reviewed_evidence_sha256`, the inputs, and one entry per card in the shape's order.
   A card entry holds only its ID, its review digest and `max_runtime_seconds`. The TTL
   starts at plan time, so review promptly. A `G1` plan that continues after a stop adds
   a `continuation` block (`prior_plan_sha256`, `prior_audit_sha256`,
   `prior_plan_cards`, `completed_cards`). The completed cards must be an exact prefix
   of the shape, and `cards` must be exactly the rest.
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

## Security notes

- The sudoers drop-in holds two `sha256:`-pinned rules, `next` and `revoke`, with
  no free arguments. `Defaults!` sets `env_reset`, `!setenv`, `secure_path` and
  `fdexec=always`. `sudo -n -k -- /usr/bin/true` must still refuse.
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
  exists (`sudoers_d_status` `session2_grant_revoked`). An overrun sends
  `SIGTERM` to the verified process group, waits the full 5 s while any
  non-zombie member lives, then sends `SIGKILL`.
- `next` ignores `SIGHUP`, `SIGINT` and `SIGTERM`. While it runs, each card
  writes to `<state-dir>/output/<card-id>.<nonce-prefix>.log` (`0600`), never
  directly to the caller; after the card has exited, `next` copies that log,
  capped at 1 MiB, to its own standard output (see
  [Card output copy](#card-output-copy); proposed, not approved). A stale in-flight card left by a dead `next` is settled by the next
  `next`, the timer or `revoke`: grant removed, card allowed to its limit,
  group stopped, `aborted_mid_card` recorded, grant revoked.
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
  cards-log group, on a loose archive root, and while a grant or an in-flight
  card remains. It copies into a hidden `.staging-*` directory,
  verifies, publishes with one rename and only then removes the originals.
- The units are named `step6-session2-*`, so they never match `arxcovo-*` or
  `arxd` unit checks.

## Card output copy

**Proposed, not approved.** The ADR 0093 amendment change that allows this copy is the
owner's decision and has not been made.

The copy starts only after `next` has finished with the card and released the lock
(`cmd_next`'s `finally`), on each return path after a launch, whatever the exit code.
Nothing is copied when no card was launched, when `next` raised instead of returning,
or for a stale card left by an earlier `next`. The copy reads the log through the
read-only descriptor that `spawn_card` opened when it created the log (`O_EXCL`,
`O_NOFOLLOW`, inside the `0700` output directory it holds open) and checked against
that new inode; the copy does not look the name up again. A log that was renamed and
still has one link is therefore accepted and read; one that was unlinked, replaced at
its name or hard-linked is refused (`custody`).

### Frame

```text
session2-output-begin card=<id> log=<file> result=<exit> status=<status> log_bytes=<n or -> copied=<m> sha256=<hex or ->
<the m copied bytes, relayed line by line>
session2-output-end card=<id> log=<file> result=<exit> status=<status> log_bytes=<n or -> copied=<m> sha256=<hex or ->
```

**No relayed byte can form a frame line.** `next` writes to its standard output only
two things: the `--check` output before the card and the frame after it. Both pass
through `stuff_lines`: a line that starts with `session2-output-` or `\` gets one more
`\` in front, and each relayed line ends with a newline. So the two frame lines are
the only lines of that stream that start with `session2-output-`, and a stream cut at
any byte ends in a trailer only if the runner wrote that whole trailer. `copied` and
`sha256` describe the bytes before stuffing; `card_output.py` restores them and checks
both.

`result` is `next`'s exit code, one of `0`, `71`, `72`, `73` or `76`. `status` is one of:

| Status | Content |
| --- | --- |
| `complete` | The whole log, at most 1 MiB (1,048,576 bytes is still complete), unchanged while read; `copied` equals `log_bytes` and `sha256` is its digest |
| `truncated_tail` | The log holds more than 1 MiB: the whole lines within its last 1 MiB, starting after the first newline there; `sha256` is `-` |
| `writers_live` | None: a member of the card's process group was still alive, so the log was not read |
| `custody` | None: the descriptor no longer shows one `0600` regular file with a trusted owner (unlinked, replaced at its name, or hard-linked) |
| `changed` | None: its size, modification time or custody changed while it was read |
| `unreadable` | None: it could not be read (`log_bytes` may then be `-`) |

Why a tail rather than a prefix or nothing: the realistic over-long log is a failing
`S6-05`, which prints a long `filefrag` listing before its refusal line, so the end is
the part worth reading. The tail is for reading, not a hand-off value. Because it
starts at a line boundary, a one-line value in it is whole or absent.

### Using a hand-off value

A value is usable only when `card_output.py` exits `0`. It runs without root, from a
checkout of this directory, and imports no part of the root runner. It exits `0` when:

1. the stream ends with a newline, its last line is the trailer, and one other line,
   the header, starts with `session2-output-`; the header repeats the trailer;
2. the fields are the seven above, in order, each once, with valid values; `result`
   is a code `next` can return after a launch, and `copied` is at most 1 MiB;
3. the relayed lines decode, without a stray escape, to `copied` bytes;
4. the exit status given is `0` (ASCII digits), `result` is `0`, `status` is
   `complete`, `log_bytes` equals `copied`, and the content's SHA-256 is `sha256`.

Then it writes the content to `OUT` through a new temporary file (mode `0600` set on
its descriptor) and renames it into place. Otherwise it first tries to remove its
temporary file, if it created it, and `OUT`, and then exits `1`. A usage error touches
no file and exits `64`. What it says on standard error (the reason, and a file it could
not remove) is best effort: a closed standard error changes neither the cleanup nor the
exit status. The one rule for the consumer is the exit status: a value is usable only
when it is `0`. An interrupted run (a signal, a kill) does not exit `0`, but it can leave
the temporary file `OUT.partial.<pid>` and an `OUT`, old or new, behind.

The pipeline for a short-lived value (for example a signed envelope that must be used
within 55 s) keeps `next`'s exit code and stops under `set -e` on a refusal:

```sh
set -eu
umask 077
d=$(mktemp -d)
rc=0
sudo -n -- /usr/local/libexec/arxcovo-session2/session2-runner next > "$d/next.out" || rc=$?
python3 -I -B tools/session2_runner/card_output.py "$d/next.out" "$rc" "$d/card.out"
```

Past the last line, `"$d/card.out"` holds the card's whole output. Capture only standard
output: standard error is not stuffed. The copy may hold private host data, so `$d`
stays owner-only.

### Failure, delay and exposure

The copy starts only after `next` has finished with the card and released the lock,
and it changes nothing `next` recorded. It is not evidence of the outcome (`result` in
the frame is only the exit code `next` is about to return). The root-only `state.json`
and `audit.jsonl` are the record, as far as they could be written. The exit status and
the `cards.log` line are advisory: neither alone shows that the grant was removed.
If `next` dies or its reader closes or stalls during the copy, the output is lost to the
caller and stays in the root-only log; a one-use value lost this way cannot be produced
again in this plan, so stop with `revoke` and recover through Path A.

A closed reader gives `EPIPE` at once. A reader that does not drain is cut off after
10 s (`SIGALRM`; the descriptor's flags, shared with sudo, are left alone). In both
cases `next` then tries, within 2 s, to write `card_output_copy_failed` on standard
error; a killed `next` writes nothing more. The copy is not retried.

The copy is one read pass of at most 1 MiB and one delivery attempt, written in chunks,
after the runner's existing 0.5 s exit poll and the state and audit `fsync`s. The Linux
test measures the time from the card's last action to the complete frame at a reader,
with a log just under 1 MiB.

Any process under the authorized login can call `next`, and the process that calls it
also receives that card's output, up to 1 MiB of log content, which can hold host data
and signed one-use envelopes. A hostile process under the login that calls `next` first
starts the card early and takes its output; a one-use value taken that way cannot be
issued again in the plan.

Limits: a process the card started in a new session or process group is not seen as a
live writer and may write to the log after the copy; the copy is then complete for the
log as it stood. The `--check` output that `next` prints before the card is written
without a deadline while the lock is held, so a reader that does not drain can hold
`next` and its lock there, before the card starts.

## Card-set lint

```sh
python3 -I -B tools/session2_runner/lint_cards.py CARDSET_DIR
```

`CARDSET_DIR` holds `cards/<card-id>.sh` for every card of every shape and every recovery
card, `cardset.v1.json` (fields, placeholders and relations; the format is at the top of
`lint_cards.py`) and `approvals.txt`, which must be the output of `--print-approvals`.
`--print-block NAME` prints a shared block to paste. After the placeholders are filled
in, run it again with `--rendered --plan PLAN`.

The lint reads text. It finds a forgotten or altered piece. It does not show that a card
does the right thing, and an author who hides a path or a command from it can. The card
review stays.

For plan cards it also looks at paths built at run time. A path may start with a variable
only if that variable is set once, at the top level, to a fixed path; the lint then checks
the result. It refuses `eval`, `source`, `/dev/tcp`, `/dev/fd`, `${!name}`, `printf -v`,
escapes in `$'..'`, a path split by quotes, a path that starts with command output, and `cd`
to anything but `/` or a safe fixed path. **It does not see** Python code, values joined
without a slash (`$a$b`) or a whole path read from a command's output. Each pass prints that.

Each rule has failing examples in the tests. "Runtime" means the runner, wrapper or
install card enforces it on the host as well.

| # | Rule | Enforced by | Test |
| --- | --- | --- | --- |
| 1 | Only nonce, boot and issue time are open | Schema, runtime, lint | `test_rule_1_…`, `test_next_refuses_a_card_text_the_plan_rules_forbid` |
| 2 | No plan card names an owner-writable path; the test directory only inside `detach_test_volume`, called with `strict` by `S6-10-close` and `S6-05-reattach` and with `report` by `S6-10-stop-recovery` | Schema and runtime for paths written out in the text; lint also for the shell forms above | `test_rule_2_…`, `test_plan_schema.py`, `DetachTestVolumeTests` |
| 3 | Owner files only through `take_owner_file` | Lint for recovery cards; the install card is rendered with it | `test_rule_3_…`, `TakeOwnerFileTests` |
| 4 | No owner file before `begin` | Lint for recovery cards | `test_rule_4_…` |
| 5 | One placeholder, one value | Lint, for the relations the manifest declares | `test_rule_5_…` |
| 6 | "All passed" needs an item and refuses unknown lines | Runtime for `--check`; lint sends list checks to `require_all` | `test_rule_6_…`, `RequireAllTests`, `test_check_verdict_…` |
| 7 | No shipping record moves while the daemon runs | Lint, stricter: no card of `G1`, `G2` or recovery moves it at all | `test_rule_7_…` |
| 8 | A defined check is called; custody and timer cards check for live workloads | Lint; what the check itself does is for review | `test_rule_8_…` |
| 9 | Measured and compared fields are the same | Lint and the `measured_fields` block | `test_rule_9_…`, `MeasuredFieldTests` |
| 10 | A policy field never comes from the host | Lint, by the field's group | `test_rule_10_…` |
| 11 | Both clocks after the boot; every deadline capped; none in a grant ends after it | Schema, runtime, lint | `test_rule_11_…`, `test_next_starts_no_card_whose_deadline_…`, `test_a_wall_clock_set_back_gains_no_time`, `test_the_boot_clock_alone_expires_the_grant` |
| 12 | No activation signing card | Shape table, runtime, lint | `test_rule_12_…`, `test_the_shape_table` |
| 13 | Services are not enabled at boot | Lint and the `require_not_enabled` block | `test_rule_13_…`, `HostBlockTests` |
| 14 | 100 GiB free after `S6-05`, not 250 | Lint and the `require_free_gib` block | `test_rule_14_…`, `HostBlockTests` |
| 15 | Stop and recovery cards never refuse on memory or network | Lint and the `log_capacity` block; the revoke card is rendered with it | `test_rule_15_…`, `RevokeCardRunTests` |
| 16 | The cleanup pattern matches every card name | Lint and the `card_temp` block | `test_rule_16_…`, `HostBlockTests` |
| 17 | Approval text and counts come from the card list | Renderer, lint | `test_rule_17_…`, `test_approval_…` |

The lint also refuses `losetup -f`: stored device numbers depend on fixed loop devices.

**Left to the card review:** whether a card does what its line in the approval says;
the paths and commands assembled at run time that the lint does not see; whether a measuring function reads the right
thing; whether `require_no_workload` really finds every live workload; the order of
steps inside a card, beyond rules 4 and 8; and whether the evidence behind
`reviewed_evidence_sha256` was read at all.

**Limits:** the owner login controls the issued card's directory, so a file system it
mounts there can stall the read before a card starts, with the lock held. `revoke` still
removes the grant then. The expiry timer runs on a clock that stops while the host
sleeps; the check before each start does not, so no card starts late, but the drop-in can
stay in place longer after a suspend.
