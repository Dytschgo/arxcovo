# Session 2 scoped root runner

**Unverified on real hardware.** Nothing here has run on Sentinel. The tests use
fakes, temporary trees and an unprivileged test build of the wrapper.

This tool implements the single Path A approval for Step 6 Session 2
(`S6-05` to `S6-14-restore-timer`) under the
[ADR 0093 amendment of 2026-12-21](../../docs/adr/0093-sentinel-scoped-passwordless-sudo.md#amendment-2026-12-21-session-2-single-approval-runner).
Session 1 and every recovery card stay per-card Path A. The workflow is in the
[Step 6 runbook](../../docs/sentinel-step6-runbook.md#session-2-single-approval-workflow).

```sh
python -I -B -m unittest discover -s tools/session2_runner -p 'test_*.py' -v
```

On Linux with `gcc` the wrapper tests compile and run the real C source.

## Pieces

| File | Role |
| --- | --- |
| `plan_schema.py` | `session2-plan.v1.json` schema; literal checks for `<owner-login>` and `<sudo-host>`; the issued-versus-review line diff; refuses recovery, Session 1 and reserved card IDs |
| `session2_runner.py` | Root state machine: `next`, `revoke`, `--timer-expire`, `--boot-cleanup` |
| `runner_wrapper.c` | ELF that sudo executes by descriptor; checks root, verb, boot, expiry and the SHA-256 of the runner and plan on open descriptors, then executes `python3 -I -B /proc/self/fd/<n> <verb>` |
| `build_runner.py` | Bundles `plan_schema.py` into the runner, writes `runner_pins.h`, compiles the hardened ELF and writes `runner-pins.v1.json` |
| `card_output.py` | Non-root consumer of `next`'s output copy: parses the frame and writes the card's output only when it is complete and `next` exited `0` (proposed, not approved) |
| `render_grant.py` | Renders the sudoers drop-in, the `S6-session2-grant-install.sh` Path A card and the `S6-session2-grant-revoke.sh` fallback; `audit-cards` scans review cards for sudoers checks |

## Build, pin and render

1. Write the private plan: the current `boot_id`, `issued_utc_epoch`,
   `expires_utc_epoch` (at most 4 h later), the owner login, UID and GID, the
   sudo host, the machine-id digest, the bundle and issued directories, the
   fixed paths, and one entry per Session 2 card in order. Each card names its
   review digest, `max_runtime_seconds`, its `recovery_card` and the
   `allowed_substitutions` (always `CARD_NONCE_HEX` as `hex64`). Substitution
   kind `utc_ts` must fall in the same issuance window as `utc_epoch`
   (`[now - 900, now + 60]`); use `historical_utc_ts` for a past timestamp that
   is only calendar-checked. The TTL starts at plan time, so review promptly.
   A plan that continues after a stop adds a `continuation` block
   (`prior_plan_sha256`, `prior_audit_sha256`, `prior_plan_cards`,
   `completed_cards`). The completed cards must be an exact prefix of the prior
   cards, and `cards` must be exactly the remaining suffix (one card is allowed,
   for example a lone `S6-14-restore-timer`).
2. On a reviewed Linux build host, run
   `python3 -I -B build_runner.py --plan PLAN --out DIR`. The production build
   never defines `ARXCOVO_TEST_ALLOW_NONROOT` and refuses an ELF carrying the
   test marker.
3. Run `python3 -I -B render_grant.py render --plan PLAN --pins DIR/runner-pins.v1.json --out OUT`.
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
5. Copy `session2-runner`, `session2_runner.py`, `session2-plan.v1.json` and
   `review/<card-id>.sh` into the owner bundle directory. Independently review
   the rendered install card and pin its digest. Run its `--check` without root.

Rendered files, plan values and pins are owner-private. Keep them out of the
repository and of agent output.

## Security notes

- The sudoers drop-in holds two `sha256:`-pinned rules, `next` and `revoke`, with
  no free arguments. `Defaults!` sets `env_reset`, `!setenv`, `secure_path` and
  `fdexec=always`. `sudo -n -k -- /usr/bin/true` must still refuse.
- The wrapper fails closed. If `next` runs on the wrong boot, after expiry or
  with any integrity failure, it unlinks the drop-in before exiting.
- The runner takes `flock` on `runner.lock` and keeps `state.json` (`0600`,
  atomic write and fsync), `audit.jsonl` and a card log. It runs only
  `plan.cards[next_index]`. The issued card must match the root review copy
  line for line, except for allowlisted `NAME=` assignments with anchored values
  and a fresh nonce. Then come `bash -n` and the card's `--check` as the owner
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
  slower check is killed and refused.
- At expiry the timer unit marks expiry, then removes the grant immediately, but
  never kills a card inside its own `max_runtime_seconds`. The boot cleanup unit
  removes the grant and any leftover runner files after any reboot.
- Each card start is rechecked under the lock immediately before launch:
  no revoke marker, state not expired, same boot, the
  pinned drop-in present in `/etc/sudoers.d` as `root:root` `0440`, and last
  the clock against the deadline; that checked time is the recorded start.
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
