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

After a card has exited, `next` first records its result, appends the audit lines and
finishes any revocation, then releases the lock, and only then copies the card's log
to its standard output. It does so on every path after a launch that returns a result:
completion, a failed card, a runtime overrun, expiry or revocation during the card, and
a failed state or audit write. Nothing is copied when no card was launched, when
`next` raised instead of returning a result, or for a stale card left by an earlier
`next`. The copy reads the log only through a read-only descriptor that `spawn_card`
opened when it created the log (`O_EXCL`, `O_NOFOLLOW`, inside the `0700` output
directory it holds open) and bound to that new inode. The name is never looked up
again, so a later rename, link or symlink at that name cannot redirect the read.

### Frame

```text
session2-output-begin card=<id> log=<file> result=<exit> status=<status> log_bytes=<n> copied=<m> sha256=<hex or ->
<the m copied bytes, relayed line by line>
session2-output-end card=<id> log=<file> result=<exit> status=<status> log_bytes=<n> copied=<m> sha256=<hex or ->
```

**No relayed byte can form a frame line.** Every line `next` relays, from the copied log
and from the `--check` output it prints before the card, is stuffed: a line that starts
with `session2-output-` or `\` gets one more `\` in front, and every relayed line ends
with a newline. The only lines of `next`'s stdout that start with `session2-output-`
are therefore the two the runner writes after the card. Whatever the card or its
`--check` prints, a stream cut at any byte ends in a frame trailer only if the runner
wrote that whole trailer. `copied` and `sha256` describe the original bytes before
stuffing, and the consumer restores them exactly.

`result` is `next`'s exit code, one of `0`, `71`, `72`, `73` or `76`. `status` is one of:

| Status | Content |
| --- | --- |
| `complete` | The whole log, at most 1 MiB (exactly 1,048,576 bytes is still complete), unchanged while read; `copied` equals `log_bytes` and `sha256` is its digest |
| `truncated_tail` | The log holds more than 1 MiB: the whole lines within its last 1 MiB, starting after the first newline there; `sha256` is `-` |
| `writers_live` | None: a member of the card's process group was still alive, so the log was not read |
| `custody` | None: the log is no longer one `0600` regular file with a trusted owner (unlinked, replaced at its name, or hard-linked) |
| `changed` | None: its size or modification time moved while it was read |
| `unreadable` | None: it could not be read |

Why a tail rather than a prefix or nothing: the realistic over-long log is a failing
`S6-05`, which prints a long `filefrag` listing before its refusal line, so the end is
the part worth reading. The tail is for reading only, never a hand-off value. Starting
at a line boundary means a one-line value is either whole or absent.

### Using a hand-off value

A value a later step needs is usable only when **`next` exited `0`** and its copy is
complete. `card_output.py` checks this without root, from a checkout of this
directory, and needs no part of the root runner:

1. the stream ends with a newline, its last line is the trailer, and exactly one other
   line, the header, starts with `session2-output-`; the header repeats the trailer;
2. the fields are exactly the seven above, in order, each once, with valid values;
   `result` is a code `next` can return after a launch, and `copied` is at most 1 MiB;
3. the relayed lines decode, without a stray escape, to exactly `copied` bytes;
4. the exit status is `0`, `result` is `0`, `status` is `complete`, `log_bytes` equals
   `copied`, and the content's SHA-256 is `sha256`.

A cut copy, an over-long log, a failed card or any mismatch is refused. The pipeline
for a short-lived value (for example a signed envelope that must be used within 55 s)
works under `set -e`, keeps `next`'s exit code and leaves no output file unless the
value is usable:

```sh
set -eu
umask 077
d=$(mktemp -d)
rc=0
sudo -n -- /usr/local/libexec/arxcovo-session2/session2-runner next > "$d/next.out" || rc=$?
python3 -I -B tools/session2_runner/card_output.py "$d/next.out" "$rc" "$d/card.out"
```

Past the last line, `"$d/card.out"` holds the card's whole output; on any refusal the
script stops there, with the reason on standard error, and `card.out` does not exist
(`card_output.py` removes it, even if an earlier run left one). Capture only standard
output: standard error is not stuffed. The copy may hold private host data, so `$d`
stays owner-only.

### Failure, delay and exposure

The copy cannot change the recorded result or the grant: it runs after both are final
and outside the lock, it never raises, and the exit code is the one already decided. A
closed reader gives `EPIPE` at once. A reader that never drains is cut off after 10 s
(`SIGALRM`, because the descriptor's flags are shared with sudo and are left alone).
Either way `next` then tries, bounded to 2 s, to write `card_output_copy_failed` on
standard error. If `next` is killed during the copy it writes nothing more. In every
such case the card stays recorded with its result, a completed card counts as completed
and the grant stays for the following card, and the copy never retries. The output is
lost to the caller but kept in the root-only log. A one-use value lost this way cannot
be produced again in this plan: stop with `revoke`, and recover through Path A.

The copy adds one read of at most 1 MiB and one write after the runner's existing 0.5 s
exit poll and the state and audit `fsync`s. The Linux test measures the time from the
card's last action to the complete frame at a reader with a log just under 1 MiB.

Any process under the authorized login can call `next`, and the process that calls it
now also receives that card's output, up to 1 MiB, including host data and signed
one-use envelopes. A hostile process under the login that calls `next` first starts the
card early and takes its output; a one-use value taken that way cannot be issued again
in the plan.

Limits: a process the card started in a new session or process group is not seen as a
live writer, and may write to the log after the copy. The copy is then complete for the
log as it stood. The `--check` output that `next` prints before the card is still written
without a deadline while the lock is held (only its lines are now stuffed); see the PR
follow-ups.
