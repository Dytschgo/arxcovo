# ADR 0093: Scoped passwordless service commands on Sentinel

Status: Proposed for deployment review. On 2026-12-05 the owner selected scoped
passwordless sudo for routine Sentinel administration. The exact grant and
installation block need independent security review and the owner's approval
before installation.

## Scope

This is a Sentinel-only exception to the standing-access rule in
[ADR 0088](0088-homelab-agent-sudo-via-secret-cards.md) and the root gate in
[ADR 0092](0092-linux-test-vm-hosts.md). It applies to the one existing local
non-root login used by the Sentinel agent sessions under
[ADR 0091](0091-linux-owner-account-service-profile.md). Sudo grants rights to
the login, so other processes under that login outside the service sandbox
can also exercise this permission. The root supervisor and TEST child keep
their existing confinement, including `NoNewPrivileges=yes`. The MCP and
guest APIs receive no sudo capability. Password storage and reuse are
forbidden. The one-use secret card remains the delivery mechanism for
separately approved Path A operations.

## Exact status grant

Install the reviewed render at `/etc/sudoers.d/arxcovo-sentinel`. The template
has three substitution fields. Privately verify the enrolled Sentinel target,
resolve the actual agent login and UID against the local passwd file and NSS,
and confirm the sudo host match. Substitute the literal login name for
`<agent-login>`, the exact host value used by sudo for `<sudo-host>`, and the
64-character hexadecimal digest of the reviewed, installed executable for
`<arxd-sha256>`. Accept only simple literal login and DNS-style host tokens.
Refuse reserved tokens such as `ALL`, ambiguous identities, aliases, escapes,
and wildcard syntax.
The rendered bytes, values, and verification output stay owner-private.
The review pins the rendered digest before the card opens.

```sudoers
<agent-login> <sudo-host> = (root:root) CWD=/ NOPASSWD: NOSETENV: sha256:<arxd-sha256> /usr/local/libexec/arxcovo/arxd service status
```

Verify the effective user, host and run-as matches, including root's primary
and supplementary groups. Review the winning rules and defaults from every
active policy source. The grant requires environment reset, no caller-selected
environment injection, a trusted PATH and descriptor execution of the
digest-matched ELF (`fdexec=digest_only` or `always`). Confirm the latter
behavior for the installed sudo build. A cache-independent command result
complements the policy review. A list-mode exit code alone proves neither
the winning tags nor authentication behavior.

The root CLI runs outside the service sandbox. Verify root custody of its
pinned executable, loader, libraries, manager program and all controlling
inputs and path ancestors. Before deployment, corroborate the loaded unit's
approved executable and drop-in, effective `NoNewPrivileges` and capability
bounds, and supervisor identity separately from the typed status result.
Verify the loaded dependency graph, overrides, aliases, privileged config
and state have the reviewed custody and no effect on unrelated workloads.
The status query can succeed with a missing hardening drop-in. Before TEST
activation, verify the actual child is non-root and inherits the required
confinement. Revoke `/etc/sudoers.d/arxcovo-sentinel` from the owner console
or by reviewed Path A if any prerequisite drifts. Preserve the systemd
hardening drop-in. A replacement executable stays outside this
grant until a new digest and deployment are reviewed.

The [Unix CLI](../../crates/arxd/src/service/owner_cli.rs) parses status as
exactly two arguments. The [Unix adapter](../../crates/arxd/src/service/owner_unix.rs)
runs a bounded systemd query and the CLI returns typed status. Keep this
privileged query separate from LH-06 non-root preflight.

The [Unix lifecycle plan](../../crates/arxd/src/service/owner_plan.rs) enables
the unit before start and disables it before stop. These commands normally
reload the system manager, even though the unit argument is fixed. A failure
can leave activity and boot enablement out of sync. This proposal keeps state
changes on Path A. For start, stop or service restart, the reviewed block
records both states beforehand, verifies both afterward and includes
recovery for partial progress. A successful restart must preserve the
previous boot-enable state unless the owner explicitly approves a change.
The Path A plan needs a reviewed way to restore a disabled boot setting
without stopping the restarted service.

| Operation | Route |
| --- | --- |
| Status | `/usr/bin/sudo -n -k -- /usr/local/libexec/arxcovo/arxd service status`. Use an owner-private session and retain only the typed result. |
| Start, stop or restart installed service | Separately reviewed Path A during the maintenance window. For restart, stop, verify stopped, start, and verify running under the same approved block. The CLI has no restart verb. TEST VM restart remains an installed MCP operation. |
| Install, configure, uninstall or upgrade `arxd` | One-time Path A for the separately reviewed action. Install and uninstall change root-owned unit files and call the manager reload. Upgrades also replace the pinned executable. |
| KVM, hard disk cap, capacity reserves or related packages | Non-root preflight and evidence where possible. Device permission or group, persistent mount, quota, cgroup policy, package and firmware changes use a specific Path A card if needed. No recurring root command has been established for these operations. Route `pacman -Syu` to the owner first. |
| Policy installation, change or removal | Owner or a separately reviewed, hash-pinned Path A block. The grant itself does not edit policy. |

Service actions are for the approved standalone TEST rollout and its
maintenance window. Verify the service is quiescent and an action cannot
affect existing VMs or their backups before stop or restart. Keep publishing
off. The allowlist contains no shell, editor, interpreter, package manager,
direct systemd command, arbitrary file path or unit administration.

## Install and verify after approval

1. After independent review, get the owner's approval for the exact render
   and installation block. Verify the owner-approved host and local console
   recovery before any change. Notify the babysitter before opening a card,
   send the Sentinel thread link when it exists, and wait for the owner to
   type `Authorized` in that exact execution thread. Open one expiring Path A
   card, use it once, and stop on failure.
2. Confirm the actual local files policy and `@includedir /etc/sudoers.d`
   routing. Verify root custody of the policy and parents and check the full
   existing policy with `/usr/bin/visudo -c`. Before staging or publication,
   establish the effective sudo rules for the login across every policy
   source. Stop if the baseline includes any passwordless sudo access to
   root or the effective baseline cannot be established. Leave existing
   policy untouched. Record the baseline privately, including the target
   login's cache-independent refusal for
   `/usr/bin/sudo -n -k -- /usr/bin/true`. Require the active path, staging
   path and rollback path to be absent before changes.
3. Stage only the hash-pinned render in an exclusively created, single-link
   regular file at `/etc/sudoers.d/.arxcovo-sentinel-stage`, mode `0440`,
   owner and group `root:root`. Check metadata and digest and run
   `/usr/bin/visudo -c -f /etc/sudoers.d/.arxcovo-sentinel-stage`.
   Before publication, check the combined policy in an inactive,
   root-private copy. Preserve the actual policy's include order, file names,
   effective include set, and root ownership and mode; insert the exact
   render under its future active name at the actual include position. Run
   `visudo -c -f` against the copied main policy with includes redirected to
   the copy. A policy graph that cannot be verified and mirrored accurately
   closes this deployment path. Recheck production policy fingerprints
   against the recorded baseline immediately before publication.
4. Register cleanup and rollback before activating the rule. Publish
   without overwrite using a same-directory `ln -T` from the verified stage
   to the exact active name. The grant becomes effective at link creation.
   Remove the stage link and verify final owner, mode, single link and exact
   digest. Check `/usr/bin/visudo -c -f /etc/sudoers.d/arxcovo-sentinel`
   and the full policy with `/usr/bin/visudo -c`. A failure or interruption
   after link creation, including before stage removal, must revoke the
   attributable active name and account for any remaining stage. Rollback
   must leave a foreign file alone if publication failed because the active
   name was taken. Keep the owner recovery console available to verify
   identity and recover if the block is interrupted.
5. Verify the winning tags across all effective sudo rules for the login.
   The exact status entry must be its only passwordless sudo route to root.
   Refuse deployment if an existing command-specific or broader grant also
   permits passwordless root access, or if effective policy cannot be
   established. Leave existing policy untouched. Use private
   policy queries for disallowed verbs, changed arguments, other run-as
   identities and unrelated programs. From the target login, confirm the
   actual pinned status command with `-n -k` and its typed result. Clear
   cached sudo authorization and recheck the unrelated baseline refusal.
   On failure, roll back and verify the active path is absent and the
   effective policy matches the baseline. Record the block and render
   hashes, exit code, and redacted policy and cache checks.

## Removal and rollback

Run these only as root inside the authorized block or on the owner's recovery
console. Verify custody first. Normal removal deletes the exact owned drop-in.

```sh
/usr/bin/rm -- /etc/sudoers.d/arxcovo-sentinel
```

For rollback after an unsuccessful activation, move the attributable entry to
the fixed ignored name so that its bytes are available for diagnosis. Require
the rollback name to be absent before publishing. Verify the active path is
gone and the policy no longer includes it.

```sh
/usr/bin/mv -T --no-clobber -- /etc/sudoers.d/arxcovo-sentinel /etc/sudoers.d/.arxcovo-sentinel-rollback
```

After either operation, revalidate the full policy and confirm the grant is
absent with no change to the prior policy. Removing the file revokes future
sudo invocations. If a service action already ran, use the separately approved
service recovery procedure for its effects.

The deployed policy, runtime status and native Linux-hosts paths remain
**unverified on real hardware**. [Sudoers manual](https://www.sudo.ws/docs/man/1.9.14/sudoers.man.pdf) ·
[Visudo manual](https://www.sudo.ws/docs/man/visudo.man/) ·
[Arch sudo package paths](https://archlinux.org/packages/core/x86_64/sudo/files/)

## Amendment 2026-12-21: Session 2 single-approval runner

Status: Accepted by Dylan on 2026-12-21, relayed by oversight, for Step 6 Session 2
only. The `service status` grant above is unchanged and remains a separate
decision. Everything in this amendment is **unverified on real hardware**.
On 2026-12-24 Dylan accepted the
[amendment below](#amendment-2026-12-24-several-grants-instead-of-one), which
replaces the scope of this one. Accepted with it: `next` copies a card's log to
its standard output after the card has exited (**Dropped caller** and **Threat model**).

### Decision

One Path A card, `S6-session2-grant-install`, installs a second, separate drop-in,
`/etc/sudoers.d/arxcovo-session2`. It lets the agent login advance the reviewed
Session 2 root cards (`S6-05` through `S6-14-restore-timer`) one at a time without
a new card per step. The implementation is in
[`tools/session2_runner`](../../tools/session2_runner/README.md).

```sudoers
Defaults!<runner-path> env_reset, !setenv, secure_path="/usr/bin", fdexec=always
<owner-login> <sudo-host> = (root:root) CWD=/ NOPASSWD: NOSETENV: sha256:<runner-sha256> <runner-path> next
<owner-login> <sudo-host> = (root:root) CWD=/ NOPASSWD: NOSETENV: sha256:<runner-sha256> <runner-path> revoke
```

`<owner-login>` and `<sudo-host>` follow the literal rules of the status grant:
`ALL`, aliases, `%group`, `#uid`, netgroups, negation, escapes, wildcards,
whitespace and shell metacharacters are refused. `<runner-path>` is
`/usr/local/libexec/arxcovo-session2/session2-runner`, a hardened C ELF with no
interpreter line, executed by descriptor.

### Owner constraints

1. **Scope.** Only the Session 2 root cards, in the order pinned in the plan,
   from `S6-05` to `S6-14-restore-timer`. Session 1 stays one Path A card per step.
2. **Time and boot.** The grant lives at most 4 hours and only on the boot it was
   installed on. A monotonic timer, the wrapper's own expiry and boot checks, and
   a boot cleanup unit each remove it independently. The 4-hour deadline governs
   **starting** a card: after it, no card starts. A card already running is
   governed by its own `max_runtime_seconds`, the limit for **finishing**; it is
   never killed at the 4-hour deadline itself.
3. **Exact commands.** Two `sha256:`-pinned commands with fixed verbs. There is
   no shell, no interpreter, no wildcard, no free argument and no general
   `NOPASSWD`. `sudo -n -k -- /usr/bin/true` must still refuse.
4. **Recovery outside the grant.** `S6-10-stop-recovery`,
   `S6-14-restore-timer-prestage`, `S6-rollback-legacy`, the install card and the
   fallback `S6-session2-grant-revoke` card are never in the plan. Each remains
   one Path A card. *2026-12-24:* the
   [combined undo card](0088-homelab-agent-sudo-via-secret-cards.md#amendment-2026-12-24-one-combined-undo-card)
   is the one exception to one card per recovery step. It is itself one Path A card and is
   never in the plan.
5. **Fail closed, fully audited.** Each card is rendered, independently reviewed
   and hash-pinned before the install card opens. A refusal, a non-zero exit, a
   runtime overrun, a change to `/etc/sudoers.d`, expiry or a reboot aborts the
   session and revokes the grant. The one excused change to `/etc/sudoers.d` is
   the removal of exactly the pinned `arxcovo-session2` entry after expiry or
   revocation, which a card in flight may observe. Every step writes a root-owned
   audit line.

### Mechanism

- **Wrapper.** It requires real and effective UID 0, exactly one verb (`next` or
  `revoke`), the pinned boot ID and an unexpired grant. For `next` on the wrong
  boot or after expiry, it writes the revoke marker `<state-dir>/expired` and
  then unlinks the drop-in before anything else. It opens the root-owned
  `0600` runner and plan with `O_NOFOLLOW`, checks custody and the single link on
  the descriptor, compares SHA-256 in constant time, and executes
  `/usr/bin/python3 -I -B /proc/self/fd/<n> <verb>` with only `PATH=/usr/bin`,
  `LC_ALL=C` and the plan descriptor. Any integrity failure also writes the
  marker and then unlinks the drop-in.
- **Runner.** It holds an exclusive lock and keeps root-owned state
  (`status`, `next_index`, `expired`, used nonces, the in-flight card and
  history). `next` selects only `plan.cards[next_index]`. It re-hashes the
  root-owned review copy and copies the owner-issued card into root custody.
  Every line must match the review copy, except allowlisted `NAME=` issuance
  assignments with anchored values and a fresh `CARD_NONCE_HEX`. It then runs
  `bash -n` and, as the owner, the card's `--check`, which must exit `0` with no
  `refuse` line. It records the in-flight card (PID, process group, `/proc`
  start time, monotonic start, limit, recovery card) before it waits.
- **Timeouts.** After `max_runtime_seconds` it sends `SIGTERM` to the recorded
  process group and waits the full 5 s grace while any non-zombie member of the
  group is alive, even after the leader exits, then sends `SIGKILL`. It signals
  only a verified group: the leader's `/proc` start time and process group still
  match, or the leader is gone and members of its group remain (Linux never
  reuses a PID that is still a process group ID).
- **Expiry while a card runs.** The timer unit's first step writes the revoke
  marker `<state-dir>/expired`; only its second step removes the drop-in, so no
  new card can start. It does not kill the running
  card at the 4-hour deadline. It waits until the card finishes or exceeds its
  own `max_runtime_seconds`, and only then signals it. A card that finishes
  successfully after the removal still counts as completed (`sudoers_d_status`
  `session2_grant_revoked`). Then it cleans up.
- **Dropped caller.** `next` ignores `SIGHUP`, `SIGINT` and `SIGTERM` while a
  card runs. While it runs, the card's output goes to a root-only log under the
  state directory, never directly to the caller's terminal; after the card has
  exited, `next` copies that log, capped at 1 MiB, to its own standard output.
  (Accepted on 2026-12-24.) A dropped caller has two phases.
  *While the card runs:* if `next` dies anyway, the next
  `next`, the timer or `revoke` finds the stale in-flight record, removes the
  grant, lets the card run to its limit, stops its verified group, records
  `aborted_mid_card` with the failed and recovery cards, and revokes.
  *During the copy:* the copy starts only after `next` has finished with the
  card and released the lock, and it changes nothing `next` recorded. It is not
  evidence of the outcome (`result` in the frame is only the exit code `next` is
  about to return). The root-only `state.json` and `audit.jsonl` are the record,
  as far as they could be written. The exit status and the `cards.log` line are
  advisory: neither alone shows that the grant was removed. If `next` dies or its
  reader closes or stalls during the copy, the output is lost to the caller and
  stays in the root-only log; a one-use value lost this way cannot be produced
  again in this plan, so stop with `revoke` and recover through Path A. A
  hand-off value is usable only when `card_output.py` accepts the copy and exits
  `0`.
- **Continuation.** After a stop, a new plan may carry a validated
  `continuation` block: the earlier plan's digest, its audit digest, its full
  card list and the completed cards, which must be an exact prefix of it. The
  new `cards` must be exactly the remaining suffix. Such a plan needs its own new
  install card. That card copies the earlier state and logs into a hidden
  root-only staging directory, verifies the copy and a digest manifest,
  publishes it as a timestamped archive with one rename and only then removes
  the originals. It refuses on any symlink or special file in either tree, on
  any state entry not `root:root`, on any log entry not owned by root with the
  root or cards-log group, on a loose archive root, and while a grant or an
  in-flight card remains; it never overwrites evidence.
- **Start recheck and revoke ordering.** Under the lock, immediately before a
  card is launched, the runner rechecks the revoke marker, the expired state,
  the boot, the pinned `root:root` `0440` drop-in entry and, last, the clock
  against the start deadline; that one checked time is the recorded start, and
  any failure revokes without starting the card or consuming its nonce. Every
  path that removes the drop-in writes `<state-dir>/expired` first: the runner
  (`next`, `revoke`, timer, boot cleanup and its plan-error fail-closed path),
  the wrapper on expiry, wrong boot or integrity failure, the first
  `ExecStartPre=` of both the timer and boot-cleanup units, and the fallback
  card. A missing state directory is the only tolerated marker failure.
- **Review-card trap.** Review cards replace the standard `/etc/sudoers.d`
  trap with one static line that reads the pinned drop-in digest at exit from
  `<state-dir>/grant.sha256` (`root:root` `0400`, exactly 64 lowercase hex
  digits and a newline, written by the install card).
  It holds no digest, so review cards, plan, runner, drop-in and install card
  pin each other in one direction only.
- **Units.** `step6-session2-revoke.timer` and `.service` live in
  `/run/systemd/system`. `step6-session2-boot-cleanup.service` lives in
  `/etc/systemd/system`, with `WantedBy=local-fs.target` and trigger
  conditions (`ConditionPathExists=|…`) on the drop-in, the runner directory and
  the runner's review and exec directories, so it also cleans up after a reboot
  that happened once the drop-in alone was already gone. No name starts with
  `arxcovo-` or `arxd`, so none matches the `arxd`, S6-07 or S6-14 unit checks.

### Threat model

The grant belongs to the login, as with the status grant, so any process under
that login can call `next` or `revoke`. `revoke` only removes access. `next` can
only run the next reviewed card, after that card's own non-root `--check`. The
worst case for a hostile process under the login is starting the next card
earlier than the coordinator intended, or aborting the session. With the
output copy accepted on 2026-12-24, the process that calls `next` also receives that card's
output, up to 1 MiB, which can hold host data and signed one-use envelopes; a
hostile process that calls `next` first takes such a value, and the plan cannot
issue it again. It cannot choose
a card, change a reviewed line, add arguments, reuse a nonce, run past the TTL or
survive a reboot. The trusted base is the root-owned runner, plan, review copies,
`/usr/bin/python3`, `/usr/bin/bash` and sudo itself. The install card verifies
the custody of all of them before it publishes.

### Install, expiry, revocation and recovery invariants

- The install card follows steps 2 to 5 above: baseline `visudo -c` and the
  effective-policy refusal for `/usr/bin/true`; root-custody copies with digest
  checks; the expiry timer and boot cleanup in place **before** publication;
  `visudo -c -f` on the exclusive stage; a mirrored combined-policy check;
  publication with `ln -T`; then the effective-policy checks. Any failure rolls
  back everything the card created.
- The grant is gone after the last card, after any abort, at expiry, after a
  reboot, on `sudo <runner-path> revoke` and on the Path A fallback card. Each
  path writes the revoke marker, then unlinks the drop-in before any other
  cleanup, and then runs `visudo -c`.
- Revocation keeps `state.json`, `audit.jsonl` and the card log as evidence. It
  removes the runner, the plan, the review copies and the units.
- Host state left by an aborted or expired card is recovered only by the named
  Path A recovery card, never through this grant. The per-card table is in the
  [runbook](../sentinel-step6-runbook.md#mid-segment-expiry-recovery).

## Amendment 2026-12-24: several grants instead of one

Status: Accepted by Dylan on 2026-12-24, relayed by the coordinator, for the smaller first
session: the two grants `G1` and `G2` below. This accepts the design and the rule change.

- **No card is approved here.** Each grant still needs Dylan's own typed approval of its
  generated approval text.
- **No later grant is approved here.** Installing the shipping record, opening TEST and the
  teardown each need a decision of their own.
- **One exception, accepted the same day under a condition**:
  [passwordless rules the host already has](#exception-passwordless-rules-the-host-already-has).
- Everything here is **unverified on real hardware**.

### Decision

Session 2 uses several grants, one after the other, instead of one grant for `S6-05`
through `S6-14-restore-timer`. Each grant has its own fixed card list, its own reviewed
plan, its own install card and its own Path A approval. Between two grants nothing is
granted, and people review what the first one printed before the next is approved. The
implementation in `tools/session2_runner`
([PR #1125](https://github.com/Dytschgo/arxcovo/pull/1125)) knows two grants:

| Grant | Cards | What it does |
| --- | --- | --- |
| `G1` | `S6-05`, `S6-06`, `S6-07`, `S6-08` | Installs on disk and measures. Starts and enables no Arxcovo service |
| `G2` | `S6-08-handover`, `S6-09`, `S6-10`, `S6-10-n1`, `S6-10-close`, `S6-14-restore-timer` | Compares the measured values, tests the closed state, stops everything again |

No card in either grant signs an activation or installs the shipping record. A further
grant needs its own reviewed change to the table and its own decision here.

The last three cards of `G2`, `S6-10-n1`, `S6-10-close` and `S6-14-restore-timer`, may run
after the closed-state test and before people have reviewed it: they only read, stop and
tidy up.

This section replaces owner constraint 1 (Scope) of the 2026-12-21 amendment, and the
allowlisted issuance assignments and the continuation rule in its Mechanism. Where the two
differ on a failed install or on a card that is still in flight, this section holds. The
other constraints stay: at most 4 hours, one boot, two pinned commands, recovery cards
outside every grant, fail closed, full audit.

### What was accepted with it

- **Approvals.** Two when nothing goes wrong, three when the host restarts in between.
- **Several grants, one at a time,** instead of one grant for the whole session.
- **Agents may read the output of the admin steps.**
- **The owner login is not trusted with the truth.** A hostile program under it can start a
  card early, abort the session, and **fake what reviewers read**. It cannot make root use a
  value that nobody approved. The [details](#what-a-hostile-program-under-the-owner-login-can-still-do)
  are below.
- **No simple way back.** Once `arxd` has started for the first time, in `G2`, there is no
  simple return to the old release.
- **What is left after `G2`.** No `arxd` runs. About 99 GB of disk space stay in use.
- **What does not happen.** No VM starts, and TEST is not opened.

### Changes to the mechanism

- **Fixed values.** Only a card's nonce, the boot ID and the issue time may differ between
  the reviewed and the issued card. Every other value, the audit note included, is fixed
  in the reviewed text or the plan.
- **Inputs.** The approved install card copies every plan input into root custody and
  checks the copy against the plan. Plan cards read only those copies.
- **Text checks are not a security boundary.** The renderer, and the runner again before
  each start, refuse a card whose text names a relative path, a path the owner login can
  write, an undeclared input, the shipping record or `sign-activation`. This finds
  mistakes. It does not stop an author who hides a path, for example by building it at run
  time. The boundary is that each card is reviewed, pinned by its SHA-256 and approved, and
  that its inputs are root-owned copies.
- **One rule for `next`.** It either runs exactly the reviewed card or removes the grant. A
  damaged or missing state, a lock that cannot be opened, an ended plan and any unexpected
  error all remove it. The card is on record before it starts. If `next` itself is killed,
  the following `next`, `revoke`, the timer or the boot cleanup settles what it left. The one
  answer that keeps the grant without running a card is `runner_busy`: another `next` or
  `revoke` holds the lock and is bound by the same rule.
- **One rule for the cleanup.** While a card may still run that nobody has settled, only the
  grant goes. The record, the runner, the timer and the boot cleanup stay, the result is
  "incomplete", and the timer's service starts at once and tries again until the card is
  settled. A card is settled when it has ended or was stopped at its own limit; one that
  cannot be looked at, or a record that cannot be read, counts as a card that may run. The
  fallback revoke card follows the same rule. A card whose process ID was not recorded is
  recognized only as root's own bash, never by its arguments alone, which any login can copy.
- **First revoke, then speak.** Nothing is written to the caller before the grant is settled
  and the lock is free, and each write has a time limit.
- **A failed install.** Once the install card has published the drop-in, a card may have
  run. If the install card then fails or a signal ends it, it writes the expiry marker,
  removes the drop-in and deletes no state, log, timer or boot cleanup. The timer's service settles a running card.
- **The one owner file still read** after the install is the issued card, compared with
  the review copy. It is opened without following links or blocking and must be one
  regular file with one link and at most 1 MiB.
- **Two clocks.** The wrapper, the runner and the install card confirm the boot and then
  check both the wall clock and the time since boot. The 4-hour limits are constants.
- **Deadlines in a card.** The runner sees a deadline only as a line `NAME=seconds` whose
  name says so, such as `PREPARATION_LIFETIME_SECONDS=7200`. It starts a card only if that
  deadline, set as late as the card's limit allows, still ends within the grant. The first
  card already needs the time for every later one, so a lack of time shows before `G2` hands
  over the test directory. A `G2` plan whose `S6-10` has no such line is refused before the
  approval. **The runner does not see** a deadline that is computed or that stands in an
  input, such as `deadline_utc_ms` in the preparation file. `S6-10` itself must refuse a file
  whose deadline is later than its own line allows, and its review must check that it does.
- **What the login may do without a password.** Before it publishes, the install card
  requires that the login has no passwordless sudo rule except, at most, the one for
  `arxd service status` and the reviewed ones of the
  [exception below](#exception-passwordless-rules-the-host-already-has). Afterwards it
  requires exactly those rules plus the two of the grant, compared as whole lines, and that no
  later rule overrides the two. A general rule that asks for the password may exist; Path A
  needs one.
- **Revocation.** `revoke` writes the marker and removes the drop-in in the wrapper,
  before the runner starts.
- **Continuation.** `G1` can continue after a stop. `G2` cannot; it is repeated from its
  first card, which measures again.
- **Approval text.** The text and the counts the owner sees are generated from the plan
  and the card table.

### Exception: passwordless rules the host already has

Status: Accepted by Dylan on 2026-12-24, relayed by the coordinator, for `G1` and `G2` only.
The host keeps its five rules. The install accepts exactly the reviewed lines and refuses
anything else. **No card is approved by this.**

**The condition.** A rule is covered only while its target and all parent directories of the
target belong to root and the owner login cannot write them. If this check fails for a rule,
that rule is not covered: stop and go back to Dylan. Nobody may widen the exception or skip the
check to continue.

**Why.** Desktop packages on the host give the administrators' group passwordless rules for a few
helper commands. **They existed before, and Arxcovo neither creates nor changes them.** Any
program under the owner login can already use them, with or without a grant. But they are
passwordless routes to root, so the install card would refuse.

**What changes.** The plan of a grant may name these rules. The list is empty by default.

- **Exact lines.** The plan holds the lines as sudo prints them, taken from the reviewed output
  of card `S6-04`, denied commands included. They are fixed text under the plan's digest, and the
  approval text shows them word for word. The install card requires exactly these lines, in this
  order, plus at most the status rule, and afterwards exactly those plus the two of the grant.
  There are no patterns, no package names and nothing to ignore.
- **Exact files.** A sudo rule names only a path. So the plan also names, for each allowed
  command, the file behind it after all links, and its SHA-256, and in the same way the files
  such a script sources. Before it publishes, the install card checks each path and digest, that
  root owns the file and every directory on the way, and that nobody else may write them.
- **Never allowed**, whatever a plan says: `ALL`, a pattern or a directory as the command, a shell
  or an interpreter, a program that starts others such as `env`, `sudo` or `find`, Arxcovo's own
  programs, `SETENV` and `!authenticate`.
  This list is a safety net. The protection is that a person reviews the lines and the files.

**What was checked on 2026-12-24.** A read-only check of the host, reported by the coordinator:

- The targets of the rules match the digests of their packages.
- About 3,100 paths belong to root, and neither the login nor its groups can write them.
- For `asdcontrol`, its imports, its strings and the public source were read. The installed
  binary was not rebuilt and compared with that source.

This check does not replace the one of the install card.

**Limits.**

- The exception is only for `G1` and `G2`. Steps 2 and 5 of the deployment of the
  `service status` rule stay as they are.
- A package update that changes a rule or a named file refuses, in `--check` before the approval
  or in the install card. It needs a new review and a new plan.
- Rules and files are checked at the install, not again during the grant. Packages must not be
  updated while a grant is open.
- What these programs load beyond the named files, such as libraries and other commands, is not
  pinned.
- A mistake in one of these programs that gives root also gives control over the grant. The
  exception accepts that risk for the time of a grant; without a grant the host has it too.
- A DNS or language change through one of these rules that is interrupted can leave those
  settings damaged. This can happen with or without a grant.

### What a hostile program under the owner login can still do

This belongs to the approval. Such a program can:

- start the next card earlier than intended, take that card's output, or end the grant;
- write the issued card and choose its nonce and, within the allowed window, its issue
  time;
- write wherever the owner login can, including the test directory once `G2` has handed
  it over, and so make a later card refuse;
- **falsify what reviewers read.** Every card output passes through the owner login on its
  way to the reviewers. The digest in the output frame finds damage, not an attacker. A
  falsified report can make a failed test look passed and so mislead reviewers and the
  owner into approving a later grant. `G2` measures the host record values again as root
  and compares them with the approved ones. A test result has no such second check.

It cannot make a card of the grant run with a value nobody approved: the runner starts
only the text pinned in the approved plan, apart from the three open values, and the
inputs in root custody are the ones pinned there. This holds for values fixed in the card
or the plan. It says nothing about whether the approved text is right, and a card that
reads host state sees whatever that state is.

### Taking the test directory back

`G2` hands `/srv/test` to the owner login, and
`S6-10-close` takes it back. It does not change the owner in place: a process that already
has the directory open would keep its access. One shared block, `detach_test_volume`, does
it after the card has stopped everything, the writer socket and slice included:

1. It reads the mount table and requires the mount IDs, device and file system type that
   `G1` measured, and the UUID on the device. A mount on top of the directory, inside it, or
   of the same device elsewhere refuses. The owner login can make such a mount through FUSE.
2. It unmounts the quota view and then the volume, without force, without a lazy unmount
   and without following a link. It looks at the mount table again before each attempt and
   gives a short-lived user 10 seconds. If the volume is still busy then, the card stops.
3. It opens the loop device exclusively. That fails while the file system is alive
   anywhere, also as a private copy in another mount namespace or behind an open file,
   where step 2 sees nothing.
4. In a mount namespace of its own, it mounts the volume below a root-only directory with
   `nosuid`, `nodev` and `noexec`, makes the volume's top directory root-only, and compares
   the expected directories: inode, owner, mode, no content, no access list or attribute. It
   reports anything else without opening it and deletes nothing.
5. It unmounts the volume and repeats step 3. The loop devices, the golden volume and the
   network namespace stay as they were.

**The end states.** This table is the only definition. `pass` always means audited and clean.
A volume that was never audited, or that has findings, is never reported as `pass`.

| State of the test volume | Which card ends it | What that card may claim |
| --- | --- | --- |
| Attached | `S6-10-close`; after a failure `S6-10-stop-recovery` | `pass … volume=detached audit=clean`, or one of the states below |
| Detached and clean | None needed. `S6-05-reattach`, when a later step needs the volume | That it audited the volume again, clean, before it mounted anything |
| Detached with findings: root-only, the content is not as expected | `S6-10-close` fails here. `S6-10-stop-recovery` finishes the stop, each time it runs | `done … audit=findings:N` and each finding; never `pass` |
| Not attached, after a reboot: on disk the directory may still belong to the owner login | `S6-10-stop-recovery` finishes the stop. `S6-05-reattach` ends the state | Recovery: `done … volume=not_attached audit=none`, so nothing was checked. Re-attach: its own audit |
| Busy: something still uses the volume | End the process, then `S6-10-stop-recovery` | Nothing: the block refuses and forces nothing |
| Unknown: an unexpected mount, another device or mount ID, any other refusal | A person finds the cause, then `S6-10-stop-recovery`, with new fixed values if a mount ID changed | Nothing: the block refuses |

- **`S6-05-reattach` audits first.** It attaches the loop device, runs the same block, which
  takes the top directory back and audits it privately, and only then mounts the volume on
  the host. With findings or without an audit it stops before that mount.
- **Findings do not go away by themselves.** `S6-05-reattach` refuses until they are
  resolved: by `S6-05-rollback` and a new `G1`, or by a reviewed card of its own. No prepared
  card deletes or accepts one.
- **Busy and unknown are holds.** The grant has ended and nothing of ours runs, but the owner
  login may still be able to write to the volume. A hostile program can keep up a hold for as
  long as it runs, or until a reboot, which leads to "not attached". A volume that was
  detached but not yet audited is audited by the next run of the block.
- **The disk cleanup timer stays held** after a failed `G2`, because `S6-14-restore-timer` did
  not run. `S6-14-restore-timer-prestage` restores it.

**After `G2` the test volume and its quota view are detached.** Mount IDs change when they
are mounted again. So a later grant that pins them needs `S6-05-reattach`, with its own
approval, before that grant's plan is reviewed.

The block may name the directory only because the schema pins the block's SHA-256 and the
cards that may carry it: `S6-10-close`, `S6-10-stop-recovery` and `S6-05-reattach`. The runner
checks this again for `S6-10-close`. A CI job runs the block with real mounts on a disposable
Ubuntu machine, including a hidden copy and a simulated reboot. That is not the target
system: it stays **unverified on real hardware**.
