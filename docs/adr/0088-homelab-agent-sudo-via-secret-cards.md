# ADR 0088: Agent sudo on the owner's homelab through one-use secret cards

Status: Accepted. The owner decided on 2026-11-30: given the two options in `sudo-paths.md`, he replied "a". Oversight relayed the reply.

The owner selected a narrow Sentinel exception on 2026-12-05. See [ADR 0093](0093-sentinel-scoped-passwordless-sudo.md) for the deployment proposal and approval gate. Path A continues to govern every root operation outside the approved rule.

## Context

The owner's homelab arrived on 2026-11-30: one Linux host and a Mac mini. It will serve as the G3 off-host observer and as extra nodes for multi-host (M3) testing. AGENTS.md allows agents to perform admin steps only on the owner's Windows PC, and only for the scoped WHPX/QEMU/D: prerequisites. Setting up the homelab needs root on both new machines for six steps:

| Step | Host | Purpose |
| --- | --- | --- |
| L1 | Linux | Build packages and the no-sudo `arxobs` observer account |
| L2 | Linux | Build account, `arxd` service, and the install/uninstall evidence cycle |
| L3 | Linux | Cluster founder setup |
| L4 | Linux | Recover-founder configuration and the M3 "founder offline" window |
| M1 | Mac | Command Line Tools |
| M2 | Mac | Build user, `launchd` service, and the evidence cycle |

The full plan, with both options, is in the coordinator's private homelab packet (`D:\Temp\arx-homelab\sudo-paths.md`, scripts in `sudo-blocks\`). It is not in the repository.

## Decision

Agents run these six root steps themselves through one-use T3 secret cards (Path A):

- **One card per step, six in total, each expiring after 15 minutes.** A card opens only when its step is ready and the owner is available. The coordinator tells oversight before opening any card.
- **The password is used once.** It goes only to the stdin of one `sudo -S` invocation over SSH. It is never stored, logged, echoed, or passed as an argument.
- **Every script is hash-pinned.** Each step's SHA-256 is checked on the host before `sudo` starts it.
- **No standing access.** After every step the agent runs `sudo -k` and confirms that `sudo -n true` fails. `/etc/sudoers.d` is compared before and after. These six blocks create no sudoers entry or sudo-capable account, and new service accounts are verified to have no sudo. The separate [ADR 0093](0093-sentinel-scoped-passwordless-sudo.md) exception applies only to the exact Sentinel status command after independent review, owner approval and its own authorized Path A installation.
- **Every step is audited.** An audit log on D: records time, host, step, script hash, exit code, and the sudo-cleared check. Full output goes to owner-only logs. On the hosts, the owner can read sudo's own log with `journalctl _COMM=sudo` (Linux) or `log show` filtered to `sudo` (macOS).
- **Agents don't retry on their own.** A failed step stops, and its evidence is reported.
- **Out of scope:** the steps never touch the observer's private key, never change networking, and never create persistent grants.

Ordering: nothing runs before the owner finishes the on-site machine setup. That means the Ubuntu Server USB install, Mac Remote Login, DHCP reservations, and the SSH key lines for agent access. Cluster mint and join stay in the owner's own terminals, so join envelopes pass only from terminal to terminal and never through agent output.

## Consequences

- This extends the AGENTS.md admin-step exception to the homelab hosts. It covers exactly these six hash-pinned steps, under the card rules above. Any further root step on the homelab needs a new owner decision.
- The owner spends about 6 minutes on cards across 4 sittings, all remote, instead of about 29 minutes running the steps himself.
- The scripts have not yet run on the real machines. Until they do, their behaviour on the Linux host and the Mac is **unverified on real hardware**.

## Amendment 2026-12-21: Step 6 Session 2

Dylan approved one Path A approval for all of Step 6 Session 2, `S6-05` through
`S6-14-restore-timer`, in place of one card per root step. That approval installs
a time-limited, boot-bound, scoped grant. Its exact terms are in the
[ADR 0093 amendment](0093-sentinel-scoped-passwordless-sudo.md#amendment-2026-12-21-session-2-single-approval-runner).
The grant expires after at most 4 hours and is removed automatically after the
last card, on any failure or refusal, at expiry and after a reboot.

Everything else in this ADR is unchanged. Session 1 (`S6-03a` to `S6-03c-verify`,
`S6-04`), every recovery card (`S6-10-stop-recovery`,
`S6-14-restore-timer-prestage`, `S6-rollback-legacy`), the grant's own install and
fallback revoke cards, and every other root step remain one Path A card each, under
the rules above. The Session 2 grant is the only sudoers entry a Path A card may
create. It is **unverified on real hardware**.

## Amendment 2026-12-24: several Session 2 grants

Status: Accepted by Dylan on 2026-12-24, relayed by the coordinator, for the smaller first
session: the grants `G1` and `G2`. No card is approved here, and no later grant (the
shipping record, opening TEST, the teardown): each needs its own decision.

Step 6 Session 2 uses one Path A approval per grant instead of one for the whole
session. Two grants are defined, `G1` (4 cards) and `G2` (6 cards), so 2 approvals when
nothing goes wrong and 3 when the host restarts in between. Each is Dylan's own typed
approval. Their terms, what was accepted with them, and what a hostile program under the
owner login can still do, are in the
[ADR 0093 amendment](0093-sentinel-scoped-passwordless-sudo.md#amendment-2026-12-24-several-grants-instead-of-one).
That includes falsifying what reviewers read and so misleading a later approval. It cannot
make a card of a grant run with a value that is not in the approved plan, apart from its
nonce, boot ID and issue time.

At most one grant exists at a time, and none between two. Each grant ends after its last
card, on any failure or refusal, after at most 4 hours and after a reboot. The Session 2
grants, one at a time, are the only sudoers entry a Path A card may create. Every
recovery card, including the new `S6-05-rollback`, `S6-06-rollback` and `S6-05-reattach`,
and each grant's install and fallback revoke cards remain one Path A card each. All of it
is **unverified on real hardware**.

## Amendment 2026-12-24: one combined undo card

Status: Accepted by Dylan on 2026-12-24, relayed by the coordinator. This approves the
design. It approves no card.

Until now a person looks at each recovery card's result before the next one. Going back to
the old service that way takes 2 to 6 recovery cards, each with its own approval. As the one
exception, **one combined undo card, "back to the old service"**, runs these steps:

- It runs the same recovery steps in the same order, with all of today's automatic checks.
  Where their traces exist, it starts with `S6-06-rollback`, `S6-14-restore-timer-prestage`
  and `S6-05-rollback`. Then come `S6-04-rollback`, `S6-rollback-legacy` and
  `S6-04-old-service`.
- It starts the old service only if every recorded fingerprint matches. Otherwise it stops
  and starts nothing.
- It sets new files aside and never deletes them.
- After an interruption the same card can be run again. Each repeat is a new typed approval.
- It works only while the new `arxd` service has never been started, and only until the stage
  installer in `S6-10` has made its first change. After that there is no prepared way back to
  the old release. The card proves "never started" itself from evidence on the host. It refuses
  if that evidence is missing or unclear. The order of the cards alone is not enough.
  `S6-04` runs the `arxd` program for `service install`; that is no start of the service.
  *Dylan was told "until the new program's setup has begun". The babysitter made that point
  exact on 2026-12-24, under Dylan's delegation.*
- It takes 1 approval in most cases. It takes 2 when the session stops in grant `G2` after
  the handover and before the stage installer in `S6-10` has made its first change: the
  emergency stop `S6-10-stop-recovery` stays a separate card, and a person reads its findings
  first.

**What is given up:** a person's look between these recovery steps. That look stays required
everywhere else, for every other card.

**Before it can be used:** the card needs its own tests, with an interruption after every
part, an audit and an independent review of a redacted copy. `S6-04` is not issued before the
combined card has passed all three. The card does not exist yet, and all of this is
**unverified on real hardware**.
