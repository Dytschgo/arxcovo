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
