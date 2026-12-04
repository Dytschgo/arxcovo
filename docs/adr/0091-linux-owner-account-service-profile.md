# ADR 0091: Linux owner-account (main-login) service profile

Status: Accepted. Owner decision 2026-12-03: Linux hosts, starting with `sentinel`, run standalone `arxd` under the owner's existing non-root main login. No extra local service user is created. `arxcovo` is not created.

Refines [ADR 0009](0009-service-lifecycle-and-dedicated-execution.md) for one Linux profile. The Windows owner profile stays [ADR 0086](0086-windows-service-dashboard-and-owner-worker.md).

## Context

On Windows, `arxd-service/1` already has an `owner` profile: no build account, the client may be the owner, and rights stay `standard`. On Linux, `arxd` rejects that profile. It also rejects a client whose identity equals the build account, and it treats membership in `wheel` or `sudo` as administrative, which `standard` rights refuse.

The owner does not want a separate build user on these hosts. The main login is the account that should own the service.

## Decision

`Platform::Linux` accepts the existing `owner` profile.

- `owner.identity` is the owner's numeric UID, written as a decimal string. It is at least 1000, it is not `0`, and it is not `u32::MAX`. `identity_valid` and `service_identity` still apply.
- `arxd service configure --owner-account <user>` resolves that login through the existing account resolver. On Linux, `sudo arxd service configure` runs as root, so configure does not compare a caller token. The resolver must report a local user: UID at least 1000, a primary group other than root, a real shell (not empty, `nologin`, or `false`), and the same user in the protected local passwd file and in NSS.
- The client may be that same account. That is the normal single-user case. Configure still checks that the local user exists.
- Membership in `wheel` or `sudo` is allowed. This profile does not refuse `administrative: true`. The boundary is the existing systemd drop-in `packaging/linux/50-arxcovo-standard-rights.conf`: `NoNewPrivileges=yes` (`PR_SET_NO_NEW_PRIVS`), `ProtectSystem=full`, `ProtectHome=yes`, and `PrivateTmp=yes`. `arxd` and any child cannot invoke `sudo` or gain root through setuid.
- `rights` is `standard`. `granted_batch_right` is false. `cluster` is absent. `owner.vm_config` and `dashboard` stay Windows-only and are refused on Linux.
- macOS still refuses the owner profile.
- Dedicated-account Linux configs (`build_account` present) and Windows ADR 0086 configs are unchanged, including the refusal of `wheel` or `sudo` under `standard` rights for a dedicated build account.
- Switching between the dedicated profile and the owner profile, or changing the owner UID, requires uninstall.
- Execution stays fail-closed. With no build account, `execution_preflight` returns `OwnerSessionAbsent`, as it does for ADR 0086, until a Linux owner-execution backend is built and reviewed on its own. Install, start, stop, status, uninstall, and `arxd service run` still accept the profile. They do not run owner commands.

## Consequences

- A Linux host can install and run `arxd` as the owner's main login without creating `arxcovo`.
- An owner who can `sudo` does not get a root service. The standard-rights systemd profile blocks new privileges.
- Owner command execution stays unavailable (`owner_session_absent`) until a later reviewed backend.
- Live Linux systemd and host execution of this profile are **unverified on real hardware**.
