# ADR 0091: Linux owner-account (main-login) service profile

> Current Linux owner profile, as refined by [ADR 0094](0094-installing-owner-execution-accounts.md): configuration uses the existing non-root owner login. The owner executor remains unwired and reports `owner_session_absent`; this ADR does not claim installed execution availability. Existing dedicated configurations remain explicitly compatible and are not automatically migrated.

Status: Accepted. Owner decision 2026-12-03: Linux hosts, starting with `sentinel`, configure standalone `arxd` with the owner's existing non-root main login. No extra local service user is created. `arxcovo` is not created.

The unit `packaging/linux/arxd.service` starts `arxd` as root with the [Linux unit command](0101-limited-root-service-handshake.md#owner-decision-2026-12-11-unit-abi-option-a). It sets no `User=`, so the supervisor is UID 0. `require_service_identity()` accepts that process only when the effective user and group are both 0. The standard drop-in `packaging/linux/50-arxcovo-standard-rights.conf` retains `NoNewPrivileges=yes` (`PR_SET_NO_NEW_PRIVS`), `ProtectSystem=full`, `ProtectHome=yes` and `PrivateTmp=yes`. D2-1 requires exactly `0xc1` (`CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_CHOWN`). Only the [D2-2 end state](0101-limited-root-service-handshake.md#owner-decision-2026-12-11-d2-sequencing-option-a) adds `CAP_SETPCAP` for exactly `0x1c1`. The owner approved SETPCAP solely for the fixed B1 actor credential drop on 2026-12-11. [Amended by ADR 0101](0101-limited-root-service-handshake.md#s1-capability-custody-for-the-b1-launch).

Refines [ADR 0009](0009-service-lifecycle-and-dedicated-execution.md) for one Linux profile. The Windows owner profile stays [ADR 0086](0086-windows-service-dashboard-and-owner-worker.md).

## Context

On Windows, `arxd-service/1` already has an `owner` profile: no build account, the client may be the owner, and rights stay `standard`. On Linux, `arxd` rejects that profile. It also rejects a client whose identity equals the build account, and it treats membership in `wheel` or `sudo` as administrative, which `standard` rights refuse.

The owner does not want a separate build user on these hosts. The main login is the configured owner and client, and the identity a later execution backend would use. It is not the UID of the service process.

## Decision

`Platform::Linux` accepts the existing `owner` profile.

- `owner.identity` is the owner's numeric UID, written as a decimal string. It is at least 1000, it is not `0`, and it is not `u32::MAX`. `identity_valid` and `service_identity` still apply. The primary group is present, is not `0`, and is not `u32::MAX`.
- `arxd service configure --owner-account <user>` resolves that login through the existing account resolver and stores it as `owner.identity`. The client may be that same account. On Linux, `sudo arxd service configure` runs as root, so configure does not compare a caller token. The resolver must report a local user: UID at least 1000, a primary group other than root or `u32::MAX`, a real shell (not empty, `nologin`, or `false`), and the same user in the protected local passwd file and in NSS.
- The supervisor process stays root, under the unit and drop-in above. The owner's main login replaces a separate `arxcovo` build user as the configured owner, the client, and the future execution identity. [Amended by ADR 0101](0101-limited-root-service-handshake.md).
- Membership in `wheel` or `sudo` is allowed on that login. This profile does not refuse `administrative: true`. The drop-in is the boundary: `arxd` and any child cannot invoke `sudo` or gain root through setuid.
- `rights` is `standard`. `granted_batch_right` is false. `cluster` is absent. `owner.vm_config` and `dashboard` stay Windows-only and are refused on Linux.
- macOS still refuses the owner profile.
- Dedicated-account Linux configs (`build_account` present) and Windows ADR 0086 configs are unchanged, including the refusal of `wheel` or `sudo` under `standard` rights for a dedicated build account.
- Switching between the dedicated profile and the owner profile, or changing the owner UID, requires uninstall.
- Execution stays fail-closed. With no build account, `execution_preflight` returns `OwnerSessionAbsent`, as it does for ADR 0086, until a Linux owner-execution backend is built and reviewed on its own. Install, start, stop, status, uninstall, and the installed service entry still accept the profile. They do not run owner commands.

## Consequences

- The service process remains root and confined by the standard-rights drop-in. The configured owner and client are the owner's main login, so no `arxcovo` build user is created.
- An owner who can `sudo` does not get an unconfined root service. The drop-in blocks new privileges.
- Owner command execution stays unavailable (`owner_session_absent`) until a later reviewed backend.
- Live Linux systemd and host execution of this profile are **unverified on real hardware**.
