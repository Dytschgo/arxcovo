# 0094 Installing-owner execution accounts

Status: Accepted. Owner decision 2026-12-06.

## Context

[ADR 0058](0058-v1-scope-static-vms-and-cloudflare.md) adopted the owner's current
login for execution on the Windows qualification PC. [ADR 0029](0029-owner-selectable-windows-execution-account.md)
defined the Windows current-user default, and [ADR 0086](0086-windows-service-dashboard-and-owner-worker.md)
defined the installed Windows owner worker. [ADR 0091](0091-linux-owner-account-service-profile.md)
already lets a standalone Linux install name the owner's existing non-root login.
The Linux owner profile still reports `execution.available: false` with
`owner_session_absent` because the installed Linux owner executor is unwired.

The owner wants installations to use the user's own account. Requiring another
local build account adds account provisioning and workspace ownership work to
each installation.

## Decision

Use the installing owner's eligible OS account for agent commands in the
supported owner profiles. Setup records the intended owner using the existing
platform identity checks. The runtime verifies that identity before accepting
execution. Tool requests cannot select an execution account.

This decision supersedes dedicated build-account requirements in
[ADR 0006](0006-single-host-execution-boundary.md),
[ADR 0007](0007-unix-execution-library.md),
[ADR 0009](0009-service-lifecycle-and-dedicated-execution.md), and
[ADR 0054](0054-m4-dedicated-windows-runtime.md) where they govern account
selection for the supported owner profiles. The same rule supersedes the
[Kickoff M2](../KICKOFF.md) requirement to run builds in a dedicated account.
M2 still requires Claude Code to list the host over MCP, run `cargo --version`
as the selected identity, and show the activity feed entry with truthful
identity and cleanup evidence.

Historical reports and explicit
legacy dedicated configurations retain their meaning. An existing dedicated
configuration does not convert automatically or fall back to an owner account.
An owner who changes profiles follows the existing reconfiguration procedure.

- Windows uses the non-elevated current-user token or the verified installed
  owner worker under ADRs 0029 and 0086. Medium integrity, elevation and service
  identity checks still apply.
- Standalone Linux uses the local, non-root owner recorded under ADR 0091. The
  supervised child runs with the verified owner credentials and standard rights.
  The confined supervisor retains its separate service identity. The Linux
  executor stays unavailable until a reviewed backend verifies the account,
  workspace, execution rights and process-tree containment through the installed
  route. The owner may belong to `wheel` or `sudo`. Qualification must show
  `NoNewPrivileges` effective in the actual installed child and confirm that
  workload-side `sudo` and set-ID programs cannot elevate. [Amended by ADR 0101](0101-limited-root-service-handshake.md).
- macOS owner execution requires its own implementation and containment review.
  This decision changes the account requirement for that work. It establishes
  no macOS executor availability.

Agent commands have the access of the verified owner account within the
execution fences. Same-account access to workspace files and credentials is a
consequence of this choice. The installed service keeps state and credentials
in their existing protected locations, authenticates the local client, bounds
requests and output, verifies execution identity, and confirms cleanup. A
missing or mismatched owner, forbidden token or unconfirmed confinement leaves
execution unavailable. A service identity cannot substitute for the owner. [Amended by ADR 0101](0101-limited-root-service-handshake.md).

Root and elevated workload refusals stay in force. Install and other privileged
maintenance follow the existing owner procedures. Sentinel continues to use
[Path A](0088-homelab-agent-sudo-via-secret-cards.md) for every root operation
until the exact external-login status grant in
[ADR 0093](0093-sentinel-scoped-passwordless-sudo.md) is approved, deployed and
verified. Path A continues to govern every root operation outside that grant.
A linked root
session cannot qualify as the non-root Linux owner. This decision grants no
Sentinel installation or privileged operation.

Cluster-private build roles and Windows service separation retain their own
contracts. Native VM admission still requires its platform-specific identity,
custody, isolation, disk limits and owner reserve evidence.

## Delivery and acceptance

Update active onboarding, runbooks and contributor instructions to use the
owner profile and report actual capability. Keep historical evidence and
compatibility instructions identifiable. Land the implementation under
separate reviewed changes.

Before reporting installed Linux execution available, exercise authenticated
local requests through the configured owner backend. Verify the observed UID
and primary GID, privilege and confinement checks, execution and discovery
under the same owner, and confirmed cancellation and tree cleanup. Exercise
root, mismatched identity and unavailable backend refusals. Preserve existing
receipt provenance and the established Windows behavior. Report native Linux
execution as **unverified on real hardware** until a real installed owner
journey passes.
