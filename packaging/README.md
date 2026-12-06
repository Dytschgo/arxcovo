# Service manager artifacts

These constant files implement the manager settings in ADR 0009. They contain
no placeholders, environment expansion or shell commands. The owner-only installer
(`arxd service install`) embeds their bytes and refuses conflicting existing
artifacts.

They are not installed by checking out or building this repository. No service
manager or account operation has been performed for this change. Installation
and native manager validation remain **unverified on real hardware**.

- Linux requires systemd 254 or newer for `DelegateSubgroup=supervisor`. The
  standard-rights drop-in intentionally restricts build children too. The
  standalone Linux `--owner-account` profile accepts `--rights standard` only;
  the CLI rejects `--rights admin` for that profile. Reconfiguring the same
  owner profile cannot enable Admin rights. Changing profiles requires
  uninstall and removal of the retained service config before configuring the
  intended supported profile; see [Profile and identity changes](../docs/service-install.md#profile-and-identity-changes).
  ADR 0094 does not require a separate build account for standalone owner
  setup; cluster-private roles remain a distinct deployment profile. Elevated
  service maintenance does not change runtime identity refusals or bypass the
  authenticated prerequisites of the selected owner profile. Linux owner
  execution currently reports `owner_session_absent`; see ADR 0094.
- The macOS plist runs as root and receives SIGTERM from launchd. The installer
  creates the private log directory before registration.
- Windows uses native SCM registration with a fixed quoted executable path and
  argument vector; it has no interpolated manager file.

See [owner installation contract](../docs/service-install.md) and the
[Mac mini and Linux host runbook](../docs/host-onboarding.md). `arxd service
install` writes these exact bytes at the paths in `owner_query.rs`
(`scripts/test-service-artifacts.py` checks that they agree); do not manually
apply these artifacts as a substitute for the installer checks.
