# Installing and verifying the arxd service (owner guide)
This guide covers the protected installed-service route and its historical
baseline below. **Current owner-account policy (2026-12-06):** setup and
installation use the eligible installing owner's own OS account. Do not create,
require or pin a separate build account for supported owner profiles. Privileged
maintenance follows existing owner procedures under that same login; elevated
and root workload refusals remain in force. Windows supports the ADR 0086
owner profile; production dispatch and G2 acceptance remain gated and
**unverified on real hardware**. Linux's configurable owner profile currently
refuses execution with `owner_session_absent` until the authenticated backend is
wired and reviewed. macOS does not support the owner profile in this release.
This policy does not wire any backend. Preserve explicit
legacy configuration compatibility without automatic conversion or fallback. See
[ADR 0094](adr/0094-installing-owner-execution-accounts.md). For the Windows per-user foreground backend preview, use
[Windows execution accounts](windows-execution-accounts.md). That route defaults
to the unelevated daemon account; it does not use the installed service's
LocalSystem client identity. Neither route has complete M2 acceptance.
See [v1 readiness](v1-readiness.md) for current delivery limits. For the
step-by-step Mac mini and Linux host route, see
[host onboarding](host-onboarding.md).

Refreshed 2026-11-27 for the launchd parser (ADR 0014 launchd profile
addendum); the rest of the audit baseline is main
**`aa49ce1e99475d07d63c6b0d23fa94bdb30bab74`** (2026-11-14). This is executable
acceptance preparation, **not an acceptance pass**. M2 is incomplete;
real-Runner PA6 is OPEN. Installed and dedicated paths remain **unverified on
real hardware**.

**Historical baseline only.** This 2026-11-14 source snapshot predates the
Windows owner-session profile below; its dedicated S4U and mechanism findings
do not govern that supported profile. Do not apply this historical stop to the
Windows `--owner-sid` route. The recorded baseline states that
`Execution::configured` selected the inert `Native` executor: successful config
preflight still returns `MechanismUnavailable`, `run` never launches, and
`capability` always reports `available: false` with null hardening. Linux's
standard bridge is test-constructible only. Windows S4U/shim/Job and macOS
UID-sweep production execution remain absent. The macOS launchd parser is now
implemented and unit tested: absence is pinned to the whole native tuple seen
on hosted macOS, while the loaded-job grammar is synthetic and fails closed to
`service-manager` if real output differs. Accounts, tools or owner
provisioning cannot repair the executor gaps.

Claim sources at that main pin (repository links locate the files; read their
Git objects at the pin, not candidate worktree source):

- [executor](../crates/arxd/src/service/executor.rs): `Native`,
  `Execution::configured`, `unix_bridge_for_test`, `capability`, `schema`, `assess`.
- [owner query](../crates/arxd/src/service/owner_query.rs): `launchd`;
  [owner CLI](../crates/arxd/src/service/owner_cli.rs): `parse`, `dispatch`;
  [SCM](../crates/arxd/src/service/owner_scm.rs): `register`, `start`, `stop`.
- [layout](../crates/arxd/src/service/layout.rs) and
  [native Unix](../crates/arxd/src/service/native_unix.rs): macOS endpoint,
  ancestor policy and endpoint creation;
  [MCP](../crates/arxd/src/mcp.rs), [stdio entry](../crates/arxd/src/main.rs)
  and [store](../crates/arxd/src/store.rs): requests, inventory and metadata.
- Contracts: [ADR 0009](adr/0009-service-lifecycle-and-dedicated-execution.md),
  [0015](adr/0015-macos-stock-ancestors-and-runtime-placement.md),
  [0016](adr/0016-windows-install-provisioning-and-owner-entry-points.md),
  [0019](adr/0019-unix-native-execution-bridge.md) and
  [0020](adr/0020-linux-execution-hierarchy-and-janitor.md).

Historical recipes below retain the legacy dedicated-account contract. Current
Windows owner-profile steps are in [Windows](#windows). Linux owner-profile
configuration is described in [host onboarding](host-onboarding.md); execution
remains unavailable until its authenticated backend is wired and reviewed.
macOS does not support the owner profile in this release.

Configure fully revalidates the existing config before replacement. A missing
old workspace refuses with `service-workspace` (exit 3), even if the new
workspace is valid. Restore the old workspace, or uninstall, delete the config
by hand, install and configure. A profile or identity change requires uninstalling the service, removing only
the retained service config, and installing and configuring the new profile. Use
[Profile and identity changes](#profile-and-identity-changes). Existing configs
remain compatible; do not migrate them automatically (ADR 0094).

A missing account in the existing config refuses with `service-identity`
(exit 3), before checking its old workspace. Restore the old account facts,
or uninstall, delete the config by hand, install and configure. The separate
`service-account-missing` token can come from a new-account lookup on Windows;
full validation of the previous config retains the library's Identity mapping.

On `client-config-partial`, no registration hash was supplied. The private file
and any newly created private parent remain; the file may contain credentials.
Delete that private file by hand and rerun. No automatic rollback or deletion
occurs. A success prints only `principal=sha256`, never the token.

Every step is **unverified on real hardware** until someone performs it and
records the result in docs/PROGRESS.md. Agents never perform these steps. Leave
the old Lab Manager installation, its state and the `agent-windows-test` VM
untouched.

Historical evidence only: S3/candidate wiring notes and ADR proposal statuses
are not current production availability. The earlier Windows development
acceptance used the owner's unelevated identity, explicitly excluded installed
service/dedicated acceptance, and does not satisfy M2. See
[development evidence](windows-development-execution.md). It supplies no service
fallback. Neither the optional unpublished Windows replay harness nor its
extensions is an M2 prerequisite. Windows main71 `ExecutionFailed` is known
intermittent, cause unknown; no retry or fix is claimed. Existing no-retry,
review and required-check gates remain in force.

Some steps need administrator or root rights. They are marked **(admin)**.
Everything else runs as your normal, unelevated login. Never paste a password or
token into chat, an issue, a command line or a log.

## Current installation contract

- The installing owner uses their own eligible account for setup and
  configuration. Do not create a separate build account.
- Service supervisor identities remain platform-specific and cannot substitute
  for the verified owner execution identity.
- A private client file in the owner's profile lets Claude Code reach the
  service through `arxd mcp-stdio`.

The account-provisioning recipes and dedicated-account acceptance proposal below
are historical and superseded by ADR 0094. Do not execute their separate-account
creation, pinning or migration instructions. They do not establish current
installed executor availability.

## Windows

The supported Windows service profile records the installing owner's SID and
uses its verified, eligible interactive token for the owner worker. Do not create
a separate build account. The service supervisor remains LocalSystem; workload
execution must use the owner's live, non-elevated Medium token. The production
MCP dispatch and G2 owner-present acceptance are still gated and **unverified
on real hardware** at this pin.

Before configuring, install the exact reviewed release at the fixed Program
Files path using the owner's eligible account. The service registration and
configuration commands require that same owner's elevated maintenance shell;
`service configure` must observe the matching owner SID. The workload token is
never elevated. Keep the reviewed binary and optional dashboard package pins
with the G2 evidence. Require an active logged-in owner session, loaded profile,
Medium integrity, no enabled Administrators group, and a non-elevated,
non-restricted, non-AppContainer token. If any condition is absent, execution
remains unavailable. Follow [G2 acceptance](g2-acceptance.md) for the owner-present
proof; do not infer dispatch readiness from install or status alone.

1. **(admin, same installing owner)** On a clean installation, protect the
   fixed binary directory, copy the reviewed executable into it, and install
   the service without a dashboard. Do not repurpose an existing directory;
   stop and inspect any existing install or SCM registration first. Set the
   release path and expected SHA-256 from the reviewed pin before running this
   block.

   ```powershell
   $releaseBinary = 'D:\path\to\reviewed\arxd.exe'
   $expectedSha256 = '<64-character-reviewed-sha256>'
   $install = 'C:\Program Files\Arxcovo'
   $binary = Join-Path $install 'arxd.exe'
   if ($expectedSha256 -notmatch '^[0-9A-Fa-f]{64}$') { throw 'Set the reviewed SHA-256 first' }
   if (-not (Test-Path -LiteralPath $releaseBinary -PathType Leaf)) { throw 'Reviewed binary is missing' }
   if (Test-Path -LiteralPath $install) { throw 'Install directory already exists; inspect it' }
   if ((Get-FileHash -LiteralPath $releaseBinary -Algorithm SHA256).Hash -ine $expectedSha256) { throw 'Reviewed binary hash mismatch' }
   New-Item -ItemType Directory -Path $install -ErrorAction Stop | Out-Null
   icacls.exe $install /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX'
   if ($LASTEXITCODE) { throw 'Binary directory ACL failed' }
   icacls.exe $install /setowner '*S-1-5-32-544'
   if ($LASTEXITCODE) { throw 'Binary directory owner failed' }
   Copy-Item -LiteralPath $releaseBinary -Destination $binary -ErrorAction Stop
   icacls.exe $binary /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' '*S-1-5-32-545:RX'
   if ($LASTEXITCODE) { throw 'Executable ACL failed' }
   icacls.exe $binary /setowner '*S-1-5-32-544'
   if ($LASTEXITCODE) { throw 'Executable owner failed' }
   if ((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash -ine $expectedSha256) { throw 'Installed binary hash mismatch' }
   & $binary service install
   if ($LASTEXITCODE) { throw 'Service install failed' }
   ```

   The Program Files directory and executable are owned by Administrators;
   their protected DACL grants Full Control only to SYSTEM and Administrators,
   and read/execute to Users. The installer checks the fixed binary directory,
   protects private ProgramData state, and registers SCM in demand-start mode.
   An ACL refusal, foreign registration, or unexpected ProgramData state stops
   installation. Inspect the state rather than repairing or taking it over.
   This ordinary path does not stage dashboard files.

2. In the owner's normal, non-elevated session, create the workspace and
   private client config. Keep the printed registration hash local; it is not
   secret, while the client file is. This example assumes the owner-approved
   `D:\ArxcovoData` volume root is already prepared; see
   [host setup](dev-host-setup.md) before creating owner work data there.

   ```powershell
   $workspace = 'D:\ArxcovoData\work'
   $install = 'C:\Program Files\Arxcovo'
   if (-not (Test-Path -LiteralPath $workspace -PathType Container)) {
       New-Item -ItemType Directory -Path $workspace -ErrorAction Stop | Out-Null
   }
   & "$install\arxd.exe" client-config new --principal claude-code --out "$env:USERPROFILE\.arxcovo\client.json"
   if ($LASTEXITCODE) { throw 'Client config creation failed' }
   ```

   Open an elevated maintenance shell as the same installing owner for each
   remaining service command. Each block below defines its own paths and
   identity; copy only the printed 64-character SHA-256 into `$agentHash`.

3. **(admin, same installing owner)** Configure exactly the Windows owner
   profile. This no-dashboard example uses standard rights and the owner's
   current SID for both identities.

   ```powershell
   $install = 'C:\Program Files\Arxcovo'
   $ownerSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
   $agentHash = '<64-character-hex-sha256>'
   & "$install\arxd.exe" service configure --owner-sid $ownerSid --client-account $ownerSid --rights standard --workspace 'D:\ArxcovoData\work' --env 'PATH=C:\ArxcovoTools\cargo\bin;C:\Windows\System32;C:\Windows' --agent "claude-code=$agentHash"
   if ($LASTEXITCODE) { throw 'Service configure failed' }
   ```

   Do not combine `--owner-sid` with `--build-account` or cluster flags. The
   worker still requires the active matching owner session, loaded profile,
   Medium integrity, no enabled Administrators group, and a non-elevated,
   non-restricted, non-AppContainer token. A refusal remains closed; do not
   change the workload identity or elevate it.

4. **(admin, same installing owner)** Start and check the configured service.

   ```powershell
   $install = 'C:\Program Files\Arxcovo'
   & "$install\arxd.exe" service start
   if ($LASTEXITCODE) { throw 'Service start failed' }
   & "$install\arxd.exe" service status
   if ($LASTEXITCODE) { throw 'Service status failed' }
   ```

   Install, configure, and status do not prove dispatch. Production owner
   dispatch still requires the owner-present [G2 acceptance](g2-acceptance.md).
   G2 separately stages the optional dashboard tree and runs its reviewed
   acceptance batch; use that route when exercising the dashboard.

   The dashboard and VM options are optional. G2 owns dashboard staging and
   password provisioning. `--owner-vm-config` takes the absolute drive path of
   the owner's foreground VM config; the service checks its form and only the
   worker opens it. See [Profile and identity changes](#profile-and-identity-changes)
   before changing an existing SID or switching a retained configuration.

#### PR 7 owner-present checks

Use the [G2 acceptance runbook and evidence collector](g2-acceptance.md)
to batch the owner session. The probe commands here are its reference.

These checks are **unverified on real hardware**. Keep only the reviewed
source and binary hash, OS, time and sanitized pass/fail results. Keep
private identity, configuration and credential data local.

1. **Installed ACLs and caller token.** Before start and after password
   rotation, read back ownership and DACLs with elevated Get-Acl on
   config\arxd.json, state\dashboard, dashboard-owner.lock and
   dashboard-owner.phc under the ProgramData install root. Require SYSTEM
   owner and a protected DACL. Require exactly SYSTEM and Administrators
   Full Control on the lock and record. For each UI object require a
   trusted owner, no untrusted write/delete/control grant and no reparse
   point. Check each UI file has one hard link with fsutil hardlink list.
   Match its relative name and hash to the reviewed distribution. Repeat
   configure with a different valid-shaped owner SID and require
   service-identity and an identical hash of the protected config.

   Stop the service to rule out a sharing violation. Use Windows
   PowerShell 5.1 from the owner's unelevated Medium session. For each
   credential file, attempt the existing-file open below with ReadData,
   WriteData and Delete. Require Access Denied each time. Also attempt to
   create a new file inside the dashboard directory and require Access
   Denied, which rules out creation of a replacement. An unexpected open
   or creation fails the check.

   ```powershell
   $state = Join-Path $env:ProgramData 'Arxcovo\state\dashboard'
   foreach ($name in 'dashboard-owner.lock','dashboard-owner.phc') {
       $path = Join-Path $state $name
       foreach ($right in 'ReadData','WriteData','Delete') {
           try {
               [IO.FileStream]::new(
                   $path, [IO.FileMode]::Open,
                   [Security.AccessControl.FileSystemRights]$right,
                   [IO.FileShare]::ReadWrite, 4096, [IO.FileOptions]::None
               ).Dispose()
               throw 'Unexpected credential access'
           } catch [UnauthorizedAccessException] {}
       }
   }
   try {
       [IO.File]::Open((Join-Path $state '.access-probe'), 'CreateNew', 'Write').Dispose()
       throw 'Unexpected credential directory access'
   } catch [UnauthorizedAccessException] {}
   ```

2. **Endpoint and worker identity.** Start with the pinned executable. Run
   sc.exe queryex arxd in the unelevated owner session and match its
   RUNNING PID to Get-NetTCPConnection for the exact configured listener.
   Verify the PID's executable and SYSTEM identity in the elevated shell.
   Require the worker to complete its handshake in the intended active
   session with a Medium token and the loaded owner profile. A successful
   handshake demonstrates that its own SCM status-only query returned the
   same PID as the kernel's pipe-server query. In a second standard
   account, set ReuseAddress before attempting to bind the literal address
   and port. Require WinSock error 10013 or 10048 and dispose the probe.

   ```powershell
   $address = [Net.IPAddress]::Parse('127.0.0.1') # use the configured literal
   $endpoint = [Net.IPEndPoint]::new($address,47613) # use the configured port
   $probe = [Net.Sockets.Socket]::new($address.AddressFamily,'Stream','Tcp')
   try {
       $probe.SetSocketOption('Socket','ReuseAddress',$true)
       $probe.Bind($endpoint)
       throw 'Unexpected competing bind'
   } catch [Net.Sockets.SocketException] {
       if ($_.Exception.NativeErrorCode -notin 10013,10048) { throw }
   } finally {
       $probe.Dispose()
   }
   ```

   Enter credentials only at the attributed literal origin. Successful
   readiness and sign-in establish that SYSTEM read and verified the
   provisioned record and acquired the lock. Rotate the password under
   stop, restart, and check that the previous session and password fail.
   Confirm sign-out, sign-in, inventory and activity. Require
   owner_dispatch_unverified for dispatch with a verified worker and
   owner_dashboard_isolation_unverified for dashboard owner operations.
   The separate isolation proof must check replay from another port on the
   same loopback address, including endpoints that return the CSRF secret.

3. **Readiness, session changes and recovery.** Read sc.exe qfailure arxd
   and sc.exe qfailureflag arxd. Require restarts after 5 and 30 seconds,
   no third action, a one-day reset and the non-crash flag enabled. The
   flag takes effect after a Windows restart. Verify delayed automatic
   boot and readiness of both listeners before RUNNING. Then stop the
   disposable test installation cleanly, bind the literal dashboard socket
   with an exclusive probe and start through SCM. Hold the probe through
   two restart attempts. Require service-specific endpoint code 6, no
   RUNNING report, the two scheduled restarts and no third restart. Release
   the probe, restart successfully, then verify a clean stop queues no
   recovery action. [Microsoft's failure-action flag contract](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_failure_actions_flag)

   At a session transition, compare worker generations. Require prompt
   rechecking and release of the old worker's Job. Exercise the reviewed
   wrong-peer, wrong-session, wrong-logon, stale-generation and replay
   probes. Keep dispatch disarmed. Record any logged-off path left
   unverified. Under ADR 0086 option A, static VMs are session-bound and
   end at owner logoff.



## Profile and identity changes

A configured owner SID (Windows) or owner UID (Linux) is immutable for that
installation. To deliberately change the owner identity or switch between an
owner profile and a legacy dedicated profile:

1. From the same installing-owner login, run `service stop` and verify the
   service is stopped. Then run `service uninstall` using the platform's
   elevated/root maintenance procedure. Uninstall disables boot start and
   removes the service registration; it deliberately retains the config,
   activity state, workspace, client credentials, deployment-specific
   principals, and Windows `owner-record.json`.
2. After uninstall completes, remove only the retained service config so the
   next `configure` starts a new profile. The current config paths are
   `C:\ProgramData\Arxcovo\config\arxd.json` on Windows,
   `/etc/arxcovo/arxd.json` on Linux, and
   `/Library/Application Support/Arxcovo/config/arxd.json` on macOS. Keep the
   Windows owner record until uninstall has resolved any batch-logon-right
   provenance. Preserve activity/state data, workspaces, client files and
   credentials. Do not edit or migrate the old config into a new profile.
3. Run `service install`, then configure the intended profile. For a Windows
   SID change, use the incoming owner's login after completing steps 1 and 2.
   Have the incoming owner create their private client config in an unelevated
   session, then run `service configure --owner-sid` in an elevated shell under
   that same incoming login. Use the client configuration and service setup
   steps in [Windows](#windows). If the protected binary directory was retained,
   verify its ACL and the installed binary against the approved pin before
   reinstalling the service. Linux standalone owner setup is standard-only:

   ```sh
   sudo /usr/local/libexec/arxcovo/arxd service configure \
     --owner-account <owner-login> --client-account <owner-login> \
     --rights standard --workspace <owner-workspace> \
     --env PATH=/usr/local/bin:/usr/bin:/bin --agent claude-code=<hash>
   ```

   Linux owner accounts may belong to `wheel` or `sudo`. The installed child
   must still have effective `NoNewPrivileges`; workload-side `sudo` and
   set-ID programs must not elevate. `--rights admin` is not valid for the
   Linux owner profile. The profile currently refuses execution with
   `owner_session_absent`; configuration is not execution acceptance. For an
   installed Linux cluster, use the separate cluster-private account and
   configure command in [host onboarding](host-onboarding.md#linux-host-x86_64-systemd-254-or-newer),
   without `--owner-account`.
4. Re-run the relevant profile's acceptance. Windows owner dispatch remains
   gated by the owner-present G2 proof. Linux owner execution remains
   unavailable until its backend and the privilege/confinement proof pass.
   No profile switch automatically converts an existing dedicated config or
   falls back to another account.

## Historical dedicated-account recipes (superseded; do not execute)

### Windows (historical)

1. **(admin)** Create the build account as a standard user, and type the
   password at the hidden prompt: `net user Arxcovo * /add`. Leave it out of
   Administrators. The intended design does not need this password: it uses
   S4U, a logon that needs no password (not yet established; see Current
   status). Keep the password for your own records or disable
   interactive use if you like. Optional hardening: in `secpol.msc`, add the
   account to "Deny log on locally" and "Deny log on through Remote Desktop
   Services". Do not add it to "Deny log on as a batch job".
2. **(admin)** Create a workspace the account can modify, outside your profile
   and outside `C:\ProgramData\Arxcovo`, for example `D:\ArxcovoData\work`. Do
   not use a junction or symlink. Grant `Arxcovo` modify rights on that folder
   only.
3. **(admin)** Provide tools for the account. Suggested Rust recipe
   (**unverified**):
   - Install rustup with `RUSTUP_HOME=C:\ArxcovoTools\rustup` and
     `CARGO_HOME=C:\ArxcovoTools\cargo` and `--no-modify-path`, so that only
     administrators can write the toolchain.
   - Give `Arxcovo` read and execute access on `C:\ArxcovoTools`.
   - Builds that link need the MSVC build tools, which `cargo --version` does
     not.
4. **(owner only, admin; DOCUMENT ONLY, unverified on real hardware)** Create
   `C:\Program Files\Arxcovo` and replace its inherited directory ACL before
   copying the binary. The required protected ACL grants inheritable full
   control to SYSTEM and Administrators, and read/execute to Users. Use fixed
   SIDs so the recipe does not depend on localized group names:

   ```powershell
   New-Item -ItemType Directory -Path 'C:\Program Files\Arxcovo'
   icacls 'C:\Program Files\Arxcovo' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX'
   ```

   This recipe assumes a new directory; `/grant:r` does not remove unrelated
   explicit ACEs on an existing directory. The final directory policy must
   reject those grants, including inherit-only CREATOR OWNER full control.
   The owner must inspect any existing directory rather than treating this as
   an ACL repair command. Agents must not execute these commands.
   **Copy, do not move**, the release binary to exactly
   `C:\Program Files\Arxcovo\arxd.exe` so it inherits the destination ACL;
   moving can retain the source descriptor. The install library checks the
   pinned binary directory before restore or creation and refuses unsafe ACLs.
   Owner CLI wiring is present in source, unverified on real hardware. The owner invocation is:

   ```powershell
   & "C:\Program Files\Arxcovo\arxd.exe" service install
   ```

   Install refuses if `C:\ProgramData\Arxcovo` already exists with an unexpected
   owner or permissions. In that case, inspect that folder and remove it
   yourself. Install never takes it over.
5. As yourself, **unelevated**, create the client file:

   ```powershell
   & "C:\Program Files\Arxcovo\arxd.exe" client-config new --principal claude-code --out "$env:USERPROFILE\.arxcovo\client.json"
   ```

   It prints the principal and a SHA-256 hash. The hash is not secret, but the
   file is. Do not run this or Claude Code from an elevated terminal. Elevated
   processes create files owned by Administrators, and the strict ownership
   check refuses them.
6. **(admin)** Configure and start the service:

   ```powershell
   & "C:\Program Files\Arxcovo\arxd.exe" service configure --build-account Arxcovo --client-account <your-login> --rights standard --workspace D:\ArxcovoData\work --env "PATH=C:\ArxcovoTools\cargo\bin;C:\Windows\System32;C:\Windows" --env RUSTUP_HOME=C:\ArxcovoTools\rustup --env CARGO_HOME=D:\ArxcovoData\work\.cargo --env SystemRoot=C:\Windows --agent claude-code=<hash>
   & "C:\Program Files\Arxcovo\arxd.exe" service start
   ```

   If the `Arxcovo` account does not already have **Log on as a batch job**,
   `configure` grants it to that account only, because S4U needs that right.
   It records the grant in a private file, `owner-record.json`, next to the
   config (ADR 0012). It never takes ownership of a right that was already
   there. To change any setting later, rerun `configure`. If a configure was
   interrupted, the next `configure` or `uninstall` resolves it automatically
   and does not remove a right whose origin it cannot prove. The one exception
   follows a power failure or a Windows crash, and it is described under
   Uninstall. Do not edit
   `arxd.json` or `owner-record.json` by hand. Startup checks the config's
   owner and refuses unsafe config protection (exit code 4). The owner record
   is checked by owner operations; service startup does not read that record.

### Linux (historical dedicated-account recipe; superseded)

1. **(admin)** Create the account with no extra groups and a home outside
   `/home`, because the service hides `/home` from builds:

   ```sh
   sudo useradd --create-home --home-dir /var/lib/arxcovo-build --shell /bin/sh arxcovo
   ```

   The native account lookup accepts only UIDs of 1000 or more with a login
   shell (`service/native_unix.rs` `account`). A `--system` account or a
   `nologin` shell makes `service configure` refuse with `service-identity`.
   The password stays locked; never add a sudo rule. Then create the workspace
   as that user:
   `sudo -u arxcovo mkdir /var/lib/arxcovo-build/work`.
2. **(admin)** Install the tools for `arxcovo`, for example rustup into its home.
3. **(admin)** Install the binary and the service, then configure it:

   ```sh
   sudo install -o root -g root -m 0755 -D arxd /usr/local/libexec/arxcovo/arxd
   sudo /usr/local/libexec/arxcovo/arxd service install
   ```

   Then run `client-config new` as yourself, and
   `sudo …/arxd service configure … --client-account <your-login>` with the
   matching `--env PATH=…`, `CARGO_HOME`, `RUSTUP_HOME` and
   `HOME=/var/lib/arxcovo-build`. Finally run `sudo …/arxd service start`.
   Install writes the fixed unit and standard-rights drop-in. The owner parser
   accepts `--rights standard|admin`; Linux admin plans remove the drop-in,
   but no production executor exists for either mode. This guide's acceptance
   uses standard rights only. Do not enable lingering for the build account.
4. **(admin, optional) Cluster.** `arxd service cluster-config` writes the
   private cluster installation file. `service configure ... --cluster-config
   FILE --cluster-intent INTENT` adds the Linux-only `cluster` launch setting.
   `INTENT` is one of `create-founder`, `join`, `recover-founder` or
   `recover-joiner`. Both options are given together or not at all; without
   them `configure` writes no `cluster` setting, as before. macOS and Windows
   refuse both commands. On standard-rights Linux, run `arxd service start`
   after configuring the cluster setting. The supervised worker reads the
   private cluster files as `arxd-cluster`. Installed cluster activation
   is **unverified on real hardware**. See
   [ADR 0080](adr/0080-linux-installed-cluster-service-boundary.md) for the handoff
   and [Linux onboarding step 6d](host-onboarding.md#linux-step-6d) for the
   commands and recovery after a failed start.

### macOS (historical dedicated-account recipe; superseded)

1. **(admin)** Create a **standard** (not administrator) user named `arxcovo`
   in System Settings › Users & Groups, and create its workspace under its home.
2. **(admin)** Create `/Library/Application Support/Arxcovo` and its
   `libexec` folder with
   `sudo install -d -o root -g wheel -m 0755 "/Library/Application Support/Arxcovo/libexec"`.
   `Arxcovo` must stay `0755`, so that your user can reach the endpoint
   folder `Arxcovo/run`. Place the binary at
   `/Library/Application Support/Arxcovo/libexec/arxd`, owned by `root:wheel`
   with mode `0755`. Then run `sudo … service install`, run `client-config new`
   as yourself, and finish with `sudo … service configure …` and `sudo …
   service start`.
3. macOS supports **standard rights only**. `configure --rights admin` is
   refused, and the service refuses to execute with an admin config. Do not
   add `arxcovo` to `admin` or give it a sudoers rule: in standard mode a
   working `sudo -n true` makes every command be refused with
   `rights_mismatch`.
   Admin mode stays unavailable until a separately reviewed design can contain
   and clean up root processes started through `sudo`.
4. Planned macOS containment contract (not a working executor): only one
   command runs at a time. Before and after each
   command, every process whose real or effective user is `arxcovo` must be
   gone; after a command they are killed. A process left behind, or one that
   launchd, `cron` or `at` starts for that account later, blocks further
   commands until the service restarts. Do not use that account interactively
   or give it login items while the service is running.
5. **Endpoint (ADR 0015, implemented foundation).** The service creates
   `/Library/Application Support/Arxcovo/run` itself. Do not change stock
   folders such as `/private/var/run`. An earlier `/private/var/run/arxcovo` is
   ignored. You may remove it by hand: `sudo rm` a leftover socket, then
   `sudo rmdir` the folder. Rerun `client-config new`, because older client
   configs name the old path and are refused. After a crash or power loss,
   remove the stale `run/arxd.sock` by hand; it now survives a reboot.

## Start, stop and reboot (source contract; installed behavior unverified)

The following lifecycle plans describe Linux/macOS; Windows SCM details follow.

- `service install` registers the service but does not start it. It also does
  not start at boot until you run `service start` once.
- `service start` starts the service now and keeps it starting at every boot.
- `service stop` stops it now, and it stays stopped after a reboot until you
  run `service start` again.
- If `service start` fails part way, the service can be left stopped but set to
  start at the next boot. `service status` then shows `stopped` or `failed`.
  Run `service start` or `service stop` again to settle it.
- Running `service install` again is safe while the service is not running:
  - it changes no file;
  - it keeps your config, activity history and drop-in choice;
  - it leaves the service stopped and off at boot.

  If an earlier install was interrupted, running it again finishes the job.
  While the service is running, install refuses with `service-active` and
  changes nothing. Run `service stop` first, or `service uninstall` if stop
  reports `service-not-installed`.
- After an upgrade whose service files differ, install refuses with
  `service-foreign-registration`. Before replacing the installed binary, use
  that old binary to run `service uninstall`. Then use the new binary to run
  `service install`, then `service configure` again if you use admin rights on
  Linux, then `service start`. Your config and activity history are kept.
- On macOS, `owner_query::launchd` accepts absence only as the complete tuple
  in ADR 0014's launchd profile addendum: exit 113, empty stdout, and stderr
  of exactly two lines, `Bad request.` then `Could not find service
  "com.arxcovo.arxd" in domain for system`, each ending in a newline. It is
  pinned from hosted macOS CI evidence and rechecked by a native test on
  every hosted macOS run. A well-formed loaded job with a
  recognized state but a different plist path, program or arguments is
  `service-foreign-registration`; malformed, ambiguous or unrecognized output
  is `service-manager`. The loaded grammar and a root capture on a real Mac
  remain **unverified on real hardware**. On macOS, `stopped` covers both an
  unloaded job with the plist installed and a loaded job that launchd reports
  as `not running` or `waiting`; the exit reason is not read. For the loaded
  case, `service start` skips `bootstrap`, so run `service stop` and then
  `service start`. A `service-manager` failure after stop or uninstall has run
  `disable` or `bootout` can leave a partial stop; rerun once the cause is
  fixed.
- You do not create `/run/arxcovo` or `/private/var/run/arxcovo` yourself.
  systemd creates the Linux directory at each start, and the service creates
  macOS `.../Arxcovo/run`. If either directory has the wrong owner or mode,
  start is refused. Nothing repairs it for you.
- ADR 0015's macOS ancestor policy, runtime placement and new-directory
  ownership handling exist in source. Historical hosted observations do not
  establish an installed service. The launchd parser is implemented (see
  above); its installed behaviour still needs a real Mac.
- Windows implements the same boot intent: register/install leaves demand
  start; start selects automatic delayed start; stop waits for stopped before
  selecting demand start. A partial start can leave automatic intent, and a
  failed stop can leave the previous intent. Installed boot behavior remains
  **unverified on real hardware**.

## Historical dedicated-account M2 acceptance proposal (superseded)

1. Pin independently reviewed source and binary, target OS and time. Check
   readiness **before install**: at the baseline above, stop on every OS for
   missing dedicated execution. macOS lifecycle can now be exercised; its
   loaded-job grammar needs that first real run.
   Linux still needs ADR 0019/0020 Stage F evidence and Stage G production
   wiring, including open real-Runner PA6 and panic/release-profile gates.
   Preserve existing Stage F scope and no-retry restrictions. Windows and
   macOS need their own reviewed execution implementations. Do not extend
   diagnostics or enable development mode to get past a refusal.
2. Once ready, the owner uses the platform recipe above for the protected fixed
   binary/layout, dedicated **standard build account**, accessible tools and
   workspace, private client config and registered principal. The service is
   LocalSystem on Windows or root on Unix; it is not the build identity.
   Owner CLI grammar is identical on each OS (substitute private local values):

   ```text
   arxd service install
   arxd client-config new --principal claude-code --out CLIENT_FILE
   arxd service configure --build-account BUILD_ACCOUNT --client-account CLIENT_ACCOUNT --rights standard --workspace WORKSPACE --env PATH=TOOL_PATH --agent claude-code=HASH
   arxd service start
   arxd service status
   ```

   Run `client-config new` unelevated as the Claude Code client account; all
   service verbs require the owner context. Use the fixed absolute binary
   path from the OS recipe, never a PATH-selected binary. `configure` also
   accepts repeated `--env KEY=VALUE` and `--agent PRINCIPAL=HASH` pairs; supply
   the account's needed HOME/CARGO_HOME/RUSTUP_HOME/SystemRoot as appropriate.
   Output is `claude-code=HASH`; the hash registers the private file's token,
   not the token itself. Require status `running`. Do not publish raw output
   or loosen file protections to make the client connect.
3. Register the stdio bridge in unelevated Claude Code, substituting the fixed
   OS binary and private client file (quote paths with spaces):

   ```text
   claude mcp add --scope user arxcovo -- "ABSOLUTE_ARXD_BINARY" mcp-stdio --client-config "PRIVATE_CLIENT_FILE"
   ```

   The arxd entry accepts exactly `mcp-stdio --client-config FILE`. The Claude
   registration line is the guide's client invocation; the source pins verify
   arxd's bridge arguments and MCP schemas, not an installed Claude CLI version.
   Invoke these MCP tool envelopes in order; they are not shell commands:

   ```json
   {"name":"list_hosts","arguments":{}}
   ```

   Require `hosts[0]` OS, arch, logical CPUs, RAM and disk inventory, and
   `execution.available: true`. Stop on unavailable and retain only its fixed
   reason. Require genuine account-scoped cargo discovery, not a stale/empty
   cache. `discover_tools` accepts `{}` if discovery needs refreshing; then
   reread `list_hosts` and require a found cargo entry with observation time.

   ```json
   {"name":"run_command","arguments":{"tool":"cargo","args":["--version"]}}
   ```

   ```json
   {"name":"list_activity","arguments":{"limit":20}}
   ```

   Current schemas reject unknown fields. `list_hosts` and `discover_tools`
   take empty objects. Dedicated `run_command` requires exactly one of `tool`
   (fixed tool enum including cargo) or `executable`; optional `args` has at
   most 128 strings of at most 8192 characters, `cwd` at most 4096 characters,
   `timeout_s` 1–3600 (default 60), `output_bytes` 2–8192 (default 4096).
   Absolute executable length is at most 4096; runtime validation also applies.
   `list_activity` accepts `limit` 1–50 (default 20), positive `before_id` and
   boolean `include_reads` (default false). Use the last row's ID as `before_id`
   to page backwards when needed; activity visibility is caller-scoped.
4. Require cargo exit 0, `outcome: succeeded`, `rights: standard`,
   `cleanup_confirmed: true` and `metadata.identity_mode: dedicated_account`.
   Verify `metadata.identity_matches_pin: true` against real backend evidence:

   | OS | Required observation and boundary |
   | --- | --- |
   | Windows | `observed_identity.kind: windows_sid`, pinned build SID, Medium integrity (8192), non-elevated; `observation_point: post_switch`; `tree_boundary: windows_job` |
   | Linux | `observed_identity.kind: unix_uid`, pinned UID/GID; `observation_point: pre_exec`; `tree_boundary: linux_cgroup` |
   | macOS | `observed_identity.kind: unix_uid`, pinned UID/GID; `observation_point: pre_exec`; `tree_boundary: mac_uid_sweep`, once implemented |

   Compare sensitive identity values locally. Synthetic reports and development
   identity observations cannot satisfy these assertions. Require confirmed
   tree cleanup, not just the cargo process's exit.
5. Match the returned `activity_id` to the caller's succeeded `run_command`
   activity row and its dedicated identity-match/rights/cleanup metadata.
   Have the owner use the fixed binary's `service stop`, `service start` and
   `service status`; reconnect Claude Code freshly and read the same row with
   `list_activity`. Require the same activity ID and persisted terminal facts.
   Record start/stop/restart results per OS; one OS cannot cover another's
   service lifecycle. Boot-intent behavior also needs real per-OS evidence.
6. Retain only source/binary pin, OS, time, sanitized cargo version,
   identity-match/rights/boundary/cleanup booleans or fixed labels, activity ID
   correlation and restart-persistence result. Never record raw SID/UID/GID,
   owner login, private paths, credentials, environment or raw command output.
   A failure stays a failure. No acceptance was executed for this guide update;
   all installed/dedicated paths are **unverified on real hardware**.

Fresh Grok/Muse independent review is required before normal publication of
this correction. Existing cross-provider review, required checks and coordinator
merge authority remain unchanged. This recipe adds no product approval flow.

## Uninstall

**(admin)** Run `arxd service uninstall`. It works whether the service is
running, stopped or was never started. It turns off start at boot, stops the
service and confirms it stopped, then removes the unit or plist. If the manager reports an
unexpected error, a timeout, or a service with the same name that Arxcovo did
not install, uninstall stops and leaves the files in place. It deliberately leaves the config, activity state, workspace and any
deployment-specific service principal. A later `service install` keeps and reuses
them. Delete them yourself if you no longer want them.

On Windows, it also prints one line about the batch-logon right (ADR 0012):

- `batch-right-removed`: `configure` granted the right, and uninstall removed
  it. This happens even if you also added the right yourself after
  `configure`. If you want to keep it, add it again after uninstall.
- `batch-right-retained-unproven`: a `configure` was interrupted while
  granting, so Arxcovo cannot prove it added the right. It leaves the right in
  place. If you don't want it, remove it in `secpol.msc`.
- `batch-right-retained-not-arxcovo`: the right was already there before
  Arxcovo, so it stays.
- `batch-right-already-absent` or `batch-right-not-recorded`: there was
  nothing to remove.

If `arxd` itself crashes or is closed partway through, the next run handles
it as described above. A power failure, a Windows crash (blue screen), a hard
reset or reverting a VM or disk snapshot is different: Windows may lose
Arxcovo's last change to `owner-record.json` even after the command reported
success. Suppose that happens soon after an uninstall, or soon after a
`configure` that failed or was interrupted while granting the right again.
If you later grant **Log on as a batch job** to an account recorded by the
legacy build-account configuration, a future uninstall can remove your grant and print `batch-right-removed`. Restoring an older
`owner-record.json` from a backup has the same effect. If you see that token
and want to keep the right, grant it again in `secpol.msc`. No other right,
account or file is affected. This case is not tested on real hardware (ADR
0012, decision 6).

Only if every `configure` or `uninstall` keeps reporting
`service-owner-recovery-required` is the record damaged. In that case, delete
`C:\ProgramData\Arxcovo\config\owner-record.json` as an administrator. Arxcovo
then treats the right as not its own, and you remove it yourself if you don't
want it.
