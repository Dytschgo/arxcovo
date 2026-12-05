# Arxcovo v1 Owner Test Kit (Windows PC)

Hands-on test kit for evaluating Arxcovo v1 on the owner's Windows 11 Pro PC while Ratchet hill-climbing continues on `main`. Every command below is for the owner to run directly; agents do not install, start, or configure services on this PC.

- **Pinned build:** `df94760138d25082c0d8dbaa9b57936fe0c2b94c` (`origin/main`, 53/53 green; main CI run `47463252137`).
- **Owner-only checkout & scratch:** `D:\ArxcovoOwnerTest\` (never touched by Ratchet lanes — see [v1 feedback and pin policy](v1-feedback.md#test-install-pin-rule)).
- **Hardware honesty:** Live paths not yet exercised on real hardware are labelled **unverified on real hardware** (`AGENTS.md`, `docs/KICKOFF.md` § "Working style").
- **Privacy:** Replace every `<...>` placeholder locally. Never paste tokens, passwords, client JSON files, DPAPI ciphertext, raw SIDs, usernames, hostnames, or raw SQLite databases into issues, chat, or logs (`AGENTS.md`, `docs/service-install.md`).

---

## (a) Install on this Windows PC

Windows has **two distinct deployment routes** at pinned build `df94760138d25082c0d8dbaa9b57936fe0c2b94c`:

1. **Installed Windows service — owner profile (ADR 0086, G2):** runs `arxd service run` under SCM as `LocalSystem`, serves the loopback dashboard and MCP named pipe, and supervises an unelevated Medium-token `arxd owner-worker` in your logon session. At this pin, **production execution and VM dispatch through the installed service remain intentionally disarmed (fail-closed)** pending the G2 owner-present smoke (`docs/adr/0086-windows-service-dashboard-and-owner-worker.md` § "PR 4 (as built)" & § "PR 5 (as built)"). Inventory, activity, and dashboard sign-in/read views work; MCP `run_command` / `discover_tools` / VM tools return `owner_dispatch_unverified`, and dashboard terminal mint returns HTTP 503 `owner_dashboard_isolation_unverified`. Installed SCM behavior is **unverified on real hardware**.
2. **Unelevated foreground daemon — `current_user` (ADR 0029, M2/M5/M6):** runs `arxd.exe --config <file>` directly in your normal (non-elevated) Medium-integrity console. This is the route where live `current_user` command execution (`run_command`, `discover_tools`), interactive dashboard terminal commands, the foreground script vault (M5), and foreground VM profiles (`test_vms`) are active today (`docs/windows-execution-accounts.md`, `docs/m2-acceptance.md`).

### 1. Create the owner-only checkout and set D: scratch

**Privilege:** Unelevated PowerShell 7.  
**Sources:** `docs/dev-scratch.md`, `rust-toolchain.toml`, `.node-version`, `package.json`.

Required toolchains pinned in the repo: Rust `1.95.0` (`rust-toolchain.toml`), Node `24.18.0`, and npm `11.16.0` (`package.json`, `.node-version`). Check that C: has at least 20 GB free before building (`docs/dev-scratch.md`).

```powershell
$ErrorActionPreference = 'Stop'
$pin = 'df94760138d25082c0d8dbaa9b57936fe0c2b94c'
$root = 'D:\ArxcovoOwnerTest'

$env:TMP = "$root\tmp"
$env:TEMP = $env:TMP
$env:CARGO_TARGET_DIR = "$root\target"
$env:CARGO_HOME = "$root\cargo-home"
$env:npm_config_cache = "$root\npm-cache"
$env:PLAYWRIGHT_BROWSERS_PATH = "$root\playwright"

New-Item -ItemType Directory -Force -Path $root, $env:TMP, $env:CARGO_TARGET_DIR, $env:CARGO_HOME, $env:npm_config_cache | Out-Null

# Verify C: has at least 20 GB (20,000,000,000 bytes) free before large builds.
[pscustomobject]@{
    TMP = $env:TMP
    TEMP = $env:TEMP
    CARGO_TARGET_DIR = $env:CARGO_TARGET_DIR
    CFreeBytes = (Get-PSDrive C).Free
}

# Standalone clone (preferred so no .git state is shared with agent checkouts):
git clone https://github.com/Dytschgo/arxcovo.git "$root\src"
Set-Location -LiteralPath "$root\src"
git checkout $pin
git rev-parse HEAD
```

Alternative if cloning from an existing local repo (`<existing-repo>`) instead of GitHub:

```powershell
git -C '<existing-repo>' worktree add --detach 'D:\ArxcovoOwnerTest\src' df94760138d25082c0d8dbaa9b57936fe0c2b94c
```

Confirm `git rev-parse HEAD` prints `df94760138d25082c0d8dbaa9b57936fe0c2b94c`.

### 2. Build the release binaries and production dashboard UI

**Privilege:** Unelevated PowerShell 7 (same window with D: scratch variables set).  
**Sources:** `Cargo.toml`, `crates/arxd/Cargo.toml`, `crates/arx-guest/Cargo.toml`, `crates/arxd/src/bin/arx-vm-qualify/main.rs`, `package.json`, `ui/package.json`, `docs/g3-staging-run-sheet.md` § "Before the owner session".

The Cargo workspace contains three Windows binaries:
- `arxd.exe` — main daemon, service supervisor/owner CLI, MCP stdio bridge, and owner worker (`crates/arxd/src/main.rs`).
- `arx-vm-qualify.exe` — owner-local Windows VM qualification runner (`crates/arxd/src/bin/arx-vm-qualify/main.rs`).
- `arx-guest.exe` — Windows guest agent for Windows VMs (`crates/arx-guest/src/main.rs`; Linux Ubuntu guest images require a separate Linux x86_64 build of `arx-guest`).

```powershell
Set-Location -LiteralPath 'D:\ArxcovoOwnerTest\src'

# Build arxd.exe alone, or build all three Windows v1 binaries at once:
cargo build --release --locked -p arxd --bin arxd
cargo build --release --locked -p arxd --bin arx-vm-qualify
cargo build --release --locked -p arx-guest --bin arx-guest

# Build the production dashboard UI bundle (outputs D:\ArxcovoOwnerTest\src\ui\dist):
npm ci
npm run build
```

Outputs:
- `D:\ArxcovoOwnerTest\target\release\arxd.exe`
- `D:\ArxcovoOwnerTest\target\release\arx-vm-qualify.exe`
- `D:\ArxcovoOwnerTest\target\release\arx-guest.exe`
- `D:\ArxcovoOwnerTest\src\ui\dist\`

> **Electron note:** `desktop/` can be started with `npm start -w desktop`, but the desktop shell currently answers every `/api/*` request with HTTP 503 `unavailable` until host connection is designed (`docs/dashboard-api.md` § "Desktop", `docs/m6-acceptance.md` § "What it does not prove"). Use a browser against the served loopback URL for live testing.

### 3. Install, configure, and start the Windows service (ADR 0086 owner profile)

All installed-service steps are **unverified on real hardware** (`docs/service-install.md` § "Windows service dashboard and owner-session profile (ADR 0086)", `docs/g2-acceptance.md`). Steps marked **[Admin / UAC]** must be run by the owner in an **elevated** PowerShell opened under the **same owner login** (so the elevated token's `TokenUser` SID matches `--owner-sid` — `docs/adr/0086-windows-service-dashboard-and-owner-worker.md` § "PR 2 config shape (as built)" & § "PR 6 (as built)", `crates/arxd/src/service/owner_cli.rs:528-543`).

#### Step 3.1 — Stage `arxd.exe`, stage `ui\dist`, and register the service **[Admin / UAC]**
**Sources:** `docs/service-install.md` § "Windows" step 4 & § "Windows service dashboard and owner-session profile (ADR 0086)" step 1, `crates/arxd/src/service/owner_install_windows.rs`.

Use a fresh `C:\Program Files\Arxcovo` directory. **Copy, do not move**, `arxd.exe` so it inherits the protected ACL.

```powershell
$ErrorActionPreference = 'Stop'
$install = 'C:\Program Files\Arxcovo'
$stage = Join-Path $install 'dashboard.staging'
$published = Join-Path $install 'dashboard'
$srcBin = 'D:\ArxcovoOwnerTest\target\release\arxd.exe'
$dist = 'D:\ArxcovoOwnerTest\src\ui\dist'

if (Test-Path -LiteralPath $install) { throw 'C:\Program Files\Arxcovo already exists; inspect before continuing' }
New-Item -ItemType Directory -Path $install -ErrorAction Stop | Out-Null
icacls.exe $install /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX'
if ($LASTEXITCODE) { throw 'Install directory ACL failed' }

Copy-Item -LiteralPath $srcBin -Destination (Join-Path $install 'arxd.exe') -ErrorAction Stop

New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
icacls.exe $stage /inheritancelevel:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
if ($LASTEXITCODE) { throw 'Dashboard staging ACL failed' }
Copy-Item -Path "$dist\*" -Destination $stage -Recurse -ErrorAction Stop
icacls.exe "$stage\*" /reset /T
if ($LASTEXITCODE) { throw 'Dashboard descendant ACL failed' }
icacls.exe $stage /setowner '*S-1-5-32-544' /T
if ($LASTEXITCODE) { throw 'Dashboard staging ownership failed' }
Rename-Item -LiteralPath $stage -NewName 'dashboard' -ErrorAction Stop

& "$install\arxd.exe" service install
if ($LASTEXITCODE) { throw 'Service install failed' }
```

`service install` verifies the binary and dashboard tree, creates the protected `C:\ProgramData\Arxcovo\{config,state,state\dashboard}` hierarchy owned by `SYSTEM`, and registers the SCM service `arxd` in demand-start mode without starting it (`crates/arxd/src/service/owner_install_windows.rs`, `docs/service-install.md` § "Start, stop and reboot").

#### Step 3.2 — Read your owner SID, create workspace, and generate MCP client config **[Unelevated]**
**Sources:** `docs/service-install.md` § "Windows" step 5 & § "Windows service dashboard and owner-session profile (ADR 0086)" step 2, `crates/arxd/src/client_config.rs`, `crates/arxd/src/service/owner_cli.rs:179-183`.

Run this in a **normal (non-elevated)** PowerShell under your owner login. Running `client-config new` elevated is refused with `arxd: client-config-elevated` (exit 4).

```powershell
# 1. Read your local owner SID (keep private; do not commit or paste into issues):
whoami.exe /user

# 2. Create an ordinary workspace directory on D: (no junctions/symlinks, outside ProgramData/Program Files):
New-Item -ItemType Directory -Force -Path 'D:\ArxcovoData\work' | Out-Null

# 3. Generate the private MCP client file (prints "claude-code=<64-hex-sha256>"; the hash is safe to pass to configure, the file is secret):
& 'C:\Program Files\Arxcovo\arxd.exe' client-config new --principal claude-code --out "$env:USERPROFILE\.arxcovo\client.json"
```

#### Step 3.3 — Configure the owner profile, set dashboard password, and start the service **[Admin / UAC]**
**Sources:** `docs/service-install.md` § "Windows service dashboard and owner-session profile (ADR 0086)" step 2, `crates/arxd/src/service/owner_cli.rs:516-568`, `crates/arxd/src/service/owner_windows/dashboard.rs`.

Run in an **elevated** PowerShell as the **same owner login**, substituting `<OWNER_SID>`, `<SHA256_HASH>`, and `<TOOL_PATH>` (for example `C:\Users\<your-login>\.cargo\bin;C:\Windows\System32;C:\Windows` or your Rust toolchain `bin` folder):

```powershell
$arxd = 'C:\Program Files\Arxcovo\arxd.exe'

& $arxd service configure `
  --owner-sid '<OWNER_SID>' `
  --client-account '<OWNER_SID>' `
  --rights standard `
  --workspace 'D:\ArxcovoData\work' `
  --env "PATH=<TOOL_PATH>" `
  --agent "claude-code=<SHA256_HASH>" `
  --dashboard-listen 127.0.0.1:47613

# Set the service dashboard owner password while stopped (hidden prompt, entered twice):
& $arxd service dashboard-password

# Start the service (switches SCM to delayed automatic start):
& $arxd service start
```

Optional flag: `--owner-vm-config <ABSOLUTE_DRIVE_PATH>` points the owner worker at a foreground `test_vms` JSON config (`docs/adr/0086-windows-service-dashboard-and-owner-worker.md` § "PR 5 (as built)"). The service validates its path syntax and never opens it; only the Medium-integrity owner worker opens it.

> **Using the foreground `current_user` route (ADR 0029) instead of or alongside the service:** To test live `run_command`, interactive dashboard terminal, or the foreground script vault while installed-service dispatch is still disarmed, run `tools/acceptance/m2/prepare-owner.ps1` from an **unelevated** PowerShell (`docs/m2-acceptance.md` § "Prepare and connect") or start `& 'D:\ArxcovoOwnerTest\target\release\arxd.exe' --config <private-daemon.json>` directly (`docs/windows-execution-accounts.md`). Set the foreground dashboard password while stopped with `& 'D:\ArxcovoOwnerTest\target\release\arxd.exe' dashboard-password --state-dir <STATE_DIR>` (`docs/dashboard-api.md` § "Authentication: local owner password"). Do **not** use the installed service's `client.json` (`expected_server_identity: "S-1-5-18"`) for a foreground daemon — foreground client configs pin the owner's own SID (`docs/windows-execution-accounts.md`, `crates/arxd/src/client_config.rs:48-49`).

### 4. Where data lives, disk caps, and reserves

**Sources:** `crates/arxd/src/service/layout.rs:78-89, 164-172`, `docs/dev-host-setup.md` § "Owner update 2026-11-23" & § "Native qualification runbook", `docs/dev-scratch.md`, `docs/adr/0084-owner-gate-decisions-2026-11-29.md` § "Decision", `docs/adr/0086-windows-service-dashboard-and-owner-worker.md`.

| Location | Purpose | Custody / notes |
| --- | --- | --- |
| `D:\ArxcovoOwnerTest\src`, `\target`, `\tmp` | Owner-only pinned source checkout, release build output, and scratch | Never touched by Ratchet agents (`docs/v1-feedback.md`) |
| `C:\Program Files\Arxcovo\arxd.exe` | Fixed installed Windows service binary | Protected ACL (`SYSTEM`/`Administrators` Full, `Users` RX) |
| `C:\Program Files\Arxcovo\dashboard\` | Fixed installed dashboard UI asset snapshot | Per-object integrity checked at install/start (`ADR 0086`) |
| `C:\ProgramData\Arxcovo\config\arxd.json` | Protected service configuration (`arxd-service/1`) | `SYSTEM`-owned protected DACL; do not edit by hand |
| `C:\ProgramData\Arxcovo\state\activity.sqlite3` | Service durable activity database (plus `activity.lock`) | `SYSTEM`-owned protected DACL |
| `C:\ProgramData\Arxcovo\state\dashboard\` | `dashboard-owner.phc` (Argon2id hash) & `dashboard-owner.lock` | `SYSTEM`/`Administrators` only; Medium access denied |
| `\\.\pipe\arxcovo-arxd` | Installed service local MCP named pipe | LocalSystem server identity (`S-1-5-18`) |
| `%USERPROFILE%\.arxcovo\client.json` | Private MCP client credential file | Created unelevated; owner-private; never commit or share |
| `D:\ArxcovoData\` | Workspaces (`work\`), portable QEMU (`qemu\11.1.3\`), VM stores, backups, qualification evidence | Owner data root on D:; frozen `qualify\` and `qualify-static\` folders stay untouched unless running M4/G3 |

**Disk caps and host reserves:**
- **M4 TEST aggregate disk cap:** **200 GiB** across templates, clones, snapshots, and temp files (`docs/dev-host-setup.md` § "Native qualification runbook" step 2).
- **G3 static/Docker volume cap:** **270 GiB** approved for fresh G3 qualification volumes (`docs/adr/0084-owner-gate-decisions-2026-11-29.md` § "Decision" item 3).
- **Free-space floors:** Keep at least **50 GiB free on D:** and at least **20 GB free on C:** before large builds (`docs/dev-host-setup.md` step 2, `docs/dev-scratch.md`).
- **Owner CPU/RAM reserve:** **16 GiB RAM** and **half of logical CPUs** reserved for the owner (initial M4 trial envelope: at most 1 running VM, <= 8 GiB RAM, <= 4 vCPUs; G3 native qualifiers default to 23 GiB free RAM or 16 GiB with a pinned waiver — `docs/dev-host-setup.md` step 2, `docs/g3-staging-run-sheet.md` § "Native TEST and Docker RAM floor").

### 5. Connect an MCP client (`client-config new`, `mcp-stdio`)

**Privilege:** Unelevated.  
**Sources:** `crates/arxd/src/main.rs:61-66, 155-159`, `crates/arxd/src/service/owner_cli.rs:179-183`, `docs/service-install.md` § "Manual M2 acceptance" step 3, `docs/m2-acceptance.md` § "Client configuration".

The stdio bridge entry point verified in `crates/arxd/src/main.rs:61-66` is exact:

```powershell
& 'C:\Program Files\Arxcovo\arxd.exe' mcp-stdio --client-config "$env:USERPROFILE\.arxcovo\client.json"
```

To register with Claude Code (unelevated shell; replace `<your-login>` with your Windows profile folder name):

```powershell
claude mcp add --scope user arxcovo -- "C:\Program Files\Arxcovo\arxd.exe" mcp-stdio --client-config "C:\Users\<your-login>\.arxcovo\client.json"
```

> **Verification note:** `arxd mcp-stdio --client-config FILE` and all MCP tool schemas are verified from `crates/arxd/src/main.rs` and `crates/arxd/src/mcp.rs`; the `claude mcp add` CLI syntax comes from `docs/service-install.md` § "Manual M2 acceptance" step 3 and is not verified against a specific installed Claude CLI version.

For the **foreground `current_user` daemon**, use `tools/acceptance/m2/prepare-owner.ps1` and launch Claude Code with `--strict-mcp-config --mcp-config <session>\claude-work\.mcp.json` (`docs/m2-acceptance.md` § "Prepare and connect"), or point `arxd.exe mcp-stdio --client-config <foreground-client.json>` at the foreground client file pinned to your own SID.

### 6. Open the dashboard

**Privilege:** Normal browser session (no elevation).  
**Sources:** `docs/adr/0086-windows-service-dashboard-and-owner-worker.md` § "Dashboard state and credential custody", `docs/dashboard-api.md` § "Authentication: local owner password".

- **Installed Windows service (ADR 0086):** open the **exact literal loopback address** passed to `--dashboard-listen`, for example:
  `http://127.0.0.1:47613/`
  Do **not** use `http://localhost:47613/` — the installed service rejects `localhost` on `Host`/`Origin` checks (`docs/adr/0086-windows-service-dashboard-and-owner-worker.md` § "Dashboard state and credential custody"). Sign in with username `owner` and the password set via `service dashboard-password`.
- **Foreground daemon (ADR 0061):** open `http://localhost:<port>/` (uses the browser localhost exception for the `Secure` `__Host-arx_session` cookie — `docs/dashboard-api.md` § "Authentication: local owner password"). Sign in with username `owner` and the password set via `arxd dashboard-password --state-dir <STATE_DIR>`.

### 7. Check status

**Sources:** `crates/arxd/src/service/owner_cli.rs:172, 574-579`, `crates/arxd/src/service/owner_scm.rs:42-51`, `crates/arxd/src/service/owner_windows.rs:340-341, 738`, `docs/service-install.md` § "PR 7 owner-present checks" item 2, `docs/g2-acceptance.md`.

- **Elevated status via `arxd` [Admin / UAC]:**
  ```powershell
  & 'C:\Program Files\Arxcovo\arxd.exe' service status
  ```
  Prints one fixed token: `not-installed`, `stopped`, `starting`, `running`, `stopping`, or `failed`. (On Windows, all `arxd service <verb>` commands require elevation and return `arxd: service-owner-required`, exit 4, if run unelevated.)
- **Unelevated status via Windows tools [Unelevated]:**
  ```powershell
  sc.exe queryex arxd
  sc.exe qc arxd
  Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort 47613 -State Listen
  ```
- **Live MCP check [Unelevated]:** invoke `list_hosts` with `{}` over MCP and inspect `execution.available` and `execution.reason`.

### 8. Uninstall cleanly (and what uninstall keeps)

**Privilege:** **[Admin / UAC]**.  
**Sources:** `crates/arxd/src/service/owner_cli.rs:173, 580-587`, `docs/service-install.md` § "Uninstall".

```powershell
& 'C:\Program Files\Arxcovo\arxd.exe' service uninstall
```

Works whether the service is running, stopped, or never started: disables boot start, stops the service, confirms it stopped, deregisters SCM, and prints one batch-right provenance line (`batch-right-not-recorded` or `batch-right-already-absent` under the ADR 0086 owner profile, which grants no batch right).

**What `service uninstall` intentionally keeps** (`docs/service-install.md` § "Uninstall"):
- `C:\ProgramData\Arxcovo\config\arxd.json` (plus `owner.lock` / `owner-record.json` if present)
- `C:\ProgramData\Arxcovo\state\` (`activity.sqlite3` and `dashboard\dashboard-owner.phc`)
- `C:\Program Files\Arxcovo\arxd.exe` and `C:\Program Files\Arxcovo\dashboard\`
- `%USERPROFILE%\.arxcovo\client.json`
- `D:\ArxcovoData\` and `D:\ArxcovoOwnerTest\`

A later `service install` reuses the retained config and activity history. To switch profiles or reset completely, uninstall first, then delete the retained `C:\ProgramData\Arxcovo\`, `C:\Program Files\Arxcovo\`, and `%USERPROFILE%\.arxcovo\client.json` by hand (**never** delete `D:\ArxcovoData\` blindly if you want to keep portable QEMU or frozen M4/G3 artifacts).

### 9. What NOT to touch

**Sources:** `AGENTS.md`, `docs/KICKOFF.md` § "Development environment rules", `docs/dev-host-setup.md`, `docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/g2-acceptance.md`, `docs/g3-staging-run-sheet.md`.

- **`D:\Code\LabManager`** — old Lab Manager source, installed app, and state (read-only reference at most; never modify or stop).
- **Hyper-V VM `agent-windows-test`** and any other existing VMs or host Hyper-V / hypervisor settings (additive changes only).
- **Windows ICS / `SharedAccess`** and host network routing outside a controlled qualification run.
- **Frozen M4 and static staging artifacts:** `D:\Temp\arx-m4-stage\*`, `D:\ArxcovoData\qualify\bin\*`, `D:\ArxcovoData\qualify\stage\*`, and `D:\ArxcovoData\qualify-static\bin\*` (leave intact unless intentionally running the deferred M4/G3 runbooks).
- **Ratchet agent scratch folders** under `D:\Temp\arx-*`.

---

## (b) Owner Test Checklist

Every v1 acceptance journey from `docs/KICKOFF.md` and `docs/adr/0058-v1-scope-static-vms-and-cloudflare.md`, including the technical safety fences you should observe refusing.

**Safety fences that must refuse (no approval pop-ups anywhere — `AGENTS.md`, `docs/KICKOFF.md`):**
- No product approval flows: disallowed actions return an immediate typed error.
- Agents cannot delete static VMs or backups: no delete MCP tool exists for them, and `vm_snapshot_delete` refuses static VMs (`docs/adr/0058-v1-scope-static-vms-and-cloudflare.md`, `docs/adr/0086-windows-service-dashboard-and-owner-worker.md` § "PR 5 (as built)").
- Public publishing defaults OFF (`allow_agent_public_sites: false`) and refuses `publish_site` with `public_sites_disabled` (`crates/arxd/src/mcp/vm.rs:167`).
- Elevated tokens are refused by `current_user` and `client-config new`; `LocalSystem` never executes owner commands or VMs (`docs/adr/0029-owner-selectable-windows-execution-account.md`, `docs/adr/0086-windows-service-dashboard-and-owner-worker.md`).

### M1 — Setup, workspace & CI gates
*Sources: `docs/KICKOFF.md` § "Scope of THIS run: v1, in order" item 1, `tools/ci/`, `AGENTS.md`.*

| # | What to try | Exact command / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M1.1 | Verify pinned commit | `git -C D:\ArxcovoOwnerTest\src rev-parse HEAD` | Prints `df94760138d25082c0d8dbaa9b57936fe0c2b94c` (main CI run `47463252137` green). | `[ ] Pass  [ ] Fail` |
| M1.2 | Run CI policy/tooling unit tests | `python -I -B -m unittest discover -s tools/ci` (from `D:\ArxcovoOwnerTest\src`) | Exits 0 (223 tests, 3 Unix-only skips on Windows). | `[ ] Pass  [ ] Fail` |
| M1.3 | Verify UI build & unit checks | `npm run lint` and `npm test` (from `D:\ArxcovoOwnerTest\src` with D: `npm_config_cache`) | Both exit 0; no demo/stand-in data leaks into `ui\dist`. | `[ ] Pass  [ ] Fail` |

### M2 — Single host (inventory, `current_user` command, durable activity & service fences)
*Sources: `docs/KICKOFF.md` § "Scope of THIS run: v1, in order" item 2, `docs/m2-acceptance.md`, `docs/windows-execution-accounts.md`, `docs/g2-acceptance.md`, `docs/adr/0029-owner-selectable-windows-execution-account.md`, `docs/adr/0086-windows-service-dashboard-and-owner-worker.md`.*

| # | What to try | Exact command / MCP call / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M2.1 | Installed service status & disarmed dispatch fence (**unverified on real hardware**) | Admin: `& 'C:\Program Files\Arxcovo\arxd.exe' service status`; Unelevated MCP: `list_hosts` (`{}`) and `run_command` (`{"tool":"cargo","args":["--version"],"timeout_s":2}`) | Status prints `running`. `list_hosts` returns Windows inventory with `execution.mode: current_user`, `available: false`, `reason: owner_dispatch_unverified`. `run_command` refuses with `owner_dispatch_unverified` (no SYSTEM fallback, no approval dialog). | `[ ] Pass  [ ] Fail` |
| M2.2 | Foreground `current_user` host inventory | Start unelevated foreground daemon (`docs/m2-acceptance.md` § "Prepare and connect"); MCP: `list_hosts` with `{}` | Returns 1 Windows host with hardware inventory and `execution.available: true`, `mode: current_user`, `integrity: medium`, `elevated: false`, `dedicated: false`. | `[ ] Pass  [ ] Fail` |
| M2.3 | Foreground `current_user` build command | MCP: `run_command` with `{"tool":"cargo","args":["--version"],"timeout_s":10,"output_bytes":4096}` | Returns `cargo 1.95.0 ...`, `exit_code: 0`, `stop_reason: exited`, `execution_mode: current_user`, `cleanup_confirmed: true`. | `[ ] Pass  [ ] Fail` |
| M2.4 | Activity feed & restart persistence | MCP: `list_activity` (`{"limit":20}`), then `list_activity` (`{"activity_id":<ID>}`); stop daemon (Ctrl+C) and verify with `acceptance-stdio.py --verify <ID> --database <state>\activity.sqlite3` | Row shows `outcome: succeeded`, `identity_mode: current_user`, `integrity_rid: 8192`, `tree_boundary: windows_job`, `identity_matches_pin: true`, `cleanup_confirmed: true`; verifier prints `PASS durable M2 row <ID>`. | `[ ] Pass  [ ] Fail` |
| M2.5 | Elevation & privilege safety fences | Elevated: `& 'C:\Program Files\Arxcovo\arxd.exe' client-config new --principal test --out D:\ArxcovoOwnerTest\tmp\bad.json`; Unelevated: `& 'C:\Program Files\Arxcovo\arxd.exe' service status` | First refuses with `arxd: client-config-elevated` (exit 4); second refuses with `arxd: service-owner-required` (exit 4). | `[ ] Pass  [ ] Fail` |

### M3 — Multiple hosts (cluster join, mTLS, Raft, cross-host build)
*Sources: `docs/KICKOFF.md` item 3, `docs/host-onboarding.md` § "What works today and what does not", `crates/arxd/src/service/owner_cli.rs:591-593`, `crates/arxd/src/service/cluster_install.rs:86-96`.*

| # | What to try | Exact command / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M3.1 | Windows fails closed on Linux-only cluster config | Run `arxd.exe service cluster-config` with valid-shaped flags on Windows (`crates/arxd/src/service/owner_cli.rs:370-375, 591-593`) | Refuses with `arxd: cluster-config-unsupported` (exit 7); missing/invalid flags print `arxd: usage` (exit 2). | `[ ] Pass  [ ] Fail` |
| M3.2 | Expired / reused join-code & enrollment fence tests | `cargo test --locked -p arxd --lib cluster::enrollment::` (with D: `CARGO_TARGET_DIR`) | Deterministic cluster enrollment tests pass, proving expired/reused join codes and mismatched codecs are rejected. | `[ ] Pass  [ ] Fail` |
| M3.3 | Multi-host Linux cluster onboarding (homelab, **unverified on real hardware**) | Follow `docs/host-onboarding.md` § "Pre-onboarding read-only checklist" on the Linux host (cluster runtime is Linux-only; real multi-host hardware is deferred/unverified). | Pre-onboarding read-only checks match expected UID/GID, directory modes, and systemd >= 254 requirements. | `[ ] Pass  [ ] Fail  [ ] Deferred` |

### M4 — Windows host + QEMU/WHPX test VMs
*Sources: `docs/KICKOFF.md` item 4, `docs/dev-host-setup.md` § "Owner update 2026-11-23" & § "Native qualification runbook", `docs/m4-acceptance.md`, `docs/adr/0079-defer-m4-owner-host-acceptance.md`.*

| # | What to try | Exact command / MCP call / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M4.1 | Read-only host QEMU/WHPX prerequisite check | `& 'D:\ArxcovoData\qemu\11.1.3\qemu-system-x86_64.exe' --version` and `-accel help`; `(Get-FileHash -Algorithm SHA256 -LiteralPath 'D:\ArxcovoData\qemu\11.1.3\RECEIPT.txt').Hash.ToLowerInvariant()` | Reports QEMU `11.1.3`, lists `whpx`, and receipt SHA-256 matches `e0e33d3fb433c467f5f530bcb8cc8ce41bb8c3b10133bd54718915b7357b852e` (`docs/dev-host-setup.md`). | `[ ] Pass  [ ] Fail` |
| M4.2 | Unqualified VM admission fence | Against a foreground `test_vms` profile without a qualified dossier, call MCP `vm_catalog` (`{}`) and `vm_create` | Fails closed: `admission_closed` / `qualification_missing` (`docs/m4-acceptance.md` § "Current refusal behavior"). Never boots an unqualified VM. | `[ ] Pass  [ ] Fail` |
| M4.3 | Deterministic M4 custody & ledger tests | `cargo test --locked -p arxd --test m4_acceptance` (non-ignored checks; launches no QEMU) | Exits 0; verifies schema/custody/lease guards. | `[ ] Pass  [ ] Fail` |
| M4.4 | Full live Windows 11 + Ubuntu test VM journey (**accepted as deferred**, **unverified on real hardware**) | Only after completing Steps 3–5 qualification in an idle window (~5 h): `cargo test --locked -p arxd --test m4_acceptance -j 4 -- owner::owner_host_m4 --exact --ignored --nocapture` (`docs/m4-acceptance.md`) | Builds/selects both goldens, runs scripts, breaks Ubuntu marker (exit 7), restores snapshot, and confirms lease expiry cleanup. | `[ ] Pass  [ ] Fail  [ ] Deferred` |

### M5 — Script vault & templates over MCP
*Sources: `docs/KICKOFF.md` item 5, `docs/m5-acceptance.md`, `docs/adr/0057-script-vault.md`, `crates/arxd/src/vault/mcp.rs`.*

| # | What to try | Exact command / MCP call / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M5.1 | Read declared template tool inventory | Foreground local MCP: `template_tools` with `{}` | Returns Ubuntu recipe declared tools (`["arx-guest"]`) and Windows `recipe_unavailable` (`crates/arxd/src/vault/mcp.rs:186-192`). | `[ ] Pass  [ ] Fail` |
| M5.2 | Add, list, and audit an immutable draft script | MCP: `vault_add_version` (`{"os":"ubuntu","name":"owner-smoke","script":"exit 0","request_id":"<32-hex>"}`), then `vault_list` (`{}`), then `list_activity` (`{"source":"vault"}`) | Returns `ok: true` with `version_id` and `script_id`; draft appears in `vault_list` and vault audit feed (no delete tool exists in MCP — `ADR 0057`). | `[ ] Pass  [ ] Fail` |
| M5.3 | Safety fence: untested draft cannot activate | MCP: `vault_activate` (`{"version_id":"<version_id>","request_id":"<fresh-32-hex>"}`) | Refused with `pass_required` (`docs/m5-acceptance.md`). | `[ ] Pass  [ ] Fail` |
| M5.4 | Safety fence: throwaway-VM test requires M4 qualification | MCP: `vault_test_version` (`{"version_id":"<version_id>","request_id":"<fresh-32-hex>"}`); also run `cargo test --locked -p arxd --test m5_acceptance` | Live call without M4 qualification refuses with `vm_admission_closed` (or `unavailable` without tester); deterministic `m5_acceptance` suite exits 0. Full live broken-script (`exit 7`) throwaway-VM test (`owner::m5::owner_host_m5 --exact --ignored`) is **unverified on real hardware**. | `[ ] Pass  [ ] Fail  [ ] Deferred` |

### M6 — Dashboard
*Sources: `docs/KICKOFF.md` item 6, `docs/m6-acceptance.md`, `docs/dashboard-api.md`, `docs/g2-acceptance.md`.*

| # | What to try | Exact command / browser action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M6.1 | Login, wrong-password rejection & production bundle | Open `http://127.0.0.1:47613/` (service) or `http://localhost:<port>/` (foreground); try wrong password once, then sign in as `owner` | No "Demo data" banner. Wrong password returns 401; valid password returns 200 and sets `__Host-arx_session` (`HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`). | `[ ] Pass  [ ] Fail` |
| M6.2 | Host Origin enforcement (installed service) | Open `http://localhost:47613/` against the installed service | Refused by literal-address `Host`/`Origin` check (`ADR 0086` § "Dashboard state and credential custody"). | `[ ] Pass  [ ] Fail` |
| M6.3 | Hosts, VMs, and Activity views | Navigate to Hosts, VMs, and Activity in the signed-in dashboard | Hosts shows this Windows host with `x86_64` arch badge, CPU/RAM/disk, and tools; VMs shows catalog VMs (or empty list when no VM state); Activity paginates newest-first. | `[ ] Pass  [ ] Fail` |
| M6.4 | Terminal and Console behavior | Open Host Terminal and (if a VM exists) VM Console | **Foreground (with `execution` + tools):** Terminal runs an allowed tool (e.g. `cargo --version`) and shows bounded output/exit. **Installed service:** Terminal returns HTTP 503 `owner_dashboard_isolation_unverified`. **Both:** Console returns HTTP 503 `unavailable` (native capture unwired). | `[ ] Pass  [ ] Fail` |
| M6.5 | Sign-out & session revocation | Click Sign out, then refresh or open `/api/v1/session` | `DELETE /api/v1/session` returns 204; subsequent `GET /api/v1/session` returns 401 and UI returns to Sign in. | `[ ] Pass  [ ] Fail` |
| M6.6 | Automated live-backend Playwright suite (optional) | From `D:\ArxcovoOwnerTest\src` (with D: scratch): `npx playwright install --only-shell chromium` (once), then `npx playwright test --config ui/tests/live/playwright.live.config.ts` (`docs/m6-acceptance.md` § "Run it") | All 8 live-backend Playwright tests pass and write masked screenshots to `test-results\m6-live-screenshots\`. | `[ ] Pass  [ ] Fail` |

### Static VMs (ADR 0058 & ADR 0064)
*Sources: `docs/adr/0058-v1-scope-static-vms-and-cloudflare.md`, `docs/adr/0064-v1-scope-docker-static-vm.md`, `docs/static-vm-acceptance.md`, `docs/adr/0086-windows-service-dashboard-and-owner-worker.md` § "PR 5 (as built)", `crates/arxd/src/mcp/vm.rs:669-701`.*

| # | What to try | Exact command / MCP call / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| SV.1 | Safety fence: agents cannot delete static VMs or backups | Inspect MCP `list_tools` on a VM profile; attempt `vm_snapshot_delete` targeting a static VM ID (or unknown names `static_vm_delete` / `compose_backup_delete`) | No `static_vm_delete`, `vm_delete`, or `compose_backup_delete` tool exists. Unknown delete names are rejected before dispatch; `vm_snapshot_delete` refuses anything except a TEST restore point. Backup retirement is owner-CLI only (`arxd backup-retire`, `crates/arxd/src/main.rs:5-7`). | `[ ] Pass  [ ] Fail` |
| SV.2 | Unqualified static Compose admission fence | Call `vm_catalog` (`{}`) without a qualified Docker/static dossier | `capability.static_compose` reports `network_fence_unverified` (or `admission_closed`), and static Compose recipes are withdrawn (`docs/static-vm-acceptance.md` § "Native adapter status"). | `[ ] Pass  [ ] Fail` |
| SV.3 | Deterministic static VM & Compose acceptance tests | `cargo test --locked -p arxd --test static_vm_acceptance` (non-ignored checks) | Exits 0; verifies static VM no-delete fence, backup custody, and offline restore verification logic. | `[ ] Pass  [ ] Fail` |
| SV.4 | Live static Ubuntu VM, Calm Life Compose deploy & offline backup restore (**accepted as deferred**, **unverified on real hardware**) | Only after M4 + Docker qualification & G3 staging: follow `docs/static-vm-acceptance.md` (`static_vm_create`, `vm_start`, `compose_deploy`, `compose_backup`, `arxd.exe backup-verify-restore --plan <restore-plan.json>`) | Static VM survives lifetime sweep, serves private HTTPS markers, `backup-verify-restore` exits 0 with `{"version":1,"code":"verified",...}`, and agent delete attempts are refused. | `[ ] Pass  [ ] Fail  [ ] Deferred` |

### Cloudflare Tunnel publishing (OFF by default — ADR 0058)
*Sources: `docs/adr/0058-v1-scope-static-vms-and-cloudflare.md`, `docs/static-vm-acceptance.md` § "Optional public tunnel journey", `scripts/seal-cloudflare-credentials.ps1`, `crates/arxd/src/mcp/vm.rs:167`.*

| # | What to try | Exact command / MCP call / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| CF.1 | Safety fence: publishing stays OFF by default | With `allow_agent_public_sites` omitted or `false`, call MCP `publish_status` (`{"vm_id":"<id>"}`) and `publish_site` (`{"vm_id":"<id>","request_id":"<32-hex>"}`) | `publish_site` refuses with `public_sites_disabled` (or `admission_closed` if unqualified); publication ledger stays empty; no approval dialog. | `[ ] Pass  [ ] Fail` |
| CF.2 | Synthetic DPAPI credential-sealing self-test (no real Cloudflare secrets) | `pwsh -NoProfile -File D:\ArxcovoOwnerTest\src\scripts\test-seal-cloudflare-credentials.ps1` (`docs/static-vm-acceptance.md` § "Optional public tunnel journey") | Passes using synthetic values; confirms secrets are never taken as CLI args/env vars, active transcripts are refused, and daemon config is never edited to enable publishing. | `[ ] Pass  [ ] Fail` |
| CF.3 | Explicit opt-in publish & reversible unpublish (**accepted as deferred**, **unverified on real hardware**) | Owner-only, after SV.4 passes: seal real credentials with `scripts\seal-cloudflare-credentials.ps1`, set `allow_agent_public_sites: true` in a separate public profile, and run `owner::owner_host_public_tunnel --exact --ignored` (`docs/static-vm-acceptance.md`) | `publish_site` exposes the enrolled route, restart requires explicit republish, and `unpublish_site` stops local ingress and removes owned DNS records. | `[ ] Pass  [ ] Fail  [ ] Deferred` |

---

## (c) Deferred or Unverified on Real Hardware

Taken from `docs/PROGRESS.md`, `docs/ROADMAP.md`, and the ADRs listed below. No entry here counts as a hardware pass.

| Area | Status & source | What you will see instead |
| --- | --- | --- |
| **M4 live Steps 3–5 & full TEST qualification (`owner_host_m4`)** | Accepted as deferred (owner 2026-11-28), **unverified on real hardware** (`docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/m4-acceptance.md`, `docs/PROGRESS.md`). Steps 1–2 passed on 2026-11-28 with manual workarounds; Steps 3–5 not run. | `vm_catalog` / VM launch calls return `admission_closed` with `qualification_missing` (or `daemon_qualification_evidence_unavailable` / `windows_boot_evidence_unavailable`). |
| **M5 live throwaway-VM script testing (`owner_host_m5`)** | Deferred by dependence on M4 qualification, **unverified on real hardware** (`docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/m5-acceptance.md`). | `vault_add_version`, `vault_list`, `vault_get`, and `template_tools` work, while `vault_test_version` refuses with `vm_admission_closed` (or `unavailable`) and `vault_activate` refuses untested drafts with `pass_required`. |
| **Live static VM, Docker Compose hosting, Calm Life deploy & backup/restore (G3)** | Accepted as deferred (owner 2026-11-28), **unverified on real hardware** (`docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/adr/0084-owner-gate-decisions-2026-11-29.md`, `docs/static-vm-acceptance.md`, `docs/g3-staging-run-sheet.md`). | `vm_catalog` reports `capability.static_compose` as `network_fence_unverified` (or `admission_closed` / `ModeUnqualified` / `HostPortUnheld`); static VM build/start/deploy stay closed until M4 + Docker dossiers and host-port policy are qualified. |
| **Live Cloudflare Tunnel publishing (`owner_host_public_tunnel`)** | Accepted as deferred (owner 2026-11-28), **unverified on real hardware** (`docs/adr/0058-v1-scope-static-vms-and-cloudflare.md`, `docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/static-vm-acceptance.md`). | `publish_site` refuses with `public_sites_disabled` by default; explicit publishing stays closed until a qualified static VM, sealed DPAPI credentials, and enrolled `cloudflared` connector exist. |
| **Installed Windows service owner-worker dispatch & logged-off behavior (G2 PR 7)** | Owner-present G2 smoke pending; installed SCM, session-0→interactive launch, UAC/Entra token observations, and all logged-off paths are **unverified on real hardware** (`docs/adr/0086-windows-service-dashboard-and-owner-worker.md`, `docs/g2-acceptance.md`, `docs/PROGRESS.md`). | Service serves inventory, activity, and dashboard read views; MCP `run_command`/`discover_tools`/VM calls return `owner_dispatch_unverified` (or `owner_session_absent` while logged off), and dashboard terminal mint returns HTTP 503 `owner_dashboard_isolation_unverified`. |
| **Static VMs surviving Windows owner logoff (ADR 0086 Option B)** | Deferred to post-v1 (`docs/adr/0086-windows-service-dashboard-and-owner-worker.md` § "Owner decision on static VMs at logoff", `docs/ROADMAP.md` § "Known issues / later release"). | Static VMs run inside the owner worker's kill-on-close Job and stop on Windows sign-out; the next owner logon's startup sweep recovers state. |
| **Windows dedicated-account (`Arxcovo`) execution** | Production S4U/shim/Job executor absent, **unverified on real hardware** (`docs/service-install.md`, `docs/windows-execution-accounts.md`, `docs/adr/0029-owner-selectable-windows-execution-account.md`). | Selecting `"mode":"dedicated_account"` reports `dedicated_account_setup_required` (foreground) or `available: false` / `MechanismUnavailable` (service) with no fallback to `current_user`. |
| **Dashboard VM Console, deployed HTTPS (`dashboard.tls`), and Electron live host connection** | Console screendump capture unwired; deployed HTTPS **unverified on real hardware**; Electron host picker post-v1 (`docs/m6-acceptance.md`, `docs/dashboard-api.md` § "Desktop"). | `POST /api/v1/vms/{id}/console` returns HTTP 503 `unavailable` with no frame; Electron shell answers every `/api/*` call with HTTP 503 `unavailable`. |
| **Linux owner-account service execution & Linux homelab L2 onboarding** | Staged on the Linux homelab host at 0 secret cards; Linux owner-execution backend not yet built; live systemd activation **unverified on real hardware** (`docs/adr/0091-linux-owner-account-service-profile.md`, `docs/adr/0088-homelab-agent-sudo-via-secret-cards.md`, `docs/PROGRESS.md`). | `service configure --owner-account <user>` and lifecycle verbs work in source, while command execution fails closed with `owner_session_absent` (`execution.available: false`). |
| **macOS `launchd` service & Mac mini onboarding** | Absence tuple pinned from hosted CI, loaded-job grammar synthetic, no macOS UID-sweep executor, no cluster support; **unverified on real hardware** (`docs/host-onboarding.md`, `docs/service-install.md`). | `service status` fails closed with `arxd: service-manager` if real `launchctl` loaded output differs from the synthetic grammar; execution reports `available: false`; `service cluster-config` returns `arxd: cluster-config-unsupported`. |
| **Cluster cross-host build & physical multi-host hardware (M3)** | Linux-only in source and container-tested only (C14 and two C13 signatures quarantined on CI); physical multi-host hardware **unverified on real hardware** (`docs/host-onboarding.md`, `docs/adr/0048-linux-cluster-build-executor.md`, `docs/adr/0049-target-authorized-build.md`, `docs/ROADMAP.md`). | Windows and macOS refuse `service cluster-config` (`arxd: cluster-config-unsupported`, exit 7) and `service configure --cluster-config` (`arxd: service-config`, exit 3); targeted cross-host `run_command` exists only on Linux cluster nodes. |
| **Homelab observer packet & Windows ARM64 observer DLL** | Pending re-pin (#556/#563/#595) and live deployment; **unverified on real hardware** (`docs/PROGRESS.md`, `docs/ROADMAP.md`). | Off-host G3 receiver capture stays offline until the re-pinned observer packet is reviewed and deployed. |

---

## (d) Bug Reporting and Re-Pinning

Found a bug, mismatch, or unexpected refusal during testing? Use the bug report template, triage rules, and pin policy in **[docs/v1-feedback.md](v1-feedback.md)**.
