# Arxcovo v1 Owner Test Kit (Windows PC)

Hands-on test kit for evaluating Arxcovo v1 on the owner's Windows 11 Pro PC while Ratchet hill-climbing continues on `main`. Every command below is for the owner to run directly; agents do not install, start, or configure services on this PC.

- **Pinned build:** `df94760138d25082c0d8dbaa9b57936fe0c2b94c` (`origin/main`; main CI run `47463252137` succeeded on the pinned main commit, with all 12 listed jobs passing).
- **Owner-only checkout & scratch:** `D:\ArxcovoOwnerTest\` (never touched by Ratchet lanes — see [v1 feedback and pin policy](v1-feedback.md#test-install-pin-rule)).
- **Hardware honesty:** The foreground localhost M2 `current_user` path and foreground localhost M6 dashboard have prior owner-host acceptance evidence (`docs/PROGRESS.md` lines 1588, 1675, 1720). Every installed-service, owner-worker, VM, qualification, tunnel, Linux, macOS, and multi-host result below is expected from source and **unverified on real hardware** (`AGENTS.md`, `docs/KICKOFF.md` § "Working style").
- **Privacy:** Replace every `<...>` placeholder locally. Never paste tokens, passwords, client JSON files, DPAPI ciphertext, raw SIDs, usernames, hostnames, private IPs, or raw SQLite databases into issues, chat, or logs (`AGENTS.md`, `docs/service-install.md`).

---

## (a) Install on this Windows PC

Windows has **two distinct deployment routes** at pinned build `df94760138d25082c0d8dbaa9b57936fe0c2b94c`:

1. **Installed Windows service — owner profile (ADR 0086, G2):** runs `arxd service run` under SCM as `LocalSystem`, serves the loopback dashboard and MCP named pipe, and supervises an unelevated Medium-token `arxd owner-worker` in your active logon session. At this pin, **production execution and VM dispatch through the installed service remain intentionally disarmed (fail-closed)** pending the G2 owner-present smoke (`docs/adr/0086-windows-service-dashboard-and-owner-worker.md` § "PR 4 (as built)" & § "PR 5 (as built)"). Inventory, activity, and dashboard sign-in/read views are expected from source. Once a verified owner worker is Ready in your active Medium session, MCP `run_command`, `discover_tools`, and (when `--owner-vm-config` is enrolled) valid VM tool calls refuse with `owner_dispatch_unverified`, and dashboard terminal minting returns HTTP 503 `owner_dashboard_isolation_unverified` (`crates/arxd/src/service/owner_worker/dispatch.rs:40-63`, `docs/g2-acceptance.md:223-268`). If the worker is absent or refused, the service returns that typed reason (such as `owner_session_absent`). Installed SCM and service dashboard behavior are **unverified on real hardware**.
2. **Unelevated foreground daemon — `current_user` (ADR 0029, M2/M5/M6):** runs `arxd.exe --config <file>` directly in your normal (non-elevated) Medium-integrity console. This is the route where live `current_user` command execution (`run_command`, `discover_tools`), interactive dashboard terminal commands, the foreground script vault (M5), and foreground VM profiles (`test_vms`) are active today (`docs/windows-execution-accounts.md`, `docs/m2-acceptance.md`).

### 1. Create the owner-only checkout and set D: scratch

**Privilege:** Unelevated PowerShell 7.

**Sources:** `docs/dev-scratch.md`, `rust-toolchain.toml`, `.node-version`, `package.json`.

Required toolchains pinned in the repo: Rust `1.95.0` (`rust-toolchain.toml`), Node `24.18.0`, and npm `11.16.0` (`package.json`, `.node-version`). Halt before large builds if C: has fewer than 20,000,000,000 free bytes (`docs/dev-scratch.md`). Check each native exit code before proceeding.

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

$cFree = (Get-PSDrive C).Free
[pscustomobject]@{
    TMP = $env:TMP
    TEMP = $env:TEMP
    CARGO_TARGET_DIR = $env:CARGO_TARGET_DIR
    CFreeBytes = $cFree
}
if ($cFree -lt 20000000000) {
    throw 'C: has fewer than 20 GB free; pause large builds per docs/dev-scratch.md'
}

# Standalone clone (preferred so no .git state is shared with agent checkouts):
git clone https://github.com/Dytschgo/arxcovo.git "$root\src"
if ($LASTEXITCODE -ne 0) { throw 'git clone failed' }

git -C "$root\src" checkout --detach $pin
if ($LASTEXITCODE -ne 0) { throw 'git checkout failed' }

$head = (git -C "$root\src" rev-parse HEAD)
if ($LASTEXITCODE -ne 0 -or $head -cne $pin) { throw "Unexpected checkout HEAD: $head" }
Set-Location -LiteralPath "$root\src"
```

Alternative if creating a detached worktree from an existing local repo (`<existing-repo>`) instead of cloning from GitHub:

```powershell
$ErrorActionPreference = 'Stop'
$pin = 'df94760138d25082c0d8dbaa9b57936fe0c2b94c'
$root = 'D:\ArxcovoOwnerTest'

git -C '<existing-repo>' worktree add --detach "$root\src" $pin
if ($LASTEXITCODE -ne 0) { throw 'git worktree add failed' }

$head = (git -C "$root\src" rev-parse HEAD)
if ($LASTEXITCODE -ne 0 -or $head -cne $pin) { throw "Unexpected checkout HEAD: $head" }
Set-Location -LiteralPath "$root\src"
```

### 2. Build the release binaries and production dashboard UI

**Privilege:** Unelevated PowerShell 7 (same window with D: scratch variables set and C: free-space check passed).

**Sources:** `Cargo.toml`, `crates/arxd/Cargo.toml`, `crates/arx-guest/Cargo.toml`, `crates/arxd/src/bin/arx-vm-qualify/main.rs`, `package.json`, `ui/package.json`, `docs/g3-staging-run-sheet.md` § "Before the owner session".

The Cargo workspace contains three Windows binaries:
- `arxd.exe` — main daemon, service supervisor/owner CLI, MCP stdio bridge, and owner worker (`crates/arxd/src/main.rs`).
- `arx-vm-qualify.exe` — owner-local Windows VM qualification runner (`crates/arxd/src/bin/arx-vm-qualify/main.rs`).
- `arx-guest.exe` — Windows guest agent for Windows VMs (`crates/arx-guest/src/main.rs`; Linux Ubuntu guest images require a separate Linux x86_64 build of `arx-guest`).

```powershell
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath 'D:\ArxcovoOwnerTest\src'
if ((Get-PSDrive C).Free -lt 20000000000) {
    throw 'C: has fewer than 20 GB free; pause large builds per docs/dev-scratch.md'
}

cargo build --release --locked -p arxd --bin arxd
if ($LASTEXITCODE -ne 0) { throw 'cargo build arxd failed' }

cargo build --release --locked -p arxd --bin arx-vm-qualify
if ($LASTEXITCODE -ne 0) { throw 'cargo build arx-vm-qualify failed' }

cargo build --release --locked -p arx-guest --bin arx-guest
if ($LASTEXITCODE -ne 0) { throw 'cargo build arx-guest failed' }

npm ci
if ($LASTEXITCODE -ne 0) { throw 'npm ci failed' }

npm run build
if ($LASTEXITCODE -ne 0) { throw 'npm run build failed' }
```

Record the SHA-256 of the built binary and every ordinary file under `ui\dist` locally so Step 3.1 can verify exact bytes before elevated staging:

```powershell
$ErrorActionPreference = 'Stop'
$srcBin = 'D:\ArxcovoOwnerTest\target\release\arxd.exe'
$dist = 'D:\ArxcovoOwnerTest\src\ui\dist'

$binHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $srcBin).Hash.ToLowerInvariant()
$uiManifest = @{}
$queue = [Collections.Generic.Queue[string]]::new()
$queue.Enqueue($dist)
$entries = 0
while ($queue.Count) {
    $p = $queue.Dequeue()
    $item = Get-Item -LiteralPath $p -Force -ErrorAction Stop
    if (++$entries -gt 512 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Refused unexpected or reparse UI path: $p"
    }
    if ($item.PSIsContainer) {
        foreach ($child in Get-ChildItem -LiteralPath $p -Force) { $queue.Enqueue($child.FullName) }
    } else {
        if ($item.Length -gt 8MB) { throw "UI file exceeds 8 MiB bound: $p" }
        $rel = [IO.Path]::GetRelativePath($dist, $p).Replace('\', '/')
        $uiManifest[$rel] = (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLowerInvariant()
    }
}
if ($uiManifest.Count -eq 0 -or $uiManifest.Count -gt 256) { throw 'Unexpected UI file count' }
$uiManifest | ConvertTo-Json | Set-Content -LiteralPath 'D:\ArxcovoOwnerTest\tmp\ui-manifest.json' -Encoding utf8NoBOM
[pscustomobject]@{ ArxdSha256 = $binHash; UiFiles = $uiManifest.Count }
```

Outputs:
- `D:\ArxcovoOwnerTest\target\release\arxd.exe`
- `D:\ArxcovoOwnerTest\target\release\arx-vm-qualify.exe`
- `D:\ArxcovoOwnerTest\target\release\arx-guest.exe`
- `D:\ArxcovoOwnerTest\src\ui\dist\` and `D:\ArxcovoOwnerTest\tmp\ui-manifest.json`

> **Electron note:** `desktop/` can be started with `npm start -w desktop`, but the desktop shell currently answers every `/api/*` request with HTTP 503 `unavailable` until host connection is designed (`docs/dashboard-api.md` § "Desktop", `docs/m6-acceptance.md` § "What it does not prove"). Use a browser against the served loopback URL for live testing.

### 3. Install, configure, and start the Windows service (ADR 0086 owner profile)

All installed-service steps are **unverified on real hardware** (`docs/service-install.md` § "Windows service dashboard and owner-session profile (ADR 0086)", `docs/g2-acceptance.md`). Steps marked **[Admin / UAC]** must be run by the owner in an **elevated** PowerShell opened under the **same owner login** (so the elevated token's `TokenUser` SID matches `--owner-sid` — `docs/adr/0086-windows-service-dashboard-and-owner-worker.md` § "PR 2 config shape (as built)" & § "PR 6 (as built)", `crates/arxd/src/service/owner_cli.rs:528-543`).

#### Step 3.1 — Clean-state preflight, verified staging, and service registration **[Admin / UAC]**

**Sources:** `docs/service-install.md` § "Windows" step 4 & § "Windows service dashboard and owner-session profile (ADR 0086)" step 1, `tools/acceptance/g2/owner-batch.ps1:220-252, 398-422`, `crates/arxd/src/service/owner_install_windows.rs`.

Before staging, confirm SCM has no `arxd` registration, both `C:\Program Files\Arxcovo` and `C:\ProgramData\Arxcovo` are absent, and the selected loopback port (`127.0.0.1:47613`) is free. If any check fails, stop and inspect the existing state. Verify the release binary and every file in `ui-manifest.json` (rejecting unexpected files, reparse points, hard links > 1, and non-ordinary files) instead of doing an unchecked recursive copy. **Copy, do not move**, files so they inherit the protected destination ACLs. Substitute `<ARXD_SHA256>` with the digest printed in Step 2.

```powershell
$ErrorActionPreference = 'Stop'
$install = 'C:\Program Files\Arxcovo'
$dataRoot = 'C:\ProgramData\Arxcovo'
$stage = Join-Path $install 'dashboard.staging'
$srcBin = 'D:\ArxcovoOwnerTest\target\release\arxd.exe'
$dist = 'D:\ArxcovoOwnerTest\src\ui\dist'
$expectedBinSha = '<ARXD_SHA256>'
$manifest = Get-Content -LiteralPath 'D:\ArxcovoOwnerTest\tmp\ui-manifest.json' -Raw | ConvertFrom-Json -AsHashtable

# 1. Clean-state preflight (stop and inspect if anything exists):
if (Get-Service -Name 'arxd' -ErrorAction SilentlyContinue) { throw 'SCM service arxd already exists' }
if ((Test-Path -LiteralPath $install) -or (Test-Path -LiteralPath $dataRoot)) {
    throw 'Existing Arxcovo Program Files or ProgramData root found; stop and inspect'
}
if (Get-NetTCPConnection -LocalAddress '127.0.0.1' -LocalPort 47613 -State Listen -ErrorAction SilentlyContinue) {
    throw 'Loopback port 127.0.0.1:47613 is already in use'
}

# 2. Verify release binary before copying:
$binItem = Get-Item -LiteralPath $srcBin -Force -ErrorAction Stop
if ($binItem.PSIsContainer -or ($binItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Release binary is not an ordinary file'
}
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $srcBin).Hash.ToLowerInvariant() -cne $expectedBinSha) {
    throw 'Release binary SHA-256 mismatch'
}

New-Item -ItemType Directory -Path $install -ErrorAction Stop | Out-Null
icacls.exe $install /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX'
if ($LASTEXITCODE -ne 0) { throw 'Install directory ACL failed' }
icacls.exe $install /setowner '*S-1-5-32-544'
if ($LASTEXITCODE -ne 0) { throw 'Install directory ownership failed' }

$destBin = Join-Path $install 'arxd.exe'
Copy-Item -LiteralPath $srcBin -Destination $destBin -ErrorAction Stop
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $destBin).Hash.ToLowerInvariant() -cne $expectedBinSha) {
    throw 'Copied binary SHA-256 mismatch'
}

# 3. Copy only verified manifest entries into dashboard.staging (no unchecked recursive copy):
New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
icacls.exe $stage /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
if ($LASTEXITCODE -ne 0) { throw 'Dashboard staging ACL failed' }

foreach ($rel in $manifest.Keys) {
    if ($rel -match '(^|/)\.\.?(/|$)|^[A-Za-z]:|^/') { throw "Unsafe manifest path: $rel" }
    $inPath = Join-Path $dist ($rel.Replace('/', '\'))
    $inItem = Get-Item -LiteralPath $inPath -Force -ErrorAction Stop
    if ($inItem.PSIsContainer -or ($inItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $inItem.Length -gt 8MB) {
        throw "Refused UI input: $rel"
    }
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $inPath).Hash.ToLowerInvariant() -cne $manifest[$rel]) {
        throw "UI input SHA-256 mismatch: $rel"
    }
    $outPath = Join-Path $stage ($rel.Replace('/', '\'))
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($outPath))
    Copy-Item -LiteralPath $inPath -Destination $outPath -ErrorAction Stop
    $links = @(& fsutil.exe hardlink list $outPath)
    if ($LASTEXITCODE -ne 0 -or $links.Count -ne 1) { throw "Staged UI hardlink check failed: $rel" }
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $outPath).Hash.ToLowerInvariant() -cne $manifest[$rel]) {
        throw "Staged UI SHA-256 mismatch: $rel"
    }
}
icacls.exe "$stage\*" /reset /T
if ($LASTEXITCODE -ne 0) { throw 'Dashboard descendant ACL reset failed' }
icacls.exe $stage /setowner '*S-1-5-32-544' /T
if ($LASTEXITCODE -ne 0) { throw 'Dashboard staging ownership failed' }
Rename-Item -LiteralPath $stage -NewName 'dashboard' -ErrorAction Stop

& $destBin service install
if ($LASTEXITCODE -ne 0) { throw "arxd service install failed (exit $LASTEXITCODE)" }
```

`service install` pins the binary directory, verifies each object in `dashboard`, creates the protected `C:\ProgramData\Arxcovo\{config,state,state\dashboard}` hierarchy owned by `SYSTEM`, and registers the SCM service `arxd` in demand-start mode without starting it (`crates/arxd/src/service/owner_install_windows.rs`, `docs/service-install.md` § "Start, stop and reboot").

#### Step 3.2 — Read your owner SID, create workspace, and generate MCP client config **[Unelevated]**

**Sources:** `docs/service-install.md` § "Windows" step 5 & § "Windows service dashboard and owner-session profile (ADR 0086)" step 2, `crates/arxd/src/client_config.rs`, `crates/arxd/src/service/owner_cli.rs:179-183`.

Run this in a **normal (non-elevated)** PowerShell under your owner login. Running `client-config new` elevated is refused with `arxd: client-config-elevated` (exit 4).

```powershell
$ErrorActionPreference = 'Stop'

# 1. Read your local owner SID (keep private; do not commit or paste into issues):
whoami.exe /user
if ($LASTEXITCODE -ne 0) { throw 'whoami failed' }

# 2. Create an ordinary workspace directory on D: (no junctions/symlinks, outside ProgramData/Program Files):
New-Item -ItemType Directory -Force -Path 'D:\ArxcovoData\work' | Out-Null

# 3. Generate the private MCP client file (prints "claude-code=<64-hex-sha256>"; the hash is safe to pass to configure, the file is secret):
$clientOut = Join-Path $env:USERPROFILE '.arxcovo\client.json'
$registration = & 'C:\Program Files\Arxcovo\arxd.exe' client-config new --principal claude-code --out $clientOut
if ($LASTEXITCODE -ne 0) { throw "client-config new failed (exit $LASTEXITCODE)" }
$registration
```

#### Step 3.3 — Configure the owner profile, set dashboard password, and start the service **[Admin / UAC]**

**Sources:** `docs/service-install.md` § "Windows service dashboard and owner-session profile (ADR 0086)" step 2, `crates/arxd/src/service/owner_cli.rs:516-568`, `crates/arxd/src/service/owner_windows/dashboard.rs`.

Run in an **elevated** PowerShell as the **same owner login**, substituting `<OWNER_SID>`, `<SHA256_HASH>`, and `<TOOL_PATH>` (for example `(Join-Path $env:USERPROFILE '.cargo\bin') + ';C:\Windows\System32;C:\Windows'`). Run `service configure`, `service dashboard-password`, and `service start` in order and proceed only when each previous command exits 0:

```powershell
$ErrorActionPreference = 'Stop'
$arxd = 'C:\Program Files\Arxcovo\arxd.exe'

& $arxd service configure `
  --owner-sid '<OWNER_SID>' `
  --client-account '<OWNER_SID>' `
  --rights standard `
  --workspace 'D:\ArxcovoData\work' `
  --env "PATH=<TOOL_PATH>" `
  --agent "claude-code=<SHA256_HASH>" `
  --dashboard-listen 127.0.0.1:47613
if ($LASTEXITCODE -ne 0) { throw "service configure failed (exit $LASTEXITCODE)" }

# Set the service dashboard owner password while stopped (hidden prompt, entered twice):
& $arxd service dashboard-password
if ($LASTEXITCODE -ne 0) { throw "service dashboard-password failed (exit $LASTEXITCODE)" }

# Start the service (switches SCM to delayed automatic start):
& $arxd service start
if ($LASTEXITCODE -ne 0) { throw "service start failed (exit $LASTEXITCODE)" }
```

Optional flag: `--owner-vm-config <ABSOLUTE_DRIVE_PATH>` points the owner worker at a reviewed foreground `test_vms` JSON config (`docs/adr/0086-windows-service-dashboard-and-owner-worker.md` § "PR 5 (as built)"). The service validates its path syntax and never opens it; only the Medium-integrity owner worker opens it. Without `--owner-vm-config`, VM tools are absent on the installed service.

#### Foreground `current_user` route (ADR 0029 — active execution, M2/M5/M6)

**Privilege:** Unelevated PowerShell 7 (with D: scratch variables set).

**Sources:** `docs/m2-acceptance.md` § "Prepare and connect", `tools/acceptance/m2/prepare-owner.ps1:4-19, 292-326`, `tools/acceptance/m2/acceptance-stdio.py:229-242`, `docs/dashboard-api.md` § "Authentication: local owner password", `docs/windows-execution-accounts.md`.

To test live `current_user` `run_command`, interactive dashboard terminal, or the foreground script vault while installed-service dispatch is disarmed, prepare a private session with `prepare-owner.ps1` using all four mandatory parameters (`-ArxExe`, `-ArxRelay`, `-ArxSession`, `-ArxDist`):

```powershell
$ErrorActionPreference = 'Stop'
$session = 'D:\ArxcovoOwnerTest\session-m2'
& 'D:\ArxcovoOwnerTest\src\tools\acceptance\m2\prepare-owner.ps1' `
  -ArxExe 'D:\ArxcovoOwnerTest\target\release\arxd.exe' `
  -ArxRelay 'D:\ArxcovoOwnerTest\src\tools\acceptance\m2\acceptance-stdio.py' `
  -ArxSession $session `
  -ArxDist 'D:\ArxcovoOwnerTest\src\ui\dist'
```

`prepare-owner.ps1` creates an owner-SID-pinned `private\client.json`, `claude-work\.mcp.json`, and two daemon configs (`tools/acceptance/m2/prepare-owner.ps1:300-329`):
- `private\m2-daemon.json` — MCP-only (`current_user` execution, no dashboard listener). Start with `& 'D:\ArxcovoOwnerTest\target\release\arxd.exe' --config (Join-Path $session 'private\m2-daemon.json')`.
- `private\m6-daemon.json` — adds the foreground dashboard on `127.0.0.1:47623` serving `ui\dist`. Before starting `m6-daemon.json`, provision its password while stopped, start it, run local tool discovery so the terminal offers `cargo`, and open `http://localhost:47623/`:

```powershell
$ErrorActionPreference = 'Stop'
$arxdFg = 'D:\ArxcovoOwnerTest\target\release\arxd.exe'
$session = 'D:\ArxcovoOwnerTest\session-m2'

# 1. Provision the foreground dashboard password while the foreground daemon is stopped:
& $arxdFg dashboard-password --state-dir (Join-Path $session 'state')
if ($LASTEXITCODE -ne 0) { throw "dashboard-password failed (exit $LASTEXITCODE)" }

# 2. Start the foreground dashboard daemon in this console (keep running):
& $arxdFg --config (Join-Path $session 'private\m6-daemon.json')
```

In a second unelevated console, run local discovery before testing the dashboard terminal (`docs/m2-acceptance.md:128-135`):

```powershell
$ErrorActionPreference = 'Stop'
$session = 'D:\ArxcovoOwnerTest\session-m2'
python -I -B 'D:\ArxcovoOwnerTest\src\tools\acceptance\m2\acceptance-stdio.py' `
  --discover `
  --arxd 'D:\ArxcovoOwnerTest\target\release\arxd.exe' `
  --client-config (Join-Path $session 'private\client.json')
if ($LASTEXITCODE -ne 0) { throw "Local discovery failed (exit $LASTEXITCODE)" }
```

> Do **not** use the installed service's `client.json` (`expected_server_identity: "S-1-5-18"`) for a foreground daemon — foreground client configs pin the owner's own SID (`docs/windows-execution-accounts.md`, `crates/arxd/src/client_config.rs:48-49`).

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
| `$env:USERPROFILE\.arxcovo\client.json` | Private MCP client credential file | Created unelevated; owner-private; never commit or share |
| `D:\ArxcovoData\` | Workspaces (`work\`), portable QEMU (`qemu\11.1.3\`), VM stores, backups, qualification evidence | Owner data root on D:; frozen `qualify\` and `qualify-static\` folders stay untouched unless running M4/G3 |

**Disk caps and host reserves:**
- **M4 TEST aggregate disk cap:** **200 GiB** across templates, clones, snapshots, and temp files (`docs/dev-host-setup.md` § "Native qualification runbook" step 2).
- **G3 static/Docker volume cap:** **270 GiB** approved for fresh G3 qualification volumes (`docs/adr/0084-owner-gate-decisions-2026-11-29.md` § "Decision" item 3).
- **Free-space floors:** Keep at least **50 GiB free on D:** and at least **20 GB free on C:** before large builds (`docs/dev-host-setup.md` step 2, `docs/dev-scratch.md`).
- **Owner CPU/RAM reserve:** **16 GiB RAM** and **half of logical CPUs** reserved for the owner (initial M4 trial envelope: at most 1 running VM, <= 8 GiB RAM, <= 4 vCPUs; G3 native qualifiers default to 23 GiB free RAM or 16 GiB with a pinned waiver — `docs/dev-host-setup.md` step 2, `docs/g3-staging-run-sheet.md` § "Native TEST and Docker RAM floor").

### 5. Connect an MCP client (`client-config new`, `mcp-stdio`)

**Privilege:** Unelevated.

**Sources:** `crates/arxd/src/main.rs:61-66, 155-159`, `crates/arxd/src/service/owner_cli.rs:179-183`, `docs/service-install.md` § "Manual M2 acceptance" step 3, `docs/m2-acceptance.md` § "Prepare and connect".

The stdio bridge entry point verified in `crates/arxd/src/main.rs:61-66` is exact:

```powershell
$clientPath = Join-Path $env:USERPROFILE '.arxcovo\client.json'
& 'C:\Program Files\Arxcovo\arxd.exe' mcp-stdio --client-config $clientPath
```

To register the installed service with Claude Code (unelevated PowerShell; uses `$env:USERPROFILE` rather than assuming a hardcoded profile parent):

```powershell
$clientPath = Join-Path $env:USERPROFILE '.arxcovo\client.json'
claude mcp add --scope user arxcovo -- "C:\Program Files\Arxcovo\arxd.exe" mcp-stdio --client-config $clientPath
```

> **Verification note:** `arxd mcp-stdio --client-config FILE` and all MCP tool schemas are verified from `crates/arxd/src/main.rs` and `crates/arxd/src/mcp.rs`; the `claude mcp add` CLI syntax comes from `docs/service-install.md` § "Manual M2 acceptance" step 3 and is not verified against this PC's installed Claude CLI build.

For the **foreground `current_user` daemon**, use `prepare-owner.ps1` (above) and launch Claude Code with `--strict-mcp-config --mcp-config (Join-Path $session 'claude-work\.mcp.json') --tools '' --permission-mode default --no-chrome` (`docs/m2-acceptance.md` § "Prepare and connect"), or point `arxd.exe mcp-stdio --client-config (Join-Path $session 'private\client.json')` at the foreground client file pinned to your own SID.

### 6. Attribute the listener and open the dashboard

**Privilege:** Normal browser session (no elevation).

**Sources:** `docs/g2-acceptance.md:199-203, 248-253`, `docs/service-install.md` § "PR 7 owner-present checks" item 2, `docs/adr/0086-windows-service-dashboard-and-owner-worker.md` § "Dashboard state and credential custody", `docs/dashboard-api.md` § "Authentication: local owner password".

**Before entering your password on the installed service**, confirm that the running `arxd` SCM process owns the exact configured literal listener (do not enter credentials until the PIDs match):

```powershell
$ErrorActionPreference = 'Stop'
sc.exe queryex arxd
if ($LASTEXITCODE -ne 0) { throw 'sc.exe queryex failed' }
Get-NetTCPConnection -LocalAddress '127.0.0.1' -LocalPort 47613 -State Listen | Select-Object LocalAddress, LocalPort, State, OwningProcess
```

Verify the `PID` shown by `sc.exe queryex arxd` (`STATE: RUNNING`) equals `OwningProcess` from `Get-NetTCPConnection`.

- **Installed Windows service (ADR 0086, expected from source, unverified on real hardware):** open the **exact literal loopback address** passed to `--dashboard-listen`, for example `http://127.0.0.1:47613/`. Do **not** use `http://localhost:47613/` — the installed service checks `Host` and `Origin` against the literal bound IP and rejects `localhost`. Sign in as username `owner` with the password set via `service dashboard-password`.
- **Foreground `m6-daemon.json` (ADR 0061, prior localhost acceptance evidence):** open `http://localhost:47623/` (uses the browser localhost exception for the `Secure` `__Host-arx_session` cookie). Sign in as username `owner` with the password set via `arxd dashboard-password --state-dir (Join-Path $session 'state')`.

### 7. Check status

**Sources:** `crates/arxd/src/service/owner_cli.rs:172, 574-579`, `crates/arxd/src/service/owner_scm.rs:42-51`, `crates/arxd/src/service/owner_windows.rs:340-341, 738`, `docs/service-install.md` § "PR 7 owner-present checks" item 2, `docs/g2-acceptance.md`.

- **Elevated status via `arxd` [Admin / UAC]:**

  ```powershell
  & 'C:\Program Files\Arxcovo\arxd.exe' service status
  ```

  Prints one fixed token: `not-installed`, `stopped`, `starting`, `running`, `stopping`, or `failed`. On Windows, the six owner lifecycle/configuration verbs (`service install`, `configure`, `start`, `stop`, `status`, `uninstall`) and `service dashboard-password` require elevation and return `arxd: service-owner-required` (exit 4) if run unelevated. (`service run` is the SCM entry point, and `service cluster-config` returns `arxd: cluster-config-unsupported` on Windows before elevation.)

- **Unelevated status via Windows tools [Unelevated]:**

  ```powershell
  sc.exe queryex arxd
  sc.exe qc arxd
  Get-NetTCPConnection -LocalAddress '127.0.0.1' -LocalPort 47613 -State Listen
  ```

- **Live MCP check [Unelevated]:** invoke `list_hosts` with `{}` over MCP and inspect `execution.available` and `execution.reason`.

### 8. Uninstall cleanly (and what uninstall keeps)

**Privilege:** **[Admin / UAC]**.

**Sources:** `crates/arxd/src/service/owner_cli.rs:173, 580-587`, `docs/service-install.md:228-234, 586-607`.

```powershell
$ErrorActionPreference = 'Stop'
& 'C:\Program Files\Arxcovo\arxd.exe' service uninstall
if ($LASTEXITCODE -ne 0) { throw "service uninstall failed (exit $LASTEXITCODE)" }
```

Stop after a successful `service uninstall` for normal teardown. It works whether the service is running, stopped, or never started: disables boot start, stops the service, confirms it stopped, deregisters SCM, and prints one batch-right provenance line (`batch-right-not-recorded` or `batch-right-already-absent` under the ADR 0086 owner profile, which grants no batch right).

**What `service uninstall` intentionally preserves** (`docs/service-install.md:586-607`):
- `C:\ProgramData\Arxcovo\config\arxd.json` (plus `owner.lock` / `owner-record.json` if present)
- `C:\ProgramData\Arxcovo\state\` (`activity.sqlite3` and `dashboard\dashboard-owner.phc`)
- `C:\Program Files\Arxcovo\arxd.exe` and `C:\Program Files\Arxcovo\dashboard\`
- `$env:USERPROFILE\.arxcovo\client.json`
- `D:\ArxcovoData\` and `D:\ArxcovoOwnerTest\`

Preserve those retained roots and credentials for normal teardown; a later `service install` reuses them. For a deliberate reset or profile migration (for example changing the configured owner SID or switching profiles), first confirm the retained files belong to this test install, preserve any activity history or data you want to keep, and follow the Windows profile migration instructions in `docs/service-install.md` (§ "Windows service dashboard and owner-session profile (ADR 0086)" & § "Uninstall"). If anything suggests a foreign or pre-existing installation, stop and inspect before deleting anything.

### 9. What NOT to touch

**Sources:** `AGENTS.md`, `docs/KICKOFF.md` § "Development environment rules", `docs/dev-host-setup.md`, `docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/g2-acceptance.md`, `docs/g3-staging-run-sheet.md`.

- **`D:\Code\LabManager`** — old Lab Manager source, installed app, and state (read-only reference at most; never modify or stop).
- **Hyper-V VM `agent-windows-test`** and any other existing VMs or host Hyper-V / hypervisor settings (additive changes only).
- **Windows ICS / `SharedAccess`** and host network routing outside a controlled qualification run.
- **Frozen M4 and static staging artifacts:** `D:\Temp\arx-m4-stage\*`, `D:\ArxcovoData\qualify\bin\*`, `D:\ArxcovoData\qualify\stage\*`, and `D:\ArxcovoData\qualify-static\bin\*` (leave intact unless intentionally running the deferred M4/G3 runbooks).
- **Ratchet agent scratch folders** under `D:\Temp\arx-*`.

---

## (b) Owner Test Checklist

Covers every v1 acceptance journey from `docs/KICKOFF.md` and `docs/adr/0058-v1-scope-static-vms-and-cloudflare.md`, including the technical safety fences you should observe refusing.

**Safety fences that must refuse (no approval pop-ups anywhere — `AGENTS.md`, `docs/KICKOFF.md`):**
- No product approval flows: disallowed actions return an immediate typed error.
- Agents cannot delete static VMs or backups: no delete MCP tool exists for them in `tools/list`; foreground `static_vm_delete`/`vm_delete` refuse with `static_delete_forbidden`, `compose_backup_delete` refuses with `static_backup_delete_forbidden`, and `vm_snapshot_delete` refuses static restore points/backups with `static_backup_delete_forbidden` (`crates/arxd/src/mcp/vm/delete_fence.rs:5-14`, `crates/arxd/src/store/vm_snapshot.rs:298-322`, `docs/adr/0058-v1-scope-static-vms-and-cloudflare.md`).
- Public publishing defaults OFF (`allow_agent_public_sites: false`) and refuses `publish_site` with `public_sites_disabled` (`crates/arxd/src/mcp/vm.rs:167`, `crates/arxd/src/mcp/vm/mutation.rs:83-87`).
- Elevated tokens are refused by `current_user` and `client-config new`; `LocalSystem` never executes owner commands or VMs (`docs/adr/0029-owner-selectable-windows-execution-account.md`, `docs/adr/0086-windows-service-dashboard-and-owner-worker.md`).

**Timestamped mutation `request_id` helper (for M4, M5, Static VM, and Cloudflare calls):** VM and vault mutations require a 32-character lowercase hex key whose first 16 hex digits encode current Unix milliseconds and remaining 16 hex digits are random (`crates/arxd/src/vm/model.rs:17-39`). Generate a fresh key per mutation and reuse it only to retry that exact mutation:

```powershell
$ts = '{0:x16}' -f [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
$rnd = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(8)).ToLowerInvariant()
"$ts$rnd"
```

### M1 — Setup, workspace & CI gates

*Sources: `docs/KICKOFF.md` § "Scope of THIS run: v1, in order" item 1 (line 65), `docs/PROGRESS.md` (lines 1658, 2432), `tools/ci/`, `AGENTS.md`.*

M1's local smoke below supplements the recorded merge-flow (trivial PR auto-merge) and simulated slow-CI acceptance already logged in `docs/PROGRESS.md`. `ci-time-budget` is currently advisory under the owner exception (`AGENTS.md`).

| # | What to try | Exact command / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M1.1 | Verify pinned commit | `git -C D:\ArxcovoOwnerTest\src rev-parse HEAD` | Prints `df94760138d25082c0d8dbaa9b57936fe0c2b94c` (main CI run `47463252137` succeeded on this commit). | `[ ] Pass  [ ] Fail` |
| M1.2 | Run CI policy/tooling unit tests | `python -I -B -m unittest discover -s tools/ci` (from `D:\ArxcovoOwnerTest\src`) | Exits 0 (223 tests, 3 Unix-only skips on Windows). | `[ ] Pass  [ ] Fail` |
| M1.3 | Verify UI build & unit checks | `npm run lint` then `npm test` (from `D:\ArxcovoOwnerTest\src` with D: `npm_config_cache`, checking `$LASTEXITCODE` after each) | Both exit 0; no demo/stand-in data leaks into `ui\dist`. | `[ ] Pass  [ ] Fail` |

### M2 — Single host (inventory, `current_user` command, durable activity & service fences)

*Sources: `docs/KICKOFF.md` § "Scope of THIS run: v1, in order" item 2, `docs/m2-acceptance.md:117-135`, `docs/windows-execution-accounts.md`, `docs/g2-acceptance.md:223-268`, `docs/adr/0029-owner-selectable-windows-execution-account.md`, `docs/adr/0086-windows-service-dashboard-and-owner-worker.md`, `crates/arxd/src/service/owner_worker/dispatch.rs:40-63`.*

| # | What to try | Exact command / MCP call / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M2.1 | Installed service status & disarmed dispatch fence (**unverified on real hardware**) | Admin: `& 'C:\Program Files\Arxcovo\arxd.exe' service status`. Wait for a verified owner worker in your active Medium session, then unelevated MCP: `list_hosts` (`{}`) and `run_command` (`{"tool":"cargo","args":["--version"],"timeout_s":2}`). | Status prints `running`. With a Ready worker, `list_hosts` returns Windows inventory with `execution.mode: current_user`, `available: false`, `reason: owner_dispatch_unverified`, and `run_command` refuses with `owner_dispatch_unverified` (no SYSTEM fallback, no approval dialog). Report any other worker reason separately and never accept `available: true`. If `--owner-vm-config` is enrolled, a valid VM call through the Ready worker also refuses with `owner_dispatch_unverified`; without it, VM tools are absent. | `[ ] Pass  [ ] Fail` |
| M2.2 | Foreground `current_user` host inventory | Start `m2-daemon.json` from `prepare-owner.ps1` (Section (a) above); connect via `claude-work\.mcp.json` (relay) and call `list_hosts` (`{}`). | Relay emits `inventory_observed: true` with 1 Windows host and `execution.available: true`, `mode: current_user`, `matches_current_user: true`, `integrity: medium`, `elevated: false`, `dedicated: false`, `isolation: false`, `rights_is_null: true` (`tools/acceptance/m2/acceptance-stdio.py:229-242`). | `[ ] Pass  [ ] Fail` |
| M2.3 | Foreground `current_user` build command | MCP: `run_command` with `{"tool":"cargo","args":["--version"],"timeout_s":10,"output_bytes":4096}` | Returns `cargo 1.95.0 ...`, `exit_code: 0`, `stop_reason: exited`, `execution_mode: current_user`, `matches_current_user: true`, `cleanup_confirmed: true`. | `[ ] Pass  [ ] Fail` |
| M2.4 | Activity feed & restart persistence | MCP: `list_activity` (`{"limit":20}`), note the `run_command` integer `$rowId`, call `list_activity` (`{"activity_id":<ID>}`), stop daemon with Ctrl+C, then from `D:\ArxcovoOwnerTest\src` run `python -I -B .\tools\acceptance\m2\acceptance-stdio.py --verify $rowId --database (Join-Path $session 'state\activity.sqlite3')`. | Exact lookup shows `outcome: succeeded`, `identity_mode: current_user`, `integrity_rid: 8192`, `tree_boundary: windows_job`, `identity_matches_pin: true`, `cleanup_confirmed: true`; verifier prints `PASS durable M2 row <ID>` (`docs/m2-acceptance.md:117-127`). | `[ ] Pass  [ ] Fail` |
| M2.5 | Elevation & privilege safety fences | Elevated: `& 'C:\Program Files\Arxcovo\arxd.exe' client-config new --principal test --out D:\ArxcovoOwnerTest\tmp\bad.json`; Unelevated: `& 'C:\Program Files\Arxcovo\arxd.exe' service status` | First refuses with `arxd: client-config-elevated` (exit 4); second refuses with `arxd: service-owner-required` (exit 4). | `[ ] Pass  [ ] Fail` |

### M3 — Multiple hosts (cluster join, mTLS, Raft, cross-host build)

*Sources: `docs/KICKOFF.md` § "Scope of THIS run: v1, in order" item 3 (line 75), `docs/PROGRESS.md:1226-1228, 1673`, `docs/host-onboarding.md` § "What works today and what does not", `crates/arxd/src/service/owner_cli.rs:188-261, 370-375, 591-593`, `crates/arxd/src/service/cluster_install.rs:86-96`.*

M3 hosted Linux acceptance already records a three-node container cluster surviving one node going offline without losing acknowledged writes and rejecting expired or reused join codes (`docs/KICKOFF.md:75`, `docs/PROGRESS.md:1226-1228, 1673`). The Windows refusal and Linux homelab preflight below are separate checks; physical multi-host onboarding remains **unverified on real hardware**.

| # | What to try | Exact command / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M3.1 | Windows fails closed on Linux-only cluster config | Run with synthetic POSIX inputs on Windows: `& 'D:\ArxcovoOwnerTest\target\release\arxd.exe' service cluster-config --role founder --out /arx/config/cluster.json --workspace /arx/work --state /arx/state --credentials /arx/credentials --wrap /arx/wrap --custody /arx/custody --history /arx/history --owner-socket /arx/run/owner.sock --peer 192.168.248.10:47614 --enrollment 192.168.248.10:47615 --operator-account operator --control-group arxcovo-control --agent-account arxagent --build-account arxbuild` | Prints `arxd: cluster-config-unsupported` (exit 7). (Missing or unrecognized flags return `arxd: usage`, exit 2; parsed invalid path/address values return `arxd: cluster-config-argument`, exit 3.) | `[ ] Pass  [ ] Fail` |
| M3.2 | Expired / reused join-code & enrollment fence tests | `cargo test --locked -p arxd --lib cluster::enrollment::` (with D: `CARGO_TARGET_DIR`) | Deterministic cluster enrollment tests pass, proving expired/reused join codes and invalid codecs are rejected. | `[ ] Pass  [ ] Fail` |
| M3.3 | Multi-host Linux cluster onboarding preflight (homelab, **unverified on real hardware**) | Follow `docs/host-onboarding.md` § "Pre-onboarding read-only checklist" on the Linux homelab host (cluster runtime is Linux-only). | Pre-onboarding read-only checks match expected UID/GID, directory modes, and systemd >= 254 requirements; physical multi-host cluster operation stays **unverified on real hardware**. | `[ ] Pass  [ ] Fail  [ ] Deferred` |

### M4 — Windows host + QEMU/WHPX test VMs

*Sources: `docs/KICKOFF.md` § "Scope of THIS run: v1, in order" item 4, `docs/dev-host-setup.md` § "Owner update 2026-11-23" & § "Native qualification runbook", `docs/m4-acceptance.md:103-119, 153-162`, `docs/adr/0079-defer-m4-owner-host-acceptance.md`, `crates/arxd/src/mcp/vm/inventory_reads.rs:133-158, 203-209`.*

| # | What to try | Exact command / MCP call / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M4.1 | Read-only host QEMU/WHPX prerequisite check | `& 'D:\ArxcovoData\qemu\11.1.3\qemu-system-x86_64.exe' --version`; `& 'D:\ArxcovoData\qemu\11.1.3\qemu-system-x86_64.exe' -accel help`; `(Get-FileHash -Algorithm SHA256 -LiteralPath 'D:\ArxcovoData\qemu\11.1.3\RECEIPT.txt').Hash.ToLowerInvariant()` | Reports QEMU `11.1.3`, lists `whpx`, and receipt SHA-256 matches `e0e33d3fb433c467f5f530bcb8cc8ce41bb8c3b10133bd54718915b7357b852e` (`docs/dev-host-setup.md`). Note: listing `whpx` does not prove a live guest boot. | `[ ] Pass  [ ] Fail` |
| M4.2 | Unqualified VM catalog admission fence | Against an enabled foreground `test_vms` fixture without a qualified dossier, call MCP `vm_catalog` (`{}`). | Returns `ok: true` with `capability.available: false` and a native refusal reason such as `qualification_missing` (`crates/arxd/src/mcp/vm/inventory_reads.rs:144-209`). (Driver-level tokens such as `admission_closed`, `daemon_qualification_evidence_unavailable`, and `windows_boot_evidence_unavailable` come from the M4 acceptance driver — report them separately.) Use M4.3 for launch-refusal checks unless a valid template and full arguments exist. | `[ ] Pass  [ ] Fail` |
| M4.3 | Deterministic M4 custody & ledger tests | `cargo test --locked -p arxd --test m4_acceptance` (non-ignored checks; launches no QEMU) | Exits 0; verifies schema, custody, launch refusal, and lease guards. | `[ ] Pass  [ ] Fail` |
| M4.4 | Full live Windows 11 + Ubuntu test VM journey (**accepted as deferred**, **unverified on real hardware**) | Only after completing Steps 3–5 qualification, preparing a private `ARX_M4_ACCEPTANCE_PLAN`, and ensuring an active, unlocked idle console (~5 h): `$env:ARX_M4_ACCEPTANCE_PLAN = '<private-plan.json>'; cargo test --locked -p arxd --test m4_acceptance -j 4 -- owner::owner_host_m4 --exact --ignored --nocapture` (`docs/m4-acceptance.md:103-119`) | Builds/selects both goldens, runs scripts, breaks Ubuntu marker (exit 7), restores snapshot, and confirms lease expiry cleanup. | `[ ] Pass  [ ] Fail  [ ] Deferred` |

### M5 — Script vault & templates over MCP

*Sources: `docs/KICKOFF.md` § "Scope of THIS run: v1, in order" item 5, `docs/m5-acceptance.md:61-86, 111-122`, `docs/adr/0057-script-vault.md`, `crates/arxd/src/vault/mcp.rs`, `crates/arxd/src/vault/store.rs:241-290, 465-466`, `crates/arxd/src/vault/read.rs:75-101`, `crates/arxd/src/vm/model.rs:17-39`.*

| # | What to try | Exact command / MCP call / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M5.1 | Read declared template tool inventory | Foreground local MCP: `template_tools` with `{}` | Returns Ubuntu recipe declared tools (`["arx-guest"]`) and Windows `recipe_unavailable` (`crates/arxd/src/vault/mcp.rs:186-192`). | `[ ] Pass  [ ] Fail` |
| M5.2 | Add, inspect, list, and audit an immutable draft script | Generate a fresh timestamped `request_id` (`<ts16-rand16-hex>` above). Call `vault_add_version` (`{"os":"ubuntu","name":"owner-smoke","script":"exit 0","request_id":"<ts16-rand16-hex>"}`), then `vault_list` (`{}`), then `vault_get` (`{"version_id":"<version_id>"}`), then `list_activity` (`{"source":"vault"}`). | `vault_add_version` returns `ok: true`, `operation_id`, and `version_id`. `vault_list` returns scripts (with `script_id` and optional `active_version_id`); `vault_get` confirms the draft; `list_activity({"source":"vault"})` records the add audit row (no delete tool exists in MCP — `ADR 0057`). | `[ ] Pass  [ ] Fail` |
| M5.3 | Safety fence: untested draft cannot activate | Call `vault_activate` (`{"version_id":"<version_id>","request_id":"<fresh-ts16-rand16-hex>"}`) | Refused with `pass_required` (`docs/m5-acceptance.md`). | `[ ] Pass  [ ] Fail` |
| M5.4 | Safety fence: throwaway-VM test requires M4 qualification | Call `vault_test_version` (`{"version_id":"<version_id>","request_id":"<fresh-ts16-rand16-hex>"}`), and run `cargo test --locked -p arxd --test m5_acceptance`. (Deferred live journey after TEST qualification: `$env:ARX_M5_ACCEPTANCE_PLAN = '<private-m5-plan.json>'; cargo test --locked -p arxd --test m4_acceptance -j 4 -- owner::m5::owner_host_m5 --exact --ignored --nocapture`.) | On an enabled unqualified `test_vms` foreground profile, fresh `vault_test_version` refuses with `vm_admission_closed`; on the inventory-only foreground route (`m2-daemon.json`), it has no tester and returns `unavailable`. Deterministic `m5_acceptance` exits 0. Live broken-script (`exit 7`) throwaway-VM rejection is **unverified on real hardware**. | `[ ] Pass  [ ] Fail  [ ] Deferred` |

### M6 — Dashboard

*Sources: `docs/KICKOFF.md` § "Scope of THIS run: v1, in order" item 6, `docs/m6-acceptance.md:10-40, 260-306`, `docs/dashboard-api.md`, `docs/g2-acceptance.md:199-203, 248-270`, `ui/tests/live/playwright.live.config.ts:17-47`, `ui/src/app/views/HostDetailView.tsx:258`.*

The foreground localhost dashboard has prior acceptance evidence (`docs/PROGRESS.md:1675, 1720`). Every installed-service dashboard check below is expected from source and **unverified on real hardware**.

| # | What to try | Exact command / browser action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M6.1 | Listener attribution, login, wrong-password rejection & production bundle | For the installed service, attribute the listener PID first (`sc.exe queryex arxd` + `Get-NetTCPConnection`, Section (a) step 6), then open `http://127.0.0.1:47613/` (installed service, **unverified on real hardware**) or `http://localhost:47623/` (foreground `m6-daemon.json`). Try a wrong password once, then sign in as `owner`. | No "Demo data" banner. Wrong password returns 401; valid password returns 200 and sets `__Host-arx_session` (`HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`). | `[ ] Pass  [ ] Fail` |
| M6.2 | Host Origin enforcement (installed service, **unverified on real hardware**) | Open `http://localhost:47613/` against the installed service | Refused by literal-address `Host`/`Origin` check (`ADR 0086` § "Dashboard state and credential custody"). | `[ ] Pass  [ ] Fail` |
| M6.3 | Hosts, VMs, and Activity views | Navigate to Hosts, VMs, and Activity in the signed-in dashboard | Hosts shows this Windows host with `x86_64` arch badge and CPU/RAM/disk (installed service may legitimately show `"No tools discovered."`, `ui/src/app/views/HostDetailView.tsx:258`); VMs shows catalog VMs (or empty list when no VM state); Activity paginates newest-first. | `[ ] Pass  [ ] Fail` |
| M6.4 | Terminal and Console behavior | Open Host Terminal and (if a VM exists) VM Console | **Foreground `m6-daemon.json` (after local tool discovery):** Terminal runs an allowed tool (e.g. `cargo --version`) and shows bounded output/exit. **Installed service (Ready worker, unverified on real hardware):** Terminal returns HTTP 503 `owner_dashboard_isolation_unverified` (or the worker's typed absence reason if absent). **Both:** Console returns HTTP 503 `unavailable` (native capture unwired). | `[ ] Pass  [ ] Fail` |
| M6.5 | Sign-out & session revocation | Click Sign out, then refresh or open `/api/v1/session` | `DELETE /api/v1/session` returns 204; subsequent `GET /api/v1/session` returns 401 and UI returns to Sign in. | `[ ] Pass  [ ] Fail` |
| M6.6 | Automated live-backend Playwright suite (optional, foreground fixture only) | With `ui\dist` built and D: scratch set, confirm a non-colliding port (for example `47624`, avoiding the service's `47613`) is free, then run in PowerShell: `$env:ARX_LIVE_PORT = '47624'; npx playwright install --only-shell chromium; if ($LASTEXITCODE -ne 0) { throw 'playwright install failed' }; npx playwright test --config ui/tests/live/playwright.live.config.ts; if ($LASTEXITCODE -ne 0) { throw 'playwright live suite failed' }` (`ui/tests/live/playwright.live.config.ts:17-47`, `docs/m6-acceptance.md:10-40`) | All 8 tests pass against their own localhost foreground fixture (`reuseExistingServer: false`) and write masked screenshots to `test-results\m6-live-screenshots\`. Does not validate the installed service. | `[ ] Pass  [ ] Fail` |

### Static VMs (ADR 0058 & ADR 0064)

*Sources: `docs/adr/0058-v1-scope-static-vms-and-cloudflare.md`, `docs/adr/0064-v1-scope-docker-static-vm.md`, `docs/static-vm-acceptance.md`, `docs/adr/0086-windows-service-dashboard-and-owner-worker.md` § "PR 5 (as built)", `crates/arxd/src/mcp/vm.rs:669-701, 794-806, 1190-1199`, `crates/arxd/src/mcp/vm/delete_fence.rs:5-14`, `crates/arxd/src/store/vm_snapshot.rs:298-322`.*

| # | What to try | Exact command / MCP call / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| SV.1 | Safety fence: agents cannot delete static VMs or backups | Inspect MCP `tools/list` on a foreground VM profile; call `static_vm_delete` or `vm_delete`, and `compose_backup_delete`. If a caller-owned static fixture with a restore point or settled Compose backup exists, call `vm_snapshot_delete` with `vm_id`, `snapshot_id`, and a fresh timestamped `request_id` (otherwise rely on SV.3). | No `static_vm_delete`, `vm_delete`, or `compose_backup_delete` tool appears in `tools/list`. Calling `static_vm_delete`/`vm_delete` returns `static_delete_forbidden`; calling `compose_backup_delete` or `vm_snapshot_delete` against a static restore point/backup returns `static_backup_delete_forbidden`. Backup retirement is owner-CLI only (`arxd backup-retire`, `crates/arxd/src/main.rs:5-7`). | `[ ] Pass  [ ] Fail` |
| SV.2 | Unqualified static Compose admission fence | On a foreground static Compose fixture with a missing qualification or network proof, call `vm_catalog` (`{}`). | Returns `ok: true`; `capability.static_compose` (when present) reports `available: false` with its wire refusal such as `network_fence_unverified`, and the Compose recipe is withdrawn (`crates/arxd/src/mcp/vm/inventory_reads.rs:148-159`, `docs/static-vm-acceptance.md` § "Native adapter status"). | `[ ] Pass  [ ] Fail` |
| SV.3 | Deterministic static VM & Compose acceptance tests | `cargo test --locked -p arxd --test static_vm_acceptance` (non-ignored checks) | Exits 0; verifies static VM no-delete fence, backup custody, and offline restore verification logic. | `[ ] Pass  [ ] Fail` |
| SV.4 | Live static Ubuntu VM, Calm Life Compose deploy & offline backup restore (**accepted as deferred**, **unverified on real hardware**) | Only after M4 + Docker qualification & G3 staging: follow `docs/static-vm-acceptance.md` (`static_vm_create`, `vm_start`, `compose_deploy`, `compose_backup`, `arxd.exe backup-verify-restore --plan <restore-plan.json>`) | Static VM survives lifetime sweep, serves private HTTPS markers, `backup-verify-restore` exits 0 with `{"version":1,"code":"verified",...}`, and agent delete attempts are refused. | `[ ] Pass  [ ] Fail  [ ] Deferred` |

### Cloudflare Tunnel publishing (OFF by default — ADR 0058)

*Sources: `docs/adr/0058-v1-scope-static-vms-and-cloudflare.md`, `docs/static-vm-acceptance.md` § "Optional public tunnel journey", `scripts/seal-cloudflare-credentials.ps1`, `scripts/test-seal-cloudflare-credentials.ps1:9, 38-42, 564-566`, `crates/arxd/src/mcp/vm.rs:167`, `crates/arxd/src/mcp/vm/mutation.rs:83-87`, `crates/arxd/src/mcp/vm/inventory_reads.rs:39-42`.*

| # | What to try | Exact command / MCP call / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| CF.1 | Safety fence: publishing stays OFF by default | On an authenticated foreground VM profile with `allow_agent_public_sites` omitted or `false`, call `publish_site` with a valid 32-hex `vm_id` shape and a fresh timestamped `request_id` (`<ts16-rand16-hex>`). Verify unpublished `publish_status` and an empty publication ledger only against a fresh caller-owned static fixture, or via SV.3. | `publish_site` refuses with `public_sites_disabled` before qualification (`crates/arxd/src/mcp/vm/mutation.rs:83-87`); no approval dialog. | `[ ] Pass  [ ] Fail` |
| CF.2 | Synthetic DPAPI credential-sealing self-test (no real Cloudflare secrets; optional) | Unelevated, **only if you intend to let the script create and clean up temporary private `D:\ArxcovoData\tmp-seal-test-*` directories**: `pwsh -NoProfile -File D:\ArxcovoOwnerTest\src\scripts\test-seal-cloudflare-credentials.ps1` (`scripts/test-seal-cloudflare-credentials.ps1:9, 38-42, 564-566`) | Passes using synthetic values; confirms secrets are never taken as CLI args/env vars, active transcripts are refused, and daemon config is never edited to enable publishing. | `[ ] Pass  [ ] Fail` |
| CF.3 | Explicit opt-in publish & reversible unpublish (**accepted as deferred**, **unverified on real hardware**) | Owner-only, after SV.4 passes: seal real credentials with `scripts\seal-cloudflare-credentials.ps1`, prepare the complete separate public profile (`allow_agent_public_sites: true`) and independent witness procedure in `docs/static-vm-acceptance.md#optional-public-tunnel-journey`, and run `owner::owner_host_public_tunnel --exact --ignored` under `cargo test --locked -p arxd --test static_vm_acceptance`. | `publish_site` exposes the enrolled route, restart requires explicit republish, and `unpublish_site` stops local ingress and removes owned DNS records. | `[ ] Pass  [ ] Fail  [ ] Deferred` |

---

## (c) Deferred or Unverified on Real Hardware

Taken from `docs/PROGRESS.md`, `docs/ROADMAP.md`, and the ADRs listed below. No entry here counts as a hardware pass.

| Area | Status & source | What you will see instead |
| --- | --- | --- |
| **M4 live Steps 3–5 & full TEST qualification (`owner_host_m4`)** | Accepted as deferred (owner 2026-11-28), **unverified on real hardware** (`docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/m4-acceptance.md`, `docs/PROGRESS.md`). Steps 1–2 passed on 2026-11-28 with manual workarounds; Steps 3–5 not run. | Foreground `vm_catalog({})` returns `ok: true` with `capability.available: false` and a native refusal such as `qualification_missing`; the M4 acceptance driver reports `admission_closed`, `daemon_qualification_evidence_unavailable`, or `windows_boot_evidence_unavailable`. |
| **M5 live throwaway-VM script testing (`owner_host_m5`)** | Deferred by dependence on M4 qualification, **unverified on real hardware** (`docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/m5-acceptance.md`). | `vault_add_version`, `vault_list`, `vault_get`, and `template_tools` work; `vault_test_version` refuses with `vm_admission_closed` (on an enabled unqualified `test_vms` profile) or `unavailable` (on an inventory-only profile), and `vault_activate` refuses untested drafts with `pass_required`. |
| **Live static VM, Docker Compose hosting, Calm Life deploy & backup/restore (G3)** | Accepted as deferred (owner 2026-11-28), **unverified on real hardware** (`docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/adr/0084-owner-gate-decisions-2026-11-29.md`, `docs/static-vm-acceptance.md`, `docs/g3-staging-run-sheet.md`). | On a static Compose profile without qualification/network proof, `vm_catalog` reports `capability.static_compose` as unavailable (wire reason e.g. `network_fence_unverified`) and withdraws the Compose recipe; host-port/mode mismatches refuse with `ModeUnqualified` or `HostPortUnheld`. |
| **Live Cloudflare Tunnel publishing (`owner_host_public_tunnel`)** | Accepted as deferred (owner 2026-11-28), **unverified on real hardware** (`docs/adr/0058-v1-scope-static-vms-and-cloudflare.md`, `docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/static-vm-acceptance.md`). | `publish_site` refuses with `public_sites_disabled` by default; explicit publishing stays closed until a qualified static VM, sealed DPAPI credentials, and enrolled `cloudflared` connector exist. |
| **Installed Windows service owner-worker dispatch, service dashboard & logged-off behavior (G2 PR 7)** | Owner-present G2 smoke pending; installed SCM, service dashboard, session-0→interactive launch, UAC/Entra token observations, and all logged-off paths are **unverified on real hardware** (`docs/adr/0086-windows-service-dashboard-and-owner-worker.md:125-130, 168-172`, `docs/g2-acceptance.md`, `docs/PROGRESS.md`). | Expected from source: service serves inventory, activity, and dashboard read views; with a Ready worker, MCP execution/VM calls return `owner_dispatch_unverified` and dashboard terminal mint returns HTTP 503 `owner_dashboard_isolation_unverified`; when the worker is absent or logged off, calls return `owner_session_absent` or the worker's typed refusal. |
| **Static VMs surviving Windows owner logoff (ADR 0086 Option B)** | Deferred to post-v1 (`docs/adr/0086-windows-service-dashboard-and-owner-worker.md` § "Owner decision on static VMs at logoff", `docs/ROADMAP.md` § "Known issues / later release"). | The design stops owner-worker-owned VMs at Windows sign-out and recovers their state at the next eligible logon. Production VM dispatch is disarmed at this pin, so this kit cannot exercise that lifecycle. |
| **Windows dedicated-account (`Arxcovo`) execution** | Production S4U/shim/Job executor absent, **unverified on real hardware** (`docs/service-install.md`, `docs/windows-execution-accounts.md`, `docs/adr/0029-owner-selectable-windows-execution-account.md`, `crates/arxd/src/service/preflight.rs:13, 34`, `crates/arxd/src/mcp.rs:509-541`). | The foreground route reports `dedicated_account_setup_required`. A service that reaches the unavailable mechanism gate reports `execution.available: false` and `reason: mechanism_unavailable`, without current-user fallback. |
| **Dashboard VM Console, deployed HTTPS (`dashboard.tls`), and Electron live host connection** | Console screendump capture unwired; deployed HTTPS **unverified on real hardware**; Electron host picker post-v1 (`docs/m6-acceptance.md`, `docs/dashboard-api.md` § "Desktop"). | `POST /api/v1/vms/{id}/console` returns HTTP 503 `unavailable` with no frame; Electron shell answers every `/api/*` call with HTTP 503 `unavailable`. |
| **Linux owner-account service execution & Linux homelab L2 onboarding** | Staged on the Linux homelab host at 0 secret cards; Linux owner-execution backend not yet built; live systemd activation **unverified on real hardware** (`docs/adr/0091-linux-owner-account-service-profile.md`, `docs/adr/0088-homelab-agent-sudo-via-secret-cards.md`, `docs/PROGRESS.md`). | `service configure --owner-account <user>` and lifecycle verbs work in source, while command execution fails closed with `owner_session_absent` (`execution.available: false`). |
| **macOS `launchd` service & Mac mini onboarding** | Absence tuple pinned from hosted CI, loaded-job grammar synthetic, no macOS UID-sweep executor, no cluster support; **unverified on real hardware** (`docs/host-onboarding.md`, `docs/service-install.md`). | `service status` fails closed with `arxd: service-manager` if real `launchctl` loaded output differs from the synthetic grammar; execution reports `available: false`; `service cluster-config` returns `arxd: cluster-config-unsupported`. |
| **Cluster cross-host build & physical multi-host hardware (M3)** | Linux-only in source and container-tested only (C14 is non-blocking and three C13 signatures are quarantined on CI: `mint-refused`, `promotion-transfer-process-exited`, and `join-refused` at admission exchange — `docs/ROADMAP.md:61, 102`); physical multi-host hardware **unverified on real hardware** (`docs/host-onboarding.md`, `docs/adr/0048-linux-cluster-build-executor.md`, `docs/adr/0049-target-authorized-build.md`). | Windows and macOS refuse `service cluster-config` (`arxd: cluster-config-unsupported`, exit 7) and `service configure --cluster-config` (`arxd: service-config`, exit 3); targeted cross-host `run_command` exists only on Linux cluster nodes. |
| **Homelab observer packet & Windows ARM64 observer DLL** | Pending re-pin (#556/#563/#595) and live deployment; **unverified on real hardware** (`docs/PROGRESS.md`, `docs/ROADMAP.md`). | Off-host G3 receiver capture stays offline until the re-pinned observer packet is reviewed and deployed. |

---

## (d) Bug Reporting and Re-Pinning

Found a bug, mismatch, or unexpected refusal during testing? Use the bug report template, triage rules, and pin policy in **[docs/v1-feedback.md](v1-feedback.md)**.
