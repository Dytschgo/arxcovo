# Arxcovo v1 Owner Test Kit (Windows PC)

Hands-on test kit for evaluating Arxcovo v1 on the owner's Windows 11 Pro PC while Ratchet hill-climbing continues on `main`. Every command below is for the owner to run directly; agents do not install, start, or configure services on this PC.

- **Pinned test build:** `df94760138d25082c0d8dbaa9b57936fe0c2b94c` (the original pinned `main` commit; [main CI run 47463252137](https://github.com/Dytschgo/arxcovo/actions/runs/47463252137) succeeded with all 12 listed jobs passing).
- **Owner-only checkout & scratch:** `D:\ArxcovoOwnerTest\` (never touched by Ratchet lanes — see [v1 feedback and pin policy](v1-feedback.md#test-install-pin-rule)).
- **Evidence scope & hardware honesty:**
  - Prior real-hardware owner-PC evidence covers **only** the historical direct-client foreground M2 `current_user` run and the foreground localhost M6 dashboard check (`docs/PROGRESS.md:1588, 1675, 1720`).
  - The corrected M2 acceptance relay route (`tools/acceptance/m2/acceptance-stdio.py`) is **unverified on real hardware** (`docs/PROGRESS.md:2432`, `docs/m2-acceptance.md:8-9`).
  - M3 hosted Linux three-container cluster acceptance is recorded in CI (`docs/PROGRESS.md:1226-1228, 1673`); **physical multi-host hardware** remains **unverified on real hardware**.
  - Every installed-service, owner-worker, service-dashboard, VM, qualification, tunnel, Linux, and macOS live result below is expected from source and **unverified on real hardware** (`AGENTS.md`, `docs/KICKOFF.md` § "Working style").
- **Privacy:** Replace every `<...>` placeholder locally. Never paste tokens, passwords, client JSON files, DPAPI ciphertext, raw SIDs, usernames, hostnames, private IPs, or raw SQLite databases into issues, chat, or logs (`AGENTS.md`, `docs/service-install.md`).

---

## (a) Install and Lifecycle Runbook (Windows PC)

Windows has **two distinct deployment routes** at pinned build `df94760138d25082c0d8dbaa9b57936fe0c2b94c`:

1. **Installed Windows service — owner profile (ADR 0086, G2):** runs `arxd service run` under SCM as `LocalSystem`, serves the loopback dashboard and MCP named pipe, and supervises an unelevated Medium-token `arxd owner-worker` in your active logon session. At this pin, **production execution and VM dispatch through the installed service remain intentionally disarmed (fail-closed)** pending the G2 owner-present smoke (`docs/adr/0086-windows-service-dashboard-and-owner-worker.md:125-130, 168-172`). Inventory, activity, and dashboard sign-in/read views are expected from source. Once a verified owner worker is Ready in your active Medium session, MCP `run_command`, `discover_tools`, and (when `--owner-vm-config` is enrolled) valid VM tool calls refuse with `owner_dispatch_unverified`, and dashboard terminal minting returns HTTP 503 `owner_dashboard_isolation_unverified` (`crates/arxd/src/service/owner_worker/dispatch.rs:40-63`, `docs/g2-acceptance.md:223-268`). If the worker is absent or refused, the service returns that typed reason (such as `owner_session_absent`). Installed SCM and service dashboard behavior are **unverified on real hardware**.
2. **Unelevated foreground daemon — `current_user` (ADR 0029, M2/M5/M6):** runs `arxd.exe --config <file>` directly in your normal (non-elevated) Medium-integrity console. This is the route where live `current_user` command execution (`run_command`, `discover_tools`), interactive dashboard terminal commands, the foreground script vault (M5), and foreground VM profiles (`test_vms`) are active today (`docs/windows-execution-accounts.md`, `docs/m2-acceptance.md`).

### 1. Shared prerequisites and D: scratch prelude (run in every new shell)

**Privilege:** Unelevated PowerShell **7.4+**.

**Sources:** `docs/dev-scratch.md`, `docs/g2-acceptance.md:57`, `docs/m2-acceptance.md:21`, `rust-toolchain.toml`, `.node-version`, `package.json`.

Required tool baselines:
- **PowerShell 7.4+** (`pwsh` — required by `tools/acceptance/g2/` and .NET 6+ `RandomNumberGenerator.GetBytes(int)` in `prepare-owner.ps1`).
- **Python 3.11+** (required by `tools/acceptance/m2/acceptance-stdio.py` and `tools/ci`).
- **Rust `1.95.0`** (`rust-toolchain.toml`), **Node `24.18.0`**, **npm `11.16.0`** (`package.json`, `.node-version`).
- **Claude Code** (or another stdio MCP client) for live MCP checks.

Run this shared prelude at the start of **every** new shell (checkout, build, foreground M2/M6, Rust test, or Playwright shell). It sets all scratch and cache paths on D:, prints the effective paths, checks tool versions, and halts if C: has fewer than 20,000,000,000 free bytes (`docs/dev-scratch.md`):

```powershell
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSVersion -lt [version]'7.4') {
    throw "PowerShell 7.4+ is required (found $($PSVersionTable.PSVersion))"
}

$pin = 'df94760138d25082c0d8dbaa9b57936fe0c2b94c'
$root = 'D:\ArxcovoOwnerTest'

$env:TMP = "$root\tmp"
$env:TEMP = $env:TMP
$env:CARGO_TARGET_DIR = "$root\target"
$env:CARGO_HOME = "$root\cargo-home"
$env:npm_config_cache = "$root\npm-cache"
$env:PLAYWRIGHT_BROWSERS_PATH = "$root\playwright"
$env:ARX_OBSERVER_ROOT = "$root\observer"
$env:ARX_SCRATCH_ROOT = "$root\scratch"

New-Item -ItemType Directory -Force -Path $root, $env:TMP, $env:CARGO_TARGET_DIR, $env:CARGO_HOME, $env:npm_config_cache, $env:ARX_OBSERVER_ROOT, $env:ARX_SCRATCH_ROOT | Out-Null

$pyVer = (& python -I -B -c 'import sys; assert sys.version_info >= (3, 11), sys.version; print(sys.version.split()[0])')
if ($LASTEXITCODE -ne 0) { throw 'Python 3.11+ is required on PATH' }

$cFree = (Get-PSDrive C).Free
[pscustomobject]@{
    PSVersion = $PSVersionTable.PSVersion.ToString()
    PythonVersion = $pyVer
    TMP = $env:TMP
    TEMP = $env:TEMP
    CARGO_TARGET_DIR = $env:CARGO_TARGET_DIR
    CARGO_HOME = $env:CARGO_HOME
    npm_config_cache = $env:npm_config_cache
    PLAYWRIGHT_BROWSERS_PATH = $env:PLAYWRIGHT_BROWSERS_PATH
    ARX_OBSERVER_ROOT = $env:ARX_OBSERVER_ROOT
    ARX_SCRATCH_ROOT = $env:ARX_SCRATCH_ROOT
    CFreeBytes = $cFree
}
if ($cFree -lt 20000000000) {
    throw 'C: has fewer than 20 GB free; pause large builds per docs/dev-scratch.md'
}
```

### 2. Create the owner-only checkout (choose one route after Step 1)

**Privilege:** Unelevated PowerShell 7.4+ (same window after running the Step 1 prelude).

**Option A — Standalone clone (preferred so no `.git` metadata is shared with agent checkouts):**

```powershell
$ErrorActionPreference = 'Stop'
git clone https://github.com/Dytschgo/arxcovo.git "$root\src"
if ($LASTEXITCODE -ne 0) { throw 'git clone failed' }

git -C "$root\src" checkout --detach $pin
if ($LASTEXITCODE -ne 0) { throw 'git checkout failed' }

$head = (git -C "$root\src" rev-parse HEAD)
if ($LASTEXITCODE -ne 0 -or $head -cne $pin) { throw "Unexpected checkout HEAD: $head" }
Set-Location -LiteralPath "$root\src"
```

**Option B — Detached worktree from an existing local clone (`<existing-repo>`):**

```powershell
$ErrorActionPreference = 'Stop'
git -C '<existing-repo>' worktree add --detach "$root\src" $pin
if ($LASTEXITCODE -ne 0) { throw 'git worktree add failed' }

$head = (git -C "$root\src" rev-parse HEAD)
if ($LASTEXITCODE -ne 0 -or $head -cne $pin) { throw "Unexpected checkout HEAD: $head" }
Set-Location -LiteralPath "$root\src"
```

### 3. Build the release binaries, production UI, and verified build receipt

**Privilege:** Unelevated PowerShell 7.4+ (after running the Step 1 prelude).

**Sources:** `Cargo.toml`, `crates/arxd/Cargo.toml`, `crates/arx-guest/Cargo.toml`, `crates/arxd/src/bin/arx-vm-qualify/main.rs`, `package.json`, `ui/package.json`, `tools/acceptance/g2/owner-batch.ps1:373-396`, `docs/g3-staging-run-sheet.md` § "Before the owner session".

The Cargo workspace contains three Windows binaries:
- `arxd.exe` — main daemon, service supervisor/owner CLI, MCP stdio bridge, and owner worker (`crates/arxd/src/main.rs`).
- `arx-vm-qualify.exe` — owner-local Windows VM qualification runner (`crates/arxd/src/bin/arx-vm-qualify/main.rs`).
- `arx-guest.exe` — Windows guest agent for Windows VMs (`crates/arx-guest/src/main.rs`; Linux Ubuntu guest images require a separate Linux x86_64 build of `arx-guest`).

Before building and producing the receipt, verify exact `HEAD == $pin`, a completely clean working tree, and C: free space >= 20 GB:

```powershell
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath "$root\src"

$head = (git -C "$root\src" rev-parse HEAD)
if ($LASTEXITCODE -ne 0 -or $head -cne $pin) { throw "HEAD mismatch before build: $head" }
$dirty = @(git -C "$root\src" status --porcelain)
if ($LASTEXITCODE -ne 0 -or $dirty.Count -ne 0) { throw 'Source checkout is not clean; refuse build receipt' }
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

Bind both `BinarySha256` and `UiManifestSha256` to that exact clean build using the exact relative-path allowlist, bounds, ancestor/reparse checks, and single-hardlink check enforced by `tools/acceptance/g2/owner-batch.ps1:220-252, 373-396`:

```powershell
$ErrorActionPreference = 'Stop'
$fsutil = Join-Path ([Environment]::SystemDirectory) 'fsutil.exe'
$srcBin = "$root\target\release\arxd.exe"
$dist = "$root\src\ui\dist"
$releaseDir = "$root\release"

# Recheck clean pin before sealing the receipt:
$head = git -C "$root\src" rev-parse HEAD
if ($LASTEXITCODE -ne 0 -or $head -cne $pin) { throw 'Source pin changed during build' }
$dirty = @(git -C "$root\src" status --porcelain)
if ($LASTEXITCODE -ne 0 -or $dirty.Count -ne 0) { throw 'Source changed during build; refuse build receipt' }
foreach ($directory in @((Split-Path -Parent $srcBin), $dist, $releaseDir)) {
    if ($directory -eq $releaseDir -and -not (Test-Path -LiteralPath $directory)) {
        $directory = Split-Path -Parent $directory
    }
    for ($item = Get-Item -LiteralPath $directory -Force; $null -ne $item; $item = $item.Parent) {
        if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Build receipt path has an unexpected ancestor'
        }
    }
}
$binItem = Get-Item -LiteralPath $srcBin -Force -ErrorAction Stop
if ($binItem.PSIsContainer -or ($binItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $binItem.Length -gt 128MB) {
    throw 'Built arxd.exe failed ordinary-file or size check'
}
$binLinks = @(& $fsutil hardlink list $srcBin)
if ($LASTEXITCODE -ne 0 -or $binLinks.Count -ne 1) { throw 'Built arxd.exe hardlink check failed' }
$binHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $srcBin).Hash.ToLowerInvariant()

$uiManifest = [ordered]@{}
$queue = [Collections.Generic.Queue[string]]::new()
$queue.Enqueue($dist)
$entries = 0
while ($queue.Count) {
    $p = $queue.Dequeue()
    $item = Get-Item -LiteralPath $p -Force -ErrorAction Stop
    if (++$entries -gt 512 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Refused reparse or excess UI entry: $p"
    }
    if ($item.PSIsContainer) {
        foreach ($child in Get-ChildItem -LiteralPath $p -Force | Sort-Object Name) {
            $queue.Enqueue($child.FullName)
        }
    } else {
        if ($item.Length -gt 8MB) { throw "UI file exceeds 8 MiB bound: $p" }
        $links = @(& $fsutil hardlink list $p)
        if ($LASTEXITCODE -ne 0 -or $links.Count -ne 1) { throw "UI input hardlink check failed: $p" }
        $rel = [IO.Path]::GetRelativePath($dist, $p).Replace('\', '/')
        if ($rel -cnotmatch '\A[A-Za-z0-9_-][A-Za-z0-9_.-]*(/[A-Za-z0-9_-][A-Za-z0-9_.-]*){0,8}\z') {
            throw "Refused UI relative path spelling: $rel"
        }
        $uiManifest[$rel] = (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLowerInvariant()
    }
}
if ($uiManifest.Count -notin (1..256)) { throw "Unexpected UI file count: $($uiManifest.Count)" }

New-Item -ItemType Directory -Force -Path $releaseDir | Out-Null
$manifestPath = Join-Path $releaseDir 'dashboard-manifest.json'
$manifestJson = ($uiManifest | ConvertTo-Json -Depth 2)
$manifestBytes = [Text.UTF8Encoding]::new($false, $true).GetBytes($manifestJson)
if ($manifestBytes.Length -gt 65536) { throw 'Manifest exceeds 64 KiB G2 bound' }
[IO.File]::WriteAllBytes($manifestPath, $manifestBytes)
$uiManifestSha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($manifestBytes)).ToLowerInvariant()

[pscustomobject]@{
    SourceCommit = $pin
    BinarySha256 = $binHash
    UiManifestSha256 = $uiManifestSha
    UiFileCount = $uiManifest.Count
}
```

Record `SourceCommit`, `BinarySha256`, and `UiManifestSha256` privately for every install, attribution, and re-pin check below.

> **Electron note:** `desktop/` can be started with `npm start -w desktop`, but the desktop shell currently answers every `/api/*` request with HTTP 503 `unavailable` until host connection is designed (`docs/dashboard-api.md` § "Desktop", `docs/m6-acceptance.md` § "What it does not prove"). Use a browser against the attributed loopback URL for live testing.

### 4. Installed Windows service — First-Time Install (ADR 0086 owner profile)

All installed-service steps are **unverified on real hardware** (`docs/g2-acceptance.md`, `docs/service-install.md` § "Windows service dashboard and owner-session profile (ADR 0086)"). Steps marked **[Admin / UAC]** require an **elevated** prompt under the **same owner login** so `TokenUser` equals `--owner-sid` (`docs/adr/0086-windows-service-dashboard-and-owner-worker.md` § "PR 2 config shape (as built)" & § "PR 6 (as built)", `crates/arxd/src/service/owner_cli.rs:528-543`).

> **First-install only:** Use Step 4.1–4.3 only when no `arxd` SCM service, `C:\Program Files\Arxcovo`, or `C:\ProgramData\Arxcovo` exists. If a previous test install already exists on this PC, stop and use **Step 4.4 (Retained-State Restart, Re-Pin & Recovery)** below.

#### Step 4.1 — Read-only clean-state preflight (fail on inconclusive errors) **[Unelevated]**

**Sources:** `tools/acceptance/g2/owner-batch.ps1:264-266, 398-401`, `docs/g2-acceptance.md:92-100`.

Every check below uses `-ErrorAction Stop` (never `SilentlyContinue`) so an inconclusive CIM or TCP query halts immediately. The port check enumerates **all** IPv4 and IPv6 listeners on `47613` (including wildcard `0.0.0.0` / `::` binds):

```powershell
$ErrorActionPreference = 'Stop'
$svc = Get-CimInstance -ClassName Win32_Service -Filter "Name = 'arxd'" -OperationTimeoutSec 5 -ErrorAction Stop
if ($null -ne $svc) { throw 'SCM service arxd already exists; stop and inspect or use Step 4.4' }

if ((Test-Path -LiteralPath 'C:\Program Files\Arxcovo') -or (Test-Path -LiteralPath 'C:\ProgramData\Arxcovo')) {
    throw 'Existing C:\Program Files\Arxcovo or C:\ProgramData\Arxcovo found; stop and inspect'
}

$listeners = @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -Filter "LocalPort = 47613 AND State = 2" -OperationTimeoutSec 5 -ErrorAction Stop)
if ($listeners.Count -ne 0) {
    throw "Port 47613 is already bound across IPv4/IPv6 (count=$($listeners.Count)); stop and inspect"
}
'CLEAN_FIRST_INSTALL_PREFLIGHT_PASS'
```

#### Step 4.2 — Verified staging, install, configure, password & start via the pinned G2 runbook **[Admin / UAC via G2 batch]**

**Sources:** `docs/g2-acceptance.md` § "Medium preparation" & § "Owner-approved elevation batches", `tools/acceptance/g2/collect.ps1`, `tools/acceptance/g2/launch-owner.ps1`, `tools/acceptance/g2/owner-batch.ps1:21-25, 220-252, 268-281, 368-430`, `docs/service-install.md` § "Windows service dashboard and owner-session profile (ADR 0086)".

Use the checked-in [G2 Medium preparation and Install batch](g2-acceptance.md#medium-preparation) from the pinned checkout. Start with a fresh owner-controlled `D:\Temp\arx-g2-pr7\release`. Stop if it contains artifacts from another run. Stage the unelevated build output as `release\arxd.exe`, `release\dashboard\` (from `ui\dist`), and `release\dashboard-manifest.json`. Check the staged files against the Step 3 receipt and retain that original receipt separately. In the G2 snippets, `$root` names `D:\Temp\arx-g2-pr7`. In this kit, it names `D:\ArxcovoOwnerTest`.

1. Use the Step 3 `SourceCommit`, `BinarySha256`, and `UiManifestSha256` for the G2 collection. Use the G2 runbook's batch hash and an unused 12-digit lowercase hex run ID. Use the observer ACL setup and require `G2_CAPTURED Preflight`. Prepare `D:\ArxcovoData\work` as the owner workspace and set `$toolPath` to the owner's reviewed tool PATH as described in the Windows install guide.
2. Use the G2 setup command to produce a new `$env:USERPROFILE\.arxcovo\g2-client.json` in the owner's unelevated console. Keep the registration variable and client file local. Use that same file in Step 7.
3. Follow [Owner-approved elevation batches](g2-acceptance.md#owner-approved-elevation-batches) and [First batch and started smoke](g2-acceptance.md#first-batch-and-started-smoke) for the Install action. Pass `RunId`, `BatchSha256`, `BinarySha256`, and `UiManifestSha256` in `@launch` and pass `Workspace`, `ToolPath`, and `Registration` separately. Use the standard profile and omit the optional VM fixture for the baseline. The batch authenticates its inputs, stages the protected dashboard tree, configures the owner profile, and prompts for the dashboard password. At `G2_WAIT initial-denial`, perform the documented Medium credential-refusal check, then signal success. The batch starts the service and reports `G2_SUPERVISOR_ATTRIBUTED` before waiting at `initial-complete`.
4. Finish the Started checks and signals in the G2 runbook, including Step 4.3 here before entering the browser password. Require the Install batch collector to exit successfully. Record an unavailable second-account check as unverified. Reboot, rotation and recovery are separate G2 acceptance tasks.

#### Step 4.3 — Full post-start image, session, and endpoint attribution (required before password entry) **[Admin + Unelevated]**

**Sources:** `tools/acceptance/g2/owner-batch.ps1:268-281`, `docs/g2-acceptance.md:199-203, 248-253`, `docs/service-install.md` § "PR 7 owner-present checks" item 2.

Before entering your dashboard password at `http://127.0.0.1:47613/`, confirm that the running SCM `arxd` process matches your pinned binary hash, runs in Session 0 as `S-1-5-18` (SYSTEM), and owns the sole `127.0.0.1:47613` listener. Run in an **elevated** shell (replacing `<BINARY_SHA256>` with your Step 3 receipt):

```powershell
$ErrorActionPreference = 'Stop'
$arxd = 'C:\Program Files\Arxcovo\arxd.exe'
$expectedBinSha = '<BINARY_SHA256>'

if ((Get-FileHash -Algorithm SHA256 -LiteralPath $arxd).Hash.ToLowerInvariant() -cne $expectedBinSha) {
    throw 'Installed arxd.exe SHA-256 does not match build receipt'
}
$svc = Get-CimInstance -ClassName Win32_Service -Filter "Name = 'arxd'" -OperationTimeoutSec 5 -ErrorAction Stop
if (-not $svc -or $svc.State -ne 'Running' -or $svc.ProcessId -le 0 -or $svc.PathName -ine ('"{0}" service run' -f $arxd)) {
    throw 'SCM service arxd is not Running with the expected fixed PathName'
}
$proc = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $($svc.ProcessId)" -OperationTimeoutSec 5 -ErrorAction Stop
$ownerSid = Invoke-CimMethod -InputObject $proc -MethodName GetOwnerSid -OperationTimeoutSec 5 -ErrorAction Stop
$listeners = @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -Filter "LocalAddress = '127.0.0.1' AND LocalPort = 47613 AND State = 2" -OperationTimeoutSec 5 -ErrorAction Stop)
if ($proc.ExecutablePath -ine $arxd -or $proc.SessionId -ne 0 -or $ownerSid.ReturnValue -ne 0 -or $ownerSid.Sid -cne 'S-1-5-18' -or $listeners.Count -ne 1 -or $listeners[0].OwningProcess -ne $svc.ProcessId) {
    throw 'Service image, Session 0, SYSTEM identity, or listener PID attribution failed'
}
'INSTALLED_SERVICE_ATTRIBUTED_PASS'
```

You can also corroborate the running PID unelevated:

```powershell
$ErrorActionPreference = 'Stop'
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
& $sc queryex arxd
if ($LASTEXITCODE -ne 0) { throw "sc.exe queryex failed (exit $LASTEXITCODE)" }
Get-NetTCPConnection -LocalAddress '127.0.0.1' -LocalPort 47613 -State Listen -ErrorAction Stop | Select-Object LocalAddress, LocalPort, State, OwningProcess
```

#### Step 4.4 — Retained-state restart, same-pin re-install, re-pin & partial-install recovery **[Admin / UAC]**

**Sources:** `docs/service-install.md:209-215, 228-234, 436-452, 477-481, 586-607`, `tools/acceptance/g2/owner-batch.ps1:264-296`.

Because `service uninstall` intentionally preserves `C:\Program Files\Arxcovo\` and `C:\ProgramData\Arxcovo\`, Step 4.1 refuses re-entry on a retained install. Follow these owned retained-state procedures instead — **stop immediately** if anything suggests a foreign or ambiguous registration (`service-foreign-registration`, unexpected `PathName`, or unrecognized binary hash):

1. **Verify ownership and old binary provenance first (read-only):** in an elevated console under the same owner login, read the retained `C:\ProgramData\Arxcovo\config\arxd.json` locally. Confirm that its `owner.identity` matches the current login's SID. Keep the config and SID out of reports. If `Win32_Service` (`Name = 'arxd'`) is present, its `PathName` must be `"C:\Program Files\Arxcovo\arxd.exe" service run`. In either case, the retained installed binary must hash to the previously recorded `BinarySha256`. Stop on any mismatch or failed query.
2. **Same-pin stop & start (retaining config, password, and activity DB):**

   ```powershell
   $ErrorActionPreference = 'Stop'
   $arxd = 'C:\Program Files\Arxcovo\arxd.exe'
   & $arxd service stop
   if ($LASTEXITCODE -ne 0) { throw "service stop failed (exit $LASTEXITCODE)" }
   $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name = 'arxd'" -OperationTimeoutSec 5 -ErrorAction Stop
   if (-not $svc -or $svc.State -ne 'Stopped' -or $svc.ProcessId -ne 0 -or $svc.ExitCode -ne 0 -or $svc.ServiceSpecificExitCode -ne 0) {
       throw 'Clean stopped verification failed'
   }
   & $arxd service start
   if ($LASTEXITCODE -ne 0) { throw "service start failed (exit $LASTEXITCODE)" }
   ```

   Then re-run **Step 4.3** attribution before opening the dashboard. After a documented uninstall of this same installation, run `service install` with the verified retained binary instead of `service stop`, require exit 0, and continue with `service start`.
3. **Controlled re-pin / upgrade on retained state** (after accepting a coordinator re-pin proposal with green `main` SHA, CI run, and changelog — `docs/v1-feedback.md`):
   - Check out the new SHA in `D:\ArxcovoOwnerTest\src`, run Step 1 and Step 3, and record the new `BinarySha256` and `UiManifestSha256`.
   - Require a successful exit for each native command in this sequence. With the **old** pinned binary, run `& 'C:\Program Files\Arxcovo\arxd.exe' service stop` and confirm clean stopped state (above). If a known upgrade changes the verified registration, run `& 'C:\Program Files\Arxcovo\arxd.exe' service uninstall` using the **old** binary while keeping `C:\ProgramData\Arxcovo\` intact (`docs/service-install.md:448-452`).
   - Move the old `C:\Program Files\Arxcovo\dashboard` out of `C:\Program Files\Arxcovo\` (e.g., to a timestamped backup folder outside `C:\Program Files\Arxcovo`) before staging the verified replacement `dashboard` tree (`docs/service-install.md:213-215`).
   - Replace `C:\Program Files\Arxcovo\arxd.exe` by copying the verified new binary (so it inherits the protected ACL) and confirm its hash matches the new `BinarySha256`.
   - Stage and verify the new `dashboard` tree with the same `UiManifestSha256`, ACL, owner, reparse, and single-hardlink checks as Step 4.2, then run `& 'C:\Program Files\Arxcovo\arxd.exe' service install` (safe while stopped; preserves `arxd.json`, `dashboard-owner.phc`, and `activity.sqlite3`), re-run `service configure` only if settings changed, run `service start`, and re-run **Step 4.3** with the new `BinarySha256` before resuming testing.
4. **Partial install or partial start recovery (`docs/service-install.md:436-447, 477-481`):**
   - If `service install` was interrupted partway, re-running `& 'C:\Program Files\Arxcovo\arxd.exe' service install` while stopped finishes registration without changing retained config or activity history.
   - If `service start` failed partway (leaving automatic boot intent while `service status` reports `stopped` or `failed`), fix the cause and run `service stop` or `service start` again to settle boot intent.

### 5. Foreground `current_user` sequences (M2 relay, M6 dashboard & direct M5/VM client)

**Privilege:** Unelevated PowerShell **7.4+** (run the Step 1 D: scratch prelude in every shell first).

**Sources:** `docs/m2-acceptance.md:21, 74-135`, `tools/acceptance/m2/prepare-owner.ps1:4-19, 261-334`, `tools/acceptance/m2/acceptance-stdio.py:22, 228-283, 367-385`, `docs/dashboard-api.md` § "Authentication: local owner password", `docs/windows-execution-accounts.md`.

#### Route 5A — Verified M2 acceptance relay sequence (one-shot M2 evidence; **unverified on real hardware**)

`prepare-owner.ps1` requires D: scratch (`TMP`, `TEMP`, `CARGO_HOME`, `CARGO_TARGET_DIR`) and creates a **fresh** session directory each run (`prepare-owner.ps1:261-289`). Use a new `$session` path for every repeat run.

1. **Prepare the session (Console 1, unelevated, after Step 1 prelude):**

   ```powershell
   $ErrorActionPreference = 'Stop'
   $session = 'D:\ArxcovoOwnerTest\session-m2-01'
   & 'D:\ArxcovoOwnerTest\src\tools\acceptance\m2\prepare-owner.ps1' `
     -ArxExe 'D:\ArxcovoOwnerTest\target\release\arxd.exe' `
     -ArxRelay 'D:\ArxcovoOwnerTest\src\tools\acceptance\m2\acceptance-stdio.py' `
     -ArxSession $session `
     -ArxDist 'D:\ArxcovoOwnerTest\src\ui\dist'
   if ($LASTEXITCODE -ne 0) { throw "prepare-owner.ps1 failed (exit $LASTEXITCODE)" }
   ```

   Expect `Private owner session and M2/M6 configs created.`

2. **Start the M2 foreground daemon (Console 1 — keep running until step 4):**

   ```powershell
   $ErrorActionPreference = 'Stop'
   & 'D:\ArxcovoOwnerTest\target\release\arxd.exe' --config (Join-Path $session 'private\m2-daemon.json')
   if ($LASTEXITCODE -ne 0) { throw "m2-daemon exited with code $LASTEXITCODE" }
   ```

3. **Run the one-shot M2 relay via Claude Code (Console 2, unelevated, after Step 1 prelude):**

   `acceptance-stdio.py` restricts MCP calls to `list_hosts({})`, exactly one `run_command` (`cargo --version`, `timeout_s: 10`, `output_bytes: 4096`), and `list_activity` (`limit: 20` or `activity_id` only; it rejects `source: vault`) (`tools/acceptance/m2/acceptance-stdio.py:273-282`). Set `$claude` to the absolute path of your Claude Code executable, clear ambient API-key/alternate-provider variables in this window, set `CLAUDE_CONFIG_DIR` and cwd to `claude-work`, launch, accept workspace trust for `claude-work` only, confirm `/mcp` shows `arxcovo-owner` connected, run the M2 prompt from `docs/m2-acceptance.md:92-98`, and finish with `/exit` so the relay cleanly flushes `evidence\m2-mcp.jsonl` (`docs/m2-acceptance.md:74-116`):

   ```powershell
   $ErrorActionPreference = 'Stop'
   $session = 'D:\ArxcovoOwnerTest\session-m2-01'
   $claude = '<C:\Path\To\claude.exe>'

   Remove-Item Env:ANTHROPIC_API_KEY, Env:ANTHROPIC_AUTH_TOKEN, Env:ANTHROPIC_BASE_URL, Env:CLAUDE_CODE_USE_BEDROCK, Env:CLAUDE_CODE_USE_VERTEX -ErrorAction SilentlyContinue
   $env:CLAUDE_CONFIG_DIR = Join-Path $session 'claude-config'
   Set-Location -LiteralPath (Join-Path $session 'claude-work')

   & $claude --strict-mcp-config --mcp-config (Join-Path $session 'claude-work\.mcp.json') --tools '' --permission-mode default --no-chrome
   if ($LASTEXITCODE -ne 0) { throw "Claude exited with code $LASTEXITCODE" }
   ```

4. **Stop `m2-daemon.json` with Ctrl+C (Console 1), then verify the stopped database (Console 2):**

   Extract the exact Python executable captured by `prepare-owner.ps1` and run `--verify` (`docs/m2-acceptance.md:117-127`):

   ```powershell
   $ErrorActionPreference = 'Stop'
   $session = 'D:\ArxcovoOwnerTest\session-m2-01'
   $rowId = 2 # replace with your confirmed integer row ID from list_activity
   $mcpCfg = Get-Content -LiteralPath (Join-Path $session 'claude-work\.mcp.json') -Raw | ConvertFrom-Json
   $python = $mcpCfg.mcpServers.'arxcovo-owner'.command

   & $python -I -B 'D:\ArxcovoOwnerTest\src\tools\acceptance\m2\acceptance-stdio.py' `
     --verify $rowId `
     --database (Join-Path $session 'state\activity.sqlite3')
   if ($LASTEXITCODE -ne 0) { throw "M2 durable verify failed (exit $LASTEXITCODE)" }
   ```

   Expect `PASS durable M2 row <ID>`.

#### Route 5B — Foreground dashboard (`m6-daemon.json`, port `47623`) with endpoint attribution

After finishing Route 5A and stopping its daemon, use that session's generated `m6-daemon.json`. For a dashboard-only test, run Route 5A step 1 with a fresh session path and use the same path in both consoles. Before launching `m6-daemon.json`, confirm port `47623` is free across both IPv4 and IPv6, provision the state password while stopped, start the daemon, **attribute the `127.0.0.1:47623` listener to your exact foreground `arxd.exe` PID before entering the password**, and run local tool discovery so the terminal offers `cargo`:

```powershell
$ErrorActionPreference = 'Stop'
$session = 'D:\ArxcovoOwnerTest\session-m2-01'
$arxdFg = 'D:\ArxcovoOwnerTest\target\release\arxd.exe'

# 1. Confirm port 47623 has zero listeners across IPv4/IPv6 before start (fail on inconclusive errors):
$busy = @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -Filter "LocalPort = 47623 AND State = 2" -OperationTimeoutSec 5 -ErrorAction Stop)
if ($busy.Count -ne 0) { throw "Port 47623 already has $($busy.Count) listener(s); stop and inspect" }

# 2. Provision foreground dashboard password while stopped:
& $arxdFg dashboard-password --state-dir (Join-Path $session 'state')
if ($LASTEXITCODE -ne 0) { throw "dashboard-password failed (exit $LASTEXITCODE)" }

# 3. Start m6-daemon.json in this console (keep running):
& $arxdFg --config (Join-Path $session 'private\m6-daemon.json')
if ($LASTEXITCODE -ne 0) { throw "m6-daemon exited with code $LASTEXITCODE" }
```

In Console 2 (unelevated, after Step 1 prelude), attribute the foreground HTTP listener **before** opening `http://localhost:47623/` or typing your password, then run local tool discovery using the captured Python executable:

```powershell
$ErrorActionPreference = 'Stop'
$session = 'D:\ArxcovoOwnerTest\session-m2-01'
$arxdFg = 'D:\ArxcovoOwnerTest\target\release\arxd.exe'
$mySid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$expectedBinSha = '<BINARY_SHA256>' # Step 3 receipt
$expectedConfig = Join-Path $session 'private\m6-daemon.json'

$listeners = @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -Filter "LocalPort = 47623 AND State = 2" -OperationTimeoutSec 5 -ErrorAction Stop)
if ($listeners.Count -ne 1 -or $listeners[0].LocalAddress -cne '127.0.0.1') { throw "Expected 1 listener on 127.0.0.1:47623, found $($listeners.Count)" }
$fgProc = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $($listeners[0].OwningProcess)" -OperationTimeoutSec 5 -ErrorAction Stop
$fgOwner = Invoke-CimMethod -InputObject $fgProc -MethodName GetOwnerSid -OperationTimeoutSec 5 -ErrorAction Stop
$expectedCommand = '^"?' + [regex]::Escape($arxdFg) + '"?\s+--config\s+"?' + [regex]::Escape($expectedConfig) + '"?$'
if ($fgProc.ExecutablePath -ine $arxdFg -or $fgProc.CommandLine -inotmatch $expectedCommand -or
    $fgOwner.ReturnValue -ne 0 -or $fgOwner.Sid -cne $mySid -or
    (Get-FileHash -Algorithm SHA256 -LiteralPath $arxdFg).Hash.ToLowerInvariant() -cne $expectedBinSha) {
    throw 'Foreground 127.0.0.1:47623 listener does not belong to your pinned arxd.exe process'
}
'FOREGROUND_DASHBOARD_ATTRIBUTED_PASS'

$mcpCfg = Get-Content -LiteralPath (Join-Path $session 'claude-work\.mcp.json') -Raw | ConvertFrom-Json
$python = $mcpCfg.mcpServers.'arxcovo-owner'.command
& $python -I -B 'D:\ArxcovoOwnerTest\src\tools\acceptance\m2\acceptance-stdio.py' `
  --discover `
  --arxd $arxdFg `
  --client-config (Join-Path $session 'private\client.json')
if ($LASTEXITCODE -ne 0) { throw "Local discovery failed (exit $LASTEXITCODE)" }
```

Expect `FOREGROUND_DASHBOARD_ATTRIBUTED_PASS` and `Local discovery succeeded. Cargo found under current_user.` (`docs/m2-acceptance.md:128-135`), then open `http://localhost:47623/`.

#### Route 5C — Separate direct authenticated foreground MCP client (for M5 vault and direct M4/Static probes)

Because the M2 relay (`acceptance-stdio.py`) filters tools down to three M2 calls and rejects `list_activity({"source":"vault"})` (`tools/acceptance/m2/acceptance-stdio.py:273-282`), use a **separate direct client** launching `arxd.exe mcp-stdio --client-config <foreground-client.json>` directly (with the owner-SID-pinned `private\client.json` from a foreground session — never the installed service's `S-1-5-18` client file):

```powershell
$ErrorActionPreference = 'Stop'
$session = 'D:\ArxcovoOwnerTest\session-m2-01'
$directWork = Join-Path $session 'claude-work-direct'
$directCfg = Join-Path $session 'claude-config-direct'
New-Item -ItemType Directory -Force -Path $directWork, $directCfg | Out-Null

$directMcp = @{
    mcpServers = @{
        'arxcovo-direct' = @{
            type = 'stdio'
            command = 'D:\ArxcovoOwnerTest\target\release\arxd.exe'
            args = @('mcp-stdio', '--client-config', (Join-Path $session 'private\client.json'))
        }
    }
}
$directMcp | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $directWork '.mcp.json') -Encoding utf8NoBOM

$claude = '<C:\Path\To\claude.exe>'
Remove-Item Env:ANTHROPIC_API_KEY, Env:ANTHROPIC_AUTH_TOKEN, Env:ANTHROPIC_BASE_URL, Env:CLAUDE_CODE_USE_BEDROCK, Env:CLAUDE_CODE_USE_VERTEX -ErrorAction SilentlyContinue
$env:CLAUDE_CONFIG_DIR = $directCfg
Set-Location -LiteralPath $directWork
& $claude --strict-mcp-config --mcp-config (Join-Path $directWork '.mcp.json') --tools '' --permission-mode default --no-chrome
if ($LASTEXITCODE -ne 0) { throw "Direct Claude client exited with code $LASTEXITCODE" }
```

This direct client exposes the full foreground `Inventory` toolset (including `template_tools`, `vault_*`, and `list_activity({"source":"vault"})` when connected to `m2-daemon.json`/`m6-daemon.json`, or the 29 VM tools + vault tools when connected to a separate foreground `test_vms` daemon profile with its own owner-SID-pinned client file).

### 6. Where data lives, disk caps, and reserves

**Sources:** `crates/arxd/src/service/layout.rs:78-89, 164-172`, `docs/dev-host-setup.md` § "Owner update 2026-11-23" & § "Native qualification runbook", `docs/dev-scratch.md`, `docs/adr/0084-owner-gate-decisions-2026-11-29.md` § "Decision", `docs/adr/0086-windows-service-dashboard-and-owner-worker.md`.

| Location | Purpose | Custody / notes |
| --- | --- | --- |
| `D:\ArxcovoOwnerTest\src`, `\target`, `\tmp`, `\release` | Owner-only pinned source checkout, release build output, receipt manifest, and scratch | Never touched by Ratchet agents (`docs/v1-feedback.md`) |
| `C:\Program Files\Arxcovo\arxd.exe` | Fixed installed Windows service binary | Protected ACL (`SYSTEM`/`Administrators` Full, `Users` RX) |
| `C:\Program Files\Arxcovo\dashboard\` | Fixed installed dashboard UI asset snapshot | Per-object integrity checked at install/start (`ADR 0086`) |
| `C:\ProgramData\Arxcovo\config\arxd.json` | Protected service configuration (`arxd-service/1`) | `SYSTEM`-owned protected DACL; do not edit by hand |
| `C:\ProgramData\Arxcovo\state\activity.sqlite3` | Service durable activity database (plus `activity.lock`) | `SYSTEM`-owned protected DACL |
| `C:\ProgramData\Arxcovo\state\dashboard\` | `dashboard-owner.phc` (Argon2id hash) & `dashboard-owner.lock` | `SYSTEM`/`Administrators` only; Medium access denied |
| `\\.\pipe\arxcovo-arxd` | Installed service local MCP named pipe | LocalSystem server identity (`S-1-5-18`) |
| `$env:USERPROFILE\.arxcovo\g2-client.json` | Private MCP client credential file (installed service) | Created unelevated; owner-private; never commit or share |
| `D:\ArxcovoData\` | Workspaces (`work\`), portable QEMU (`qemu\11.1.3\`), VM stores, backups, qualification evidence | Owner data root on D:; frozen `qualify\` and `qualify-static\` folders stay untouched unless running M4/G3 |

**Disk caps and host reserves:**
- **M4 TEST aggregate disk cap:** **200 GiB** across templates, clones, snapshots, and temp files (`docs/dev-host-setup.md` § "Native qualification runbook" step 2).
- **G3 static/Docker volume cap:** **270 GiB** approved for fresh G3 qualification volumes (`docs/adr/0084-owner-gate-decisions-2026-11-29.md` § "Decision" item 3).
- **Free-space floors:** Keep at least **50 GiB free on D:** and at least **20 GB free on C:** before large builds (`docs/dev-host-setup.md` step 2, `docs/dev-scratch.md`).
- **Owner CPU/RAM reserve:** **16 GiB RAM** and **half of logical CPUs** reserved for the owner (initial M4 trial envelope: at most 1 running VM, <= 8 GiB RAM, <= 4 vCPUs; G3 native qualifiers default to 23 GiB free RAM or 16 GiB with a pinned waiver — `docs/dev-host-setup.md` step 2, `docs/g3-staging-run-sheet.md` § "Native TEST and Docker RAM floor").

### 7. Connect an MCP client to the installed service (`mcp-stdio`)

**Privilege:** Unelevated.

**Sources:** `crates/arxd/src/main.rs:61-66, 155-159`, `crates/arxd/src/service/owner_cli.rs:179-183`, `docs/service-install.md` § "Manual M2 acceptance" step 3.

The stdio bridge entry point verified in `crates/arxd/src/main.rs:61-66` is exact:

```powershell
$clientPath = Join-Path $env:USERPROFILE '.arxcovo\g2-client.json'
& 'C:\Program Files\Arxcovo\arxd.exe' mcp-stdio --client-config $clientPath
if ($LASTEXITCODE -ne 0) { throw "mcp-stdio exited with code $LASTEXITCODE" }
```

To register the installed service with Claude Code (unelevated PowerShell):

```powershell
$ErrorActionPreference = 'Stop'
$clientPath = Join-Path $env:USERPROFILE '.arxcovo\g2-client.json'
claude mcp add --scope user arxcovo -- "C:\Program Files\Arxcovo\arxd.exe" mcp-stdio --client-config $clientPath
if ($LASTEXITCODE -ne 0) { throw "claude mcp add failed (exit $LASTEXITCODE)" }
```

> **Verification note:** `arxd mcp-stdio --client-config FILE` and all MCP tool schemas are verified from `crates/arxd/src/main.rs` and `crates/arxd/src/mcp.rs`; the `claude mcp add` CLI syntax comes from `docs/service-install.md` § "Manual M2 acceptance" step 3 and is not verified against this PC's installed Claude CLI build. For foreground MCP, use Route 5A (M2 relay) or Route 5C (direct client) above.

### 8. Check status (read-only)

**Sources:** `crates/arxd/src/service/owner_cli.rs:172, 574-579`, `crates/arxd/src/service/owner_scm.rs:42-51`, `crates/arxd/src/service/owner_windows.rs:340-341, 738`, `docs/g2-acceptance.md`.

- **Elevated status via `arxd` [Admin / UAC]:**

  ```powershell
  $ErrorActionPreference = 'Stop'
  & 'C:\Program Files\Arxcovo\arxd.exe' service status
  if ($LASTEXITCODE -ne 0) { throw "service status failed (exit $LASTEXITCODE)" }
  ```

  Prints one fixed token: `not-installed`, `stopped`, `starting`, `running`, `stopping`, or `failed`. On Windows, the six owner lifecycle/configuration verbs (`service install`, `configure`, `start`, `stop`, `status`, `uninstall`) and `service dashboard-password` require elevation and return `arxd: service-owner-required` (exit 4) if run unelevated. (`service run` is the SCM entry point, and `service cluster-config` returns `arxd: cluster-config-unsupported` on Windows before elevation.)

- **Unelevated status via Windows tools [Unelevated]:**

  ```powershell
  $ErrorActionPreference = 'Stop'
  $sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
  & $sc queryex arxd
  if ($LASTEXITCODE -ne 0) { throw "sc.exe queryex failed (exit $LASTEXITCODE)" }
  & $sc qc arxd
  if ($LASTEXITCODE -ne 0) { throw "sc.exe qc failed (exit $LASTEXITCODE)" }
  Get-NetTCPConnection -LocalAddress '127.0.0.1' -LocalPort 47613 -State Listen -ErrorAction Stop | Select-Object LocalAddress, LocalPort, State, OwningProcess
  ```

- **Live MCP check [Unelevated]:** invoke `list_hosts` with `{}` over MCP and inspect `execution.available` and `execution.reason`.

### 9. Uninstall cleanly (and what uninstall preserves)

**Privilege:** **[Admin / UAC]**.

**Sources:** `crates/arxd/src/service/owner_cli.rs:173, 580-587`, `docs/service-install.md:228-234, 586-607`.

Complete the Step 4.4 ownership and old-binary verification before uninstalling.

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
- `$env:USERPROFILE\.arxcovo\g2-client.json`
- `D:\ArxcovoData\` and `D:\ArxcovoOwnerTest\`

Preserve those retained roots and credentials for normal teardown; use **Step 4.4** to re-install or re-pin on retained state. For a deliberate reset or profile migration (for example changing the configured owner SID or switching profiles), first confirm the retained files belong to this test install, preserve any activity history or data you want to keep, and follow the Windows profile migration instructions in `docs/service-install.md` (§ "Windows service dashboard and owner-session profile (ADR 0086)" & § "Uninstall"). If anything suggests a foreign or pre-existing installation, stop and inspect before deleting anything.

### 10. What NOT to touch

**Sources:** `AGENTS.md`, `docs/KICKOFF.md` § "Development environment rules", `docs/dev-host-setup.md`, `docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/g2-acceptance.md`, `docs/g3-staging-run-sheet.md`.

- **`D:\Code\LabManager`** — old Lab Manager source, installed app, and state (read-only reference at most; never modify or stop).
- **Hyper-V VM `agent-windows-test`** and any other existing VMs or host Hyper-V / hypervisor settings (additive changes only).
- **Windows ICS / `SharedAccess`** and host network routing outside a controlled qualification run.
- **Frozen M4 and static staging artifacts:** `D:\Temp\arx-m4-stage\*`, `D:\ArxcovoData\qualify\bin\*`, `D:\ArxcovoData\qualify\stage\*`, and `D:\ArxcovoData\qualify-static\bin\*` (leave intact unless intentionally running the deferred M4/G3 runbooks).
- **Ratchet agent scratch folders** under `D:\Temp\arx-*`.

---

## (b) Owner Test Checklist

Covers every v1 acceptance journey from `docs/KICKOFF.md` and `docs/adr/0058-v1-scope-static-vms-and-cloudflare.md`, including the technical safety fences you should observe refusing. Re-apply the Step 1 D: scratch prelude in every new test shell before running local tests or commands.

**Arxcovo technical safety fences (no Arxcovo product approval flows — `AGENTS.md`, `docs/KICKOFF.md`):**
- Disallowed Arxcovo product actions return an immediate typed refusal rather than an Arxcovo approval queue (external OS-level Windows UAC prompts and Claude Code client tool-permission prompts are OS/client boundaries, not Arxcovo product approvals).
- Agents cannot delete static VMs or backups: no delete MCP tool exists for them in `tools/list`; foreground `static_vm_delete`/`vm_delete` refuse with `static_delete_forbidden`, `compose_backup_delete` refuses with `static_backup_delete_forbidden`, and `vm_snapshot_delete` refuses static restore points/backups with `static_backup_delete_forbidden` (`crates/arxd/src/mcp/vm/delete_fence.rs:5-14`, `crates/arxd/src/store/vm_snapshot.rs:298-322`, `docs/adr/0058-v1-scope-static-vms-and-cloudflare.md`).
- Public publishing defaults OFF (`test_vms.allow_agent_public_sites: false`) and refuses `publish_site` with `public_sites_disabled` (`crates/arxd/src/mcp/vm.rs:167`, `crates/arxd/src/mcp/vm/mutation.rs:83-87`).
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
| M1.1 | Verify pinned commit | `git -C D:\ArxcovoOwnerTest\src rev-parse HEAD` | Prints `df94760138d25082c0d8dbaa9b57936fe0c2b94c` ([main CI run 47463252137](https://github.com/Dytschgo/arxcovo/actions/runs/47463252137) succeeded on this commit). | `[ ] Pass  [ ] Fail` |
| M1.2 | Run CI policy/tooling unit tests | From `D:\ArxcovoOwnerTest\src` (Step 1 prelude set): `python -I -B -m unittest discover -s tools/ci; if ($LASTEXITCODE -ne 0) { throw 'tools/ci failed' }` | Exits 0 (223 tests, 3 Unix-only skips on Windows). | `[ ] Pass  [ ] Fail` |
| M1.3 | Verify UI lint & unit checks | From `D:\ArxcovoOwnerTest\src` (Step 1 prelude set): `npm run lint; if ($LASTEXITCODE -ne 0) { throw 'lint failed' }; npm test; if ($LASTEXITCODE -ne 0) { throw 'ui test failed' }` | Both exit 0; no demo/stand-in data leaks into `ui\dist`. | `[ ] Pass  [ ] Fail` |

### M2 — Single host (inventory, `current_user` command, durable activity & service fences)

*Sources: `docs/KICKOFF.md` § "Scope of THIS run: v1, in order" item 2, `docs/m2-acceptance.md:74-135`, `docs/windows-execution-accounts.md`, `docs/g2-acceptance.md:223-268`, `docs/adr/0029-owner-selectable-windows-execution-account.md`, `docs/adr/0086-windows-service-dashboard-and-owner-worker.md`, `crates/arxd/src/service/owner_worker/dispatch.rs:40-63`, `tools/acceptance/m2/acceptance-stdio.py:228-283`.*

*Note: Prior owner-PC M2 evidence used the historical direct client (`docs/PROGRESS.md:1588`); the corrected relay route in M2.2–M2.4 is **unverified on real hardware** (`docs/PROGRESS.md:2432`).*

| # | What to try | Exact command / MCP call / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M2.1 | Installed service status & disarmed dispatch fence (**unverified on real hardware**) | Admin: `& 'C:\Program Files\Arxcovo\arxd.exe' service status`. Wait for a verified Ready owner worker in your active Medium session, then unelevated MCP (or `python -I -B .\tools\acceptance\g2\mcp_probe.py $client $binHash`): call `list_hosts` (`{}`) **first**; **stop before calling `run_command`** if `execution.available` is not `false` or `execution.reason` is not `owner_dispatch_unverified`. Only after that matches, call `run_command` (`{"tool":"cargo","args":["--version"],"timeout_s":2}`). | Status prints `running`. With a Ready worker, `list_hosts` reports `execution.mode: current_user`, `available: false`, `reason: owner_dispatch_unverified`, and `run_command` refuses with `owner_dispatch_unverified` (no SYSTEM fallback). Report any other worker reason separately and never accept `available: true`. If `--owner-vm-config` is enrolled, a valid VM call through the Ready worker also refuses with `owner_dispatch_unverified`; without it, VM tools are absent. | `[ ] Pass  [ ] Fail` |
| M2.2 | Foreground `current_user` host inventory via M2 relay (**unverified on real hardware**) | Follow **Route 5A** (`prepare-owner.ps1` + `m2-daemon.json` + Claude Code in `claude-work` via `.mcp.json`); verify `/mcp` shows `arxcovo-owner` connected; call `list_hosts` (`{}`). | Relay returns `inventory_observed: true` with 1 Windows host and `execution.available: true`, `mode: current_user`, `matches_current_user: true`, `integrity: medium`, `elevated: false`, `dedicated: false`, `isolation: false`, `rights_is_null: true` (`tools/acceptance/m2/acceptance-stdio.py:229-243`). | `[ ] Pass  [ ] Fail` |
| M2.3 | Foreground `current_user` build command (**unverified on real hardware** via relay) | MCP: `run_command` with `{"tool":"cargo","args":["--version"],"timeout_s":10,"output_bytes":4096}` (one-shot relay allows 1 command per session; finish with `/exit` and require clean relay exit). | **M2 relay** returns `cargo_version` (`cargo 1.95.0 ...`), `exit_code: 0`, `stop_reason: exited`, `execution_mode: current_user`, `matches_current_user: true`, `cleanup_confirmed: true` (`acceptance-stdio.py:244-252`). (**Direct client** returns `stdout` instead of `cargo_version`.) Treat any relay error as a failed run. | `[ ] Pass  [ ] Fail` |
| M2.4 | Activity feed & stopped-database durability check (**unverified on real hardware** via relay) | In the same session call `list_activity` (`{"limit":20}`), note integer `$rowId`, call `list_activity` (`{"activity_id":<ID>}`), `/exit` Claude, stop `m2-daemon.json` with Ctrl+C, then run the exact captured `$python` `--verify $rowId --database (Join-Path $session 'state\activity.sqlite3')` command from **Route 5A step 4** (checking `$LASTEXITCODE`). (Optionally restart `m2-daemon.json` and re-read `list_activity` via **Route 5C** for a live restart read-back.) | Exact lookup shows `outcome: succeeded`, `identity_mode: current_user`, `integrity_rid: 8192`, `tree_boundary: windows_job`, `identity_matches_pin: true`, `cleanup_confirmed: true`, `raw_identity_and_rights_are_null: true`; verifier exits 0 and prints `PASS durable M2 row <ID>` (`docs/m2-acceptance.md:117-127`). | `[ ] Pass  [ ] Fail` |
| M2.5 | Elevation & privilege safety fences (exact exit code & token) | Elevated: `$out = & 'C:\Program Files\Arxcovo\arxd.exe' client-config new --principal test --out D:\ArxcovoOwnerTest\tmp\bad.json 2>&1; if ($LASTEXITCODE -ne 4 -or ($out -join '') -notmatch 'arxd: client-config-elevated') { throw "Unexpected elevated result: exit=$LASTEXITCODE out=$out" }`. Unelevated: `$out = & 'C:\Program Files\Arxcovo\arxd.exe' service status 2>&1; if ($LASTEXITCODE -ne 4 -or ($out -join '') -notmatch 'arxd: service-owner-required') { throw "Unexpected unelevated result: exit=$LASTEXITCODE out=$out" }`. | First exits **4** with `arxd: client-config-elevated`; second exits **4** with `arxd: service-owner-required`. Any other exit code or token fails the check. | `[ ] Pass  [ ] Fail` |

### M3 — Multiple hosts (cluster join, mTLS, Raft, cross-host build)

*Sources: `docs/KICKOFF.md` § "Scope of THIS run: v1, in order" item 3 (line 75), `docs/PROGRESS.md:1226-1228, 1673`, `docs/host-onboarding.md` § "What works today and what does not", `crates/arxd/src/service/owner_cli.rs:188-261, 370-375, 591-593`, `crates/arxd/src/service/cluster_install.rs:86-96`.*

M3 hosted Linux acceptance already records a three-node container cluster surviving one node going offline without losing acknowledged writes and rejecting expired or reused join codes (`docs/KICKOFF.md:75`, `docs/PROGRESS.md:1226-1228, 1673`). The Windows refusal and Linux homelab preflight below are separate checks; physical multi-host onboarding remains **unverified on real hardware**.

| # | What to try | Exact command / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M3.1 | Windows fails closed on Linux-only cluster config (exact exit code & token) | Run with synthetic POSIX inputs on Windows: `$out = & 'D:\ArxcovoOwnerTest\target\release\arxd.exe' service cluster-config --role founder --out /arx/config/cluster.json --workspace /arx/work --state /arx/state --credentials /arx/credentials --wrap /arx/wrap --custody /arx/custody --history /arx/history --owner-socket /arx/run/owner.sock --peer 192.168.248.10:47614 --enrollment 192.168.248.10:47615 --operator-account operator --control-group arxcovo-control --agent-account arxagent --build-account arxbuild 2>&1; if ($LASTEXITCODE -ne 7 -or ($out -join '') -notmatch 'arxd: cluster-config-unsupported') { throw "Unexpected result: exit=$LASTEXITCODE out=$out" }` | Exits **7** with `arxd: cluster-config-unsupported`. (Missing/unrecognized flags return `arxd: usage`, exit 2; parsed invalid path/address values return `arxd: cluster-config-argument`, exit 3.) | `[ ] Pass  [ ] Fail` |
| M3.2 | Expired / reused join-code & enrollment fence tests | From `D:\ArxcovoOwnerTest\src` (Step 1 prelude set): `cargo test --locked -p arxd --lib cluster::enrollment::; if ($LASTEXITCODE -ne 0) { throw 'cluster enrollment tests failed' }` | Deterministic cluster enrollment tests pass, proving expired/reused join codes and invalid codecs are rejected. | `[ ] Pass  [ ] Fail` |
| M3.3 | Multi-host Linux cluster onboarding preflight (homelab, **unverified on real hardware**) | Follow `docs/host-onboarding.md` § "Pre-onboarding read-only checklist" on the Linux homelab host (cluster runtime is Linux-only). | Pre-onboarding read-only checks match expected UID/GID, directory modes, and systemd >= 254 requirements; physical multi-host cluster operation stays **unverified on real hardware**. | `[ ] Pass  [ ] Fail  [ ] Deferred` |

### M4 — Windows host + QEMU/WHPX test VMs

*Sources: `docs/KICKOFF.md` § "Scope of THIS run: v1, in order" item 4, `docs/dev-host-setup.md:27-28, 448-455`, `docs/m4-acceptance.md:103-119, 153-162`, `docs/adr/0079-defer-m4-owner-host-acceptance.md`, `crates/arxd/src/mcp/vm/inventory_reads.rs:133-158, 203-209`, `crates/arxd/src/mcp/vm/selected_test.rs:679`.*

| # | What to try | Exact command / MCP call / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M4.1 | Verify reviewed QEMU payload hashes **before** executing unsigned QEMU | Verify `RECEIPT.txt` (`e0e33d3fb433c467f5f530bcb8cc8ce41bb8c3b10133bd54718915b7357b852e`), `MANIFEST.sha256` (`f1cf73c8ecae163e31467a3985fc13749aee1f12a8747756eb136108a1015759`), and every payload file in `D:\ArxcovoData\qemu\11.1.3\MANIFEST.sha256` first (`docs/dev-host-setup.md:27-28, 448-455`). **Only after all 136 payload hashes pass**, run `& 'D:\ArxcovoData\qemu\11.1.3\qemu-system-x86_64.exe' --version; if ($LASTEXITCODE -ne 0) { throw 'qemu --version failed' }` and `& 'D:\ArxcovoData\qemu\11.1.3\qemu-system-x86_64.exe' -accel help; if ($LASTEXITCODE -ne 0) { throw 'qemu -accel help failed' }`. | Receipt, manifest, and all 136 payload hashes match; QEMU reports `11.1.3` and `-accel help` lists `whpx` (confirms WHPX support in the binary only; real guest boot remains **unverified on real hardware**). | `[ ] Pass  [ ] Fail` |
| M4.2 | Unqualified VM catalog capability & deterministic launch-refusal fence | On a separate direct foreground `test_vms` client (Route 5C against an unqualified `test_vms` fixture), call `vm_catalog` (`{}`). For deterministic unqualified launch refusal without a live VM template, run (Step 1 prelude set): `cargo test --locked -p arxd --lib absent_and_unverified_opt_in_refuse_foreground_admission_without_charge; if ($LASTEXITCODE -ne 0) { throw 'admission refusal test failed' }` (`crates/arxd/src/mcp/vm/selected_test.rs:679`). | `vm_catalog({})` returns `ok: true` with `capability.available: false` and native refusal such as `qualification_missing`. (Driver tokens `admission_closed`, `daemon_qualification_evidence_unavailable`, and `windows_boot_evidence_unavailable` belong to the M4 acceptance driver — report separately.) Deterministic test exits 0 on Windows x64, proving unqualified admission refuses with zero charge. | `[ ] Pass  [ ] Fail` |
| M4.3 | Deterministic M4 acceptance client, custody & ledger suite | From `D:\ArxcovoOwnerTest\src` (Step 1 prelude set): `cargo test --locked -p arxd --test m4_acceptance; if ($LASTEXITCODE -ne 0) { throw 'm4_acceptance failed' }` (non-ignored checks; launches no QEMU) | Exits 0; verifies M4 acceptance client, schema, custody, and lease guards. | `[ ] Pass  [ ] Fail` |
| M4.4 | Full live Windows 11 + Ubuntu test VM journey (**accepted as deferred**, **unverified on real hardware**) | Only after completing Steps 3–5 qualification, preparing a private `ARX_M4_ACCEPTANCE_PLAN`, and ensuring an active, unlocked idle console (~5 h): `$env:ARX_M4_ACCEPTANCE_PLAN = '<private-plan.json>'; cargo test --locked -p arxd --test m4_acceptance -j 4 -- owner::owner_host_m4 --exact --ignored --nocapture; if ($LASTEXITCODE -ne 0) { throw 'owner_host_m4 failed' }` (`docs/m4-acceptance.md:103-119`) | Builds/selects both goldens, runs scripts, breaks Ubuntu marker (exit 7), restores snapshot, and confirms lease expiry cleanup. | `[ ] Pass  [ ] Fail  [ ] Deferred` |

### M5 — Script vault & templates over MCP (use Route 5C direct client, NOT the M2 relay)

*Sources: `docs/KICKOFF.md` § "Scope of THIS run: v1, in order" item 5 (line 82), `docs/m5-acceptance.md:61-86, 111-122`, `docs/adr/0057-script-vault.md`, `crates/arxd/src/vault/mcp.rs`, `crates/arxd/src/vault/store.rs:241-290, 465-466`, `crates/arxd/src/vault/read.rs:13-23, 75-146`, `crates/arxd/src/vm/model.rs:17-39`.*

| # | What to try | Exact command / MCP call / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M5.1 | Read declared template tool inventory | Direct foreground MCP (**Route 5C**): `template_tools` with `{}` | Returns Ubuntu recipe declared tools (`["arx-guest"]`) and Windows `recipe_unavailable` (`crates/arxd/src/vault/mcp.rs:186-192`). | `[ ] Pass  [ ] Fail` |
| M5.2 | Add, read back, list, and audit an immutable draft script | Generate a fresh timestamped `request_id` (`<ts16-rand16-hex>`). Call `vault_add_version` (`{"os":"ubuntu","name":"owner-smoke","script":"exit 0","request_id":"<ts16-rand16-hex>"}`), then `vault_get` (`{"version_id":"<version_id>"}`), then `vault_list` (`{}` — follow `next_cursor` if `owner-smoke` is past page 1), then `list_activity` (`{"source":"vault"}`). | `vault_add_version` returns `ok: true`, `operation_id`, and `version_id`. `vault_get` confirms that exact `version_id` with `state: "draft"`. `vault_list` shows `owner-smoke` (with `script_id` and optional `active_version_id`). `list_activity({"source":"vault"})` contains the audit row matching that exact `operation_id` and `version_id` (no delete tool exists in MCP — `ADR 0057`). | `[ ] Pass  [ ] Fail` |
| M5.3 | Safety fence: untested draft cannot activate | Direct MCP (**Route 5C**): `vault_activate` (`{"version_id":"<version_id>","request_id":"<fresh-ts16-rand16-hex>"}`) | Refused with `pass_required` (`docs/m5-acceptance.md`). | `[ ] Pass  [ ] Fail` |
| M5.4 | Safety fence: throwaway-VM test & deferred live broken-script acceptance | Direct MCP (**Route 5C**): `vault_test_version` (`{"version_id":"<version_id>","request_id":"<fresh-ts16-rand16-hex>"}`), and run `cargo test --locked -p arxd --test m5_acceptance; if ($LASTEXITCODE -ne 0) { throw 'm5_acceptance failed' }` (Step 1 prelude set). (Deferred live journey after M4 TEST qualification: `$env:ARX_M5_ACCEPTANCE_PLAN = '<private-m5-plan.json>'; cargo test --locked -p arxd --test m4_acceptance -j 4 -- owner::m5::owner_host_m5 --exact --ignored --nocapture`.) | On an enabled unqualified `test_vms` profile, fresh `vault_test_version` refuses with `vm_admission_closed`; on the inventory-only foreground route (`m2-daemon.json`), it has no tester and returns `unavailable`. Deterministic `m5_acceptance` exits 0. Note: the unqualified admission probe alone does not exercise the M5 journey; the deferred live acceptance must confirm a broken `exit 7` version fails testing, `vault_activate` returns `pass_required`, and the **previously activated passing version stays active** (`active_version_id` unchanged, `state: "active"`, **unverified on real hardware**). | `[ ] Pass  [ ] Fail  [ ] Deferred` |

### M6 — Dashboard (record Foreground vs. Installed Service separately)

*Sources: `docs/KICKOFF.md` § "Scope of THIS run: v1, in order" item 6, `docs/m6-acceptance.md:10-40, 260-306`, `docs/dashboard-api.md`, `docs/g2-acceptance.md:199-203, 248-270`, `ui/tests/live/playwright.live.config.ts:17-60`, `ui/tests/live/dashboard.live.ts:96-267`, `ui/src/app/views/HostDetailView.tsx:258`.*

The foreground localhost dashboard has prior acceptance evidence (`docs/PROGRESS.md:1675, 1720`). Every installed-service dashboard check below is expected from source and **unverified on real hardware**. Check the separate Foreground and Installed boxes below so a foreground pass cannot appear as an installed-service pass.

| # | What to try | Exact command / browser action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M6.1 | Endpoint attribution, login, wrong-password rejection & production bundle | Complete **Step 4.3** attribution before opening `http://127.0.0.1:47613/` (Installed service, **unverified on real hardware**), or complete **Route 5B** attribution before opening `http://localhost:47623/` (Foreground `m6-daemon.json`). Try a wrong password once, then sign in as `owner`. | No "Demo data" banner. Wrong password returns 401; valid password returns 200 and sets `__Host-arx_session` (`HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`). | Foreground: `[ ] Pass [ ] Fail`<br>Installed: `[ ] Pass [ ] Fail` |
| M6.2 | Host Origin enforcement (installed service only, **unverified on real hardware**) | Open `http://localhost:47613/` against the installed service | Refused by literal-address `Host`/`Origin` check (`ADR 0086` § "Dashboard state and credential custody"). | Installed: `[ ] Pass [ ] Fail` |
| M6.3 | Hosts, VMs, and Activity views | Navigate to Hosts, VMs, and Activity in the signed-in dashboard | Hosts shows this Windows host with `x86_64` arch badge and CPU/RAM/disk (installed service may legitimately show `"No tools discovered."`, `ui/src/app/views/HostDetailView.tsx:258`); VMs shows catalog VMs (or empty list without VM state); Activity paginates newest-first. | Foreground: `[ ] Pass [ ] Fail`<br>Installed: `[ ] Pass [ ] Fail` |
| M6.4 | Terminal and Console behavior | Open Host Terminal and (if a VM exists) VM Console | **Foreground `m6-daemon.json` (after Route 5B discovery):** Terminal runs an allowed tool (e.g. `cargo --version`) and shows bounded output/exit. **Installed service (Ready worker, unverified on real hardware):** Terminal returns HTTP 503 `owner_dashboard_isolation_unverified` (or worker's typed absence reason if absent). **Both:** Console returns HTTP 503 `unavailable` (native capture unwired). | Foreground: `[ ] Pass [ ] Fail`<br>Installed: `[ ] Pass [ ] Fail` |
| M6.5 | Sign-out & session revocation | Click Sign out, then refresh or open `/api/v1/session` | `DELETE /api/v1/session` returns 204; subsequent `GET /api/v1/session` returns 401 and UI returns to Sign in. | Foreground: `[ ] Pass [ ] Fail`<br>Installed: `[ ] Pass [ ] Fail` |
| M6.6 | Isolated live-backend Playwright suite (optional, foreground fixture only) | Run the standalone sequence below in a fresh unelevated PowerShell 7.4+ shell (sets repo cwd, Step 1 D: scratch, checks port `47624` free across IPv4/IPv6, isolates `ARX_LIVE_ROOT` & `ARX_LIVE_SHOTS`, clears ambient `ARX_LIVE_PASSWORD`/`ARX_LIVE_RUN`). | All 8 tests (`reuseExistingServer: false`) pass against their own localhost foreground fixture (including its 503 unavailable-terminal fixture check, independent of both the real foreground Cargo terminal and the installed service) and write masked screenshots to `D:\ArxcovoOwnerTest\tmp\m6-live-screenshots\`. | Fixture: `[ ] Pass [ ] Fail` |

Complete runnable sequence for **M6.6** (re-applies D: scratch and verifies port `47624` across IPv4/IPv6 before launch):

```powershell
$ErrorActionPreference = 'Stop'
# Run Step 1 D: scratch prelude first in this shell, then:
Set-Location -LiteralPath 'D:\ArxcovoOwnerTest\src'
$portBusy = @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -Filter "LocalPort = 47624 AND State = 2" -OperationTimeoutSec 5 -ErrorAction Stop)
if ($portBusy.Count -ne 0) { throw "Port 47624 is already bound across IPv4/IPv6 (count=$($portBusy.Count))" }

$env:ARX_LIVE_PORT = '47624'
$runSuffix = [guid]::NewGuid().ToString('N')
$env:ARX_LIVE_ROOT = "D:\ArxcovoOwnerTest\tmp\arx-live-dashboard-$runSuffix"
$env:ARX_LIVE_SHOTS = "D:\ArxcovoOwnerTest\tmp\m6-live-screenshots\$runSuffix"
Remove-Item Env:ARX_LIVE_PASSWORD, Env:ARX_LIVE_RUN -ErrorAction SilentlyContinue

npx playwright install --only-shell chromium
if ($LASTEXITCODE -ne 0) { throw "playwright install failed (exit $LASTEXITCODE)" }

npx playwright test --config ui/tests/live/playwright.live.config.ts
if ($LASTEXITCODE -ne 0) { throw "playwright live suite failed (exit $LASTEXITCODE)" }
```

### Static VMs (ADR 0058 & ADR 0064)

*Sources: `docs/adr/0058-v1-scope-static-vms-and-cloudflare.md`, `docs/adr/0064-v1-scope-docker-static-vm.md`, `docs/static-vm-acceptance.md`, `docs/adr/0086-windows-service-dashboard-and-owner-worker.md` § "PR 5 (as built)", `crates/arxd/src/mcp/vm.rs:155, 324, 669-701, 794-806, 1190-1199`, `crates/arxd/src/mcp/vm/delete_fence.rs:5-14`, `crates/arxd/src/vm/controller/snapshot_tests.rs:326`, `crates/arxd/src/mcp/vm/tests/snapshot_replay.rs:41, 155-190`.*

| # | What to try | Exact command / MCP call / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| SV.1 | Safety fence: agents cannot delete static VMs or backups | On a freshly created isolated foreground VM fixture (Route 5C), inspect `tools/list` and call `static_vm_delete`/`vm_delete` and `compose_backup_delete`. If a caller-owned static fixture with a restore point or settled Compose backup exists, call `vm_snapshot_delete` with `vm_id`, `snapshot_id`, and a fresh timestamped `request_id`. For deterministic fallback coverage of static snapshot-delete protection (Step 1 prelude set): `cargo test --locked -p arxd --lib foreground_snapshot_precheck_distinguishes_test_static_and_owned_compose_backup; if ($LASTEXITCODE -ne 0) { throw 'controller snapshot fence failed' }; cargo test --locked -p arxd --lib static_snapshot_keeps_origin_and_refuses_a_durable_b2_route; if ($LASTEXITCODE -ne 0) { throw 'mcp snapshot fence failed' }`. | No `static_vm_delete`, `vm_delete`, or `compose_backup_delete` tool appears in `tools/list`. Calling `static_vm_delete`/`vm_delete` returns `static_delete_forbidden`; calling `compose_backup_delete` or `vm_snapshot_delete` against a static restore point/backup returns `static_backup_delete_forbidden`. Both deterministic controller and MCP fence tests exit 0. Backup retirement is owner-CLI only (`arxd backup-retire`, `crates/arxd/src/main.rs:5-7`). | `[ ] Pass  [ ] Fail` |
| SV.2 | Unqualified static Compose admission fence | On an isolated foreground static Compose fixture with missing qualification or network proof (Route 5C), call `vm_catalog` (`{}`). | Returns `ok: true`; `capability.static_compose` (when present) reports `available: false` with MCP wire refusal `network_fence_unverified`, and the Compose recipe is withdrawn (`crates/arxd/src/mcp/vm/inventory_reads.rs:148-159`, `crates/arxd/src/mcp/vm.rs:155, 324`). | `[ ] Pass  [ ] Fail` |
| SV.3 | Deterministic static VM schema, refusal mapping & offline restore tests | From `D:\ArxcovoOwnerTest\src` (Step 1 prelude set): `cargo test --locked -p arxd --test static_vm_acceptance; if ($LASTEXITCODE -ne 0) { throw 'static_vm_acceptance failed' }` (non-ignored checks) | Exits 0; verifies deterministic schema/refusal mapping, ledger assertions, and offline backup restore verification logic. | `[ ] Pass  [ ] Fail` |
| SV.4 | Live static Ubuntu VM, Calm Life Compose deploy & offline backup restore (**accepted as deferred**, **unverified on real hardware**) | Only after M4 + Docker qualification & G3 staging: follow `docs/static-vm-acceptance.md` (`static_vm_create`, `vm_start`, `compose_deploy`, `compose_backup`, `arxd.exe backup-verify-restore --plan <restore-plan.json>`) | Static VM survives lifetime sweep, serves private HTTPS markers, `backup-verify-restore` exits 0 with `{"version":1,"code":"verified",...}`, and agent delete attempts are refused. | `[ ] Pass  [ ] Fail  [ ] Deferred` |

### Cloudflare Tunnel publishing (OFF by default — ADR 0058)

*Sources: `docs/adr/0058-v1-scope-static-vms-and-cloudflare.md`, `docs/static-vm-acceptance.md` § "Optional public tunnel journey", `scripts/seal-cloudflare-credentials.ps1`, `scripts/test-seal-cloudflare-credentials.ps1:9, 38-42, 564-566`, `crates/arxd/src/mcp/vm.rs:167, 1276-1283`, `crates/arxd/src/mcp/vm/mutation.rs:83-87`, `crates/arxd/src/mcp/vm/tests/publication_admission.rs:19-59`, `crates/arxd/tests/static_vm_acceptance/owner.rs:596-617`.*

| # | What to try | Exact command / MCP call / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| CF.1 | Safety fence: publishing stays OFF by default (isolated live probe or zero-live-effects deterministic test) | **Isolated live probe (writes a local refusal audit row):** on a fresh isolated foreground `test_vms` fixture with both `allow_agent_public_sites` and `publication` omitted, call `publish_site` with a valid 32-hex `vm_id` shape and a fresh timestamped `request_id`; on a fresh caller-owned static VM also call `publish_status` (`{"vm_id":"<id>"}`). **Zero-live-effects deterministic path (Step 1 prelude set):** `cargo test --locked -p arxd --lib cloudflare_publication_follows_foreground_policy_origin_and_dns; if ($LASTEXITCODE -ne 0) { throw 'publish policy test failed' }` plus SV.3 (`static_vm_acceptance`). | Live `publish_site` refuses with `public_sites_disabled` before qualification and records a local refusal audit row (`crates/arxd/src/mcp/vm/mutation.rs:83-87`, `vm.rs:1276-1283`); `publish_status` on a fresh caller-owned static VM returns `phase: "unpublished"`, `host_count: 0`, and `hosts: []` (`owner.rs:608-610`; full empty-SQLite-table verification runs inside the ignored live driver). Fake-backed `cloudflare_publication_follows_foreground_policy_origin_and_dns` proves default-off refusal, opt-in publish, and unpublish against fake origin/DNS; SV.3 asserts the contract/ledger pieces. | `[ ] Pass  [ ] Fail` |
| CF.2 | Synthetic DPAPI credential-sealing self-test (no real Cloudflare secrets; optional) | Unelevated, **only if you intend to let the script create and clean up temporary private `D:\ArxcovoData\tmp-seal-test-*` directories**: `pwsh -NoProfile -File D:\ArxcovoOwnerTest\src\scripts\test-seal-cloudflare-credentials.ps1; if ($LASTEXITCODE -ne 0) { throw "test-seal-cloudflare-credentials failed (exit $LASTEXITCODE)" }` (`scripts/test-seal-cloudflare-credentials.ps1:9, 38-42, 564-566`) | Exits 0 using synthetic values; confirms secrets are never taken as CLI args/env vars, active transcripts are refused, and daemon config is never edited to enable publishing. | `[ ] Pass  [ ] Fail` |
| CF.3 | Explicit opt-in publish & reversible unpublish (**accepted as deferred**, **unverified on real hardware**) | Owner-only, after SV.4 passes: seal real credentials with `scripts\seal-cloudflare-credentials.ps1`, prepare the complete separate public profile (`allow_agent_public_sites: true`) and independent witness procedure in `docs/static-vm-acceptance.md#optional-public-tunnel-journey`, and run `owner::owner_host_public_tunnel --exact --ignored` under `cargo test --locked -p arxd --test static_vm_acceptance`. | `publish_site` exposes the enrolled route, restart requires explicit republish, and `unpublish_site` stops local ingress and removes owned DNS records. | `[ ] Pass  [ ] Fail  [ ] Deferred` |

---

## (c) Deferred or Unverified on Real Hardware

Taken from `docs/PROGRESS.md`, `docs/ROADMAP.md`, and the ADRs listed below. No entry here counts as a hardware pass.

| Area | Status & source | What you will see instead |
| --- | --- | --- |
| **M2 corrected acceptance relay (`acceptance-stdio.py`)** | Implemented and unit-tested (`test_m2_relay.py`), **unverified on real hardware** (`docs/PROGRESS.md:2432`, `docs/m2-acceptance.md:8-9`). Prior M2 pass used the direct client (`docs/PROGRESS.md:1588`). | Expected from source: `prepare-owner.ps1` routes Claude Code through `acceptance-stdio.py` and writes sanitized `evidence\m2-mcp.jsonl` with derived fields. |
| **M4 live Steps 3–5 & full TEST qualification (`owner_host_m4`)** | Accepted as deferred (owner 2026-11-28), **unverified on real hardware** (`docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/m4-acceptance.md`, `docs/PROGRESS.md`). Steps 1–2 passed on 2026-11-28 with manual workarounds; Steps 3–5 not run. | Foreground `vm_catalog({})` returns `ok: true` with `capability.available: false` and a native refusal such as `qualification_missing`; the M4 acceptance driver reports `admission_closed`, `daemon_qualification_evidence_unavailable`, or `windows_boot_evidence_unavailable`. |
| **M5 live throwaway-VM script testing (`owner_host_m5`)** | Deferred by dependence on M4 qualification, **unverified on real hardware** (`docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/m5-acceptance.md`). | Direct client `vault_add_version`, `vault_list`, `vault_get`, and `template_tools` work; `vault_test_version` refuses with `vm_admission_closed` (on an enabled unqualified `test_vms` profile) or `unavailable` (on an inventory-only profile), and `vault_activate` refuses untested drafts with `pass_required`. |
| **Live static VM, Docker Compose hosting, Calm Life deploy & backup/restore (G3)** | Accepted as deferred (owner 2026-11-28), **unverified on real hardware** (`docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/adr/0084-owner-gate-decisions-2026-11-29.md`, `docs/static-vm-acceptance.md`, `docs/g3-staging-run-sheet.md`, `crates/arxd/src/mcp/vm.rs:155, 324`, `crates/arxd/src/mcp/vm/selected_static.rs:270, 361-365`). | On a static Compose profile without qualification/network proof, `vm_catalog` reports `capability.static_compose` as unavailable with MCP wire reason `network_fence_unverified` and withdraws the Compose recipe. Internally, host-port/mode startup mismatches fail with `EgressRefusal::ModeUnqualified` or `EgressRefusal::HostPortUnheld`. |
| **Live Cloudflare Tunnel publishing (`owner_host_public_tunnel`)** | Accepted as deferred (owner 2026-11-28), **unverified on real hardware** (`docs/adr/0058-v1-scope-static-vms-and-cloudflare.md`, `docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/static-vm-acceptance.md`). | `publish_site` refuses with `public_sites_disabled` by default; explicit publishing stays closed until a qualified static VM, sealed DPAPI credentials, and enrolled `cloudflared` connector exist. |
| **Installed Windows service owner-worker dispatch, service dashboard & logged-off behavior (G2 PR 7)** | Owner-present G2 smoke pending; installed SCM, service dashboard, session-0→interactive launch, UAC/Entra token observations, and all logged-off paths are **unverified on real hardware** (`docs/adr/0086-windows-service-dashboard-and-owner-worker.md:125-130, 168-172`, `docs/g2-acceptance.md`, `docs/PROGRESS.md`). | Expected from source: service serves inventory, activity, and dashboard read views; with a Ready worker, MCP execution/VM calls return `owner_dispatch_unverified` and dashboard terminal mint returns HTTP 503 `owner_dashboard_isolation_unverified`; when the worker is absent or logged off, calls return `owner_session_absent` or the worker's typed refusal. |
| **Static VMs surviving Windows owner logoff (ADR 0086 Option B)** | Deferred to post-v1 (`docs/adr/0086-windows-service-dashboard-and-owner-worker.md` § "Owner decision on static VMs at logoff", `docs/ROADMAP.md` § "Known issues / later release"). | The design stops owner-worker-owned VMs at Windows sign-out and recovers their state at the next eligible logon. Production VM dispatch is disarmed at this pin, so this kit cannot exercise that lifecycle. |
| **Windows dedicated-account (`Arxcovo`) execution** | Production S4U/shim/Job executor absent, **unverified on real hardware** (`docs/service-install.md`, `docs/windows-execution-accounts.md`, `docs/adr/0029-owner-selectable-windows-execution-account.md`, `crates/arxd/src/service/preflight.rs:13, 34`, `crates/arxd/src/mcp.rs:509-541`). | The foreground route reports `dedicated_account_setup_required`. A service that reaches the unavailable mechanism gate reports `execution.available: false` and `reason: mechanism_unavailable`, without current-user fallback. |
| **Dashboard VM Console, deployed HTTPS (`dashboard.tls`), and Electron live host connection** | Console screendump capture unwired; deployed HTTPS **unverified on real hardware**; Electron host picker post-v1 (`docs/m6-acceptance.md`, `docs/dashboard-api.md` § "Desktop"). | `POST /api/v1/vms/{id}/console` returns HTTP 503 `unavailable` with no frame; Electron shell answers every `/api/*` call with HTTP 503 `unavailable`. |
| **Linux owner-account service execution & Linux homelab L2 onboarding** | Staged on the Linux homelab host at 0 secret cards; Linux owner-execution backend not yet built; live systemd activation **unverified on real hardware** (`docs/adr/0091-linux-owner-account-service-profile.md`, `docs/adr/0088-homelab-agent-sudo-via-secret-cards.md`, `docs/PROGRESS.md`). | `service configure --owner-account <user>` and lifecycle verbs work in source, while command execution fails closed with `owner_session_absent` (`execution.available: false`). |
| **macOS `launchd` service & Mac mini onboarding** | Absence tuple pinned from hosted CI, loaded-job grammar synthetic, no macOS UID-sweep executor, no cluster support; **unverified on real hardware** (`docs/host-onboarding.md`, `docs/service-install.md`). | `service status` fails closed with `arxd: service-manager` if real `launchctl` loaded output differs from the synthetic grammar; execution reports `available: false`; `service cluster-config` returns `arxd: cluster-config-unsupported`. |
| **Cluster cross-host build & physical multi-host hardware (M3)** | Linux-only in source; hosted Linux three-container acceptance is recorded in CI (with C14 non-blocking and three C13 signatures quarantined: `mint-refused`, `promotion-transfer-process-exited`, and `join-refused` at admission exchange — `docs/ROADMAP.md:61, 102`); **physical multi-host hardware** is **unverified on real hardware** (`docs/host-onboarding.md`, `docs/adr/0048-linux-cluster-build-executor.md`, `docs/adr/0049-target-authorized-build.md`). | Windows and macOS refuse `service cluster-config` (`arxd: cluster-config-unsupported`, exit 7) and `service configure --cluster-config` (`arxd: service-config`, exit 3); targeted cross-host `run_command` exists only on Linux cluster nodes. |
| **Homelab observer packet & Windows ARM64 observer DLL** | Pending re-pin (#556/#563/#595) and live deployment; **unverified on real hardware** (`docs/PROGRESS.md`, `docs/ROADMAP.md`). | Off-host G3 receiver capture stays offline until the re-pinned observer packet is reviewed and deployed. |

---

## (d) Bug Reporting and Re-Pinning

Found a bug, mismatch, or unexpected refusal during testing? Use the bug report template, triage rules, and pin policy in **[docs/v1-feedback.md](v1-feedback.md)**.
