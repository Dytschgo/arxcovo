# Arxcovo v1 Owner Test Kit (Windows PC)

Hands-on test kit for evaluating Arxcovo v1 on the owner's Windows 11 Pro PC while Ratchet hill-climbing continues on `main`. Every command below is for the owner to run directly; agents do not install, start, or configure services on this PC.

- **Pinned test build:** `df94760138d25082c0d8dbaa9b57936fe0c2b94c` (the original pinned `main` commit; [main CI run 47463252137](https://github.com/Dytschgo/arxcovo/actions/runs/47463252137) succeeded with all 12 listed jobs passing).
- **Owner-only checkout & scratch:** `D:\ArxcovoOwnerTest\` for the original pin and `D:\ArxcovoOwnerTest-<accepted SHA>\` for an accepted foreground re-pin. See the [v1 feedback and pin policy](v1-feedback.md#test-install-pin-rule).
- **Evidence scope & hardware honesty:**
  - Prior owner-PC evidence covers the historical direct-client M2 run and foreground M6 with a password wrapper. The interactive password prompt has ConPTY evidence (`docs/PROGRESS.md:1588, 1675–1679, 1720`). M4 Steps 1–2 passed with documented workarounds. Steps 3–5 and dependent live runs remain **unverified on real hardware** ([ADR 0079](adr/0079-defer-m4-owner-host-acceptance.md)).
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

**Privilege:** PowerShell **7.4+**. Use an unelevated shell for checkout, build and foreground runs. Use an elevated shell where an installed-service step requires one.

**Sources:** `docs/dev-scratch.md`, `docs/g2-acceptance.md:57`, `docs/m2-acceptance.md:21`, `rust-toolchain.toml`, `.node-version`, `package.json`.

Required tool baselines:
- **PowerShell 7.4+** (`pwsh` — required by `tools/acceptance/g2/` and .NET 6+ `RandomNumberGenerator.GetBytes(int)` in `prepare-owner.ps1`).
- **Python 3.11+** (required by `tools/acceptance/m2/acceptance-stdio.py` and `tools/ci`).
- **Rustup with `1.95.0-x86_64-pc-windows-msvc`**, Visual Studio C++ build tools and the Windows SDK (`rust-toolchain.toml`), **Node `24.18.0`**, **npm `11.16.0`** (`package.json`, `.node-version`).
- **Claude Code** for the sanitized M2 relay. Use the local Python client in Route 5C and the local probe in Step 7 for the other MCP checks.

Run this shared prelude in **every** new shell. Leave `$foregroundPin` empty to select the original pin, including for Steps 4 and 7. After you explicitly accept a green `main` SHA between sessions, set `$foregroundPin` to that full SHA in every shell for its foreground run. The accepted SHA determines a separate D: root. Start a new pin in an unused ordinary owner-only root and keep the generated files private. A foreground run reuses Steps 1–3, Routes 5A–5C and the foreground and deterministic tests in the checklist. Installed checks, the fixed owner hardware fixtures and the optional DPAPI self-test stay on the baseline.

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($PSVersionTable.PSVersion -lt [version]'7.4') {
    throw "PowerShell 7.4+ is required (found $($PSVersionTable.PSVersion))"
}

$originalPin = 'df94760138d25082c0d8dbaa9b57936fe0c2b94c'
$originalRoot = 'D:\ArxcovoOwnerTest'
$foregroundPin = '' # or the explicitly accepted full SHA
$sessionName = 'session-m2-01' # same fresh name in each console for this session
if ($foregroundPin -and ($foregroundPin -cnotmatch '\A[0-9a-f]{40}\z' -or $foregroundPin -ceq $originalPin)) {
    throw 'Use an accepted new full lowercase SHA, or leave foregroundPin empty for the original pin'
}
if ($sessionName -cnotmatch '\Asession-[a-z0-9-]{1,48}\z') { throw 'Use one ordinary session name' }
$pin = if ($foregroundPin) { $foregroundPin } else { $originalPin }
$root = if ($foregroundPin) { "$originalRoot-$pin" } else { $originalRoot }
$source = "$root\src"
$releaseDir = "$root\release"
$manifestPath = "$releaseDir\dashboard-manifest.json"
$receiptPath = "$releaseDir\build-receipt.json"
$dist = "$source\ui\dist"
$relay = "$source\tools\acceptance\m2\acceptance-stdio.py"
$session = Join-Path $root $sessionName

$env:TMP = "$root\tmp"
$env:TEMP = $env:TMP
$env:CARGO_TARGET_DIR = "$root\target"
$env:CARGO_HOME = "$root\cargo-home"
$env:npm_config_cache = "$root\npm-cache"
$env:PLAYWRIGHT_BROWSERS_PATH = "$root\playwright"
$env:ELECTRON_CACHE = "$root\electron-cache"
$env:ARX_OBSERVER_ROOT = "$root\observer"
$env:ARX_SCRATCH_ROOT = "$root\scratch"
$arxdFg = "$env:CARGO_TARGET_DIR\release\arxd.exe"

function Assert-OwnerPath([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    while ($null -ne $item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Owner test path has a reparse point'
        }
        $item = if ($item.PSIsContainer) { $item.Parent } else { $item.Directory }
    }
}

$directories = @($root, $env:TMP, $env:CARGO_TARGET_DIR, $env:CARGO_HOME, $env:npm_config_cache,
    $env:PLAYWRIGHT_BROWSERS_PATH, $env:ELECTRON_CACHE, $env:ARX_OBSERVER_ROOT, $env:ARX_SCRATCH_ROOT)
foreach ($directory in $directories) {
    if (-not (Test-Path -LiteralPath $directory)) {
        New-Item -ItemType Directory -Path $directory | Out-Null
    }
    Assert-OwnerPath $directory
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) { throw 'Expected an owner test directory' }
}

$pyVer = (& python -I -B -c 'import sys; assert sys.version_info >= (3, 11), sys.version; print(sys.version.split()[0])')
if ($LASTEXITCODE -ne 0) { throw 'Python 3.11+ is required on PATH' }

$cFree = (Get-PSDrive C).Free
[pscustomobject]@{
    SourceCommit = $pin
    OwnerRoot = $root
    Session = $session
    PSVersion = $PSVersionTable.PSVersion.ToString()
    PythonVersion = $pyVer
    TMP = $env:TMP
    TEMP = $env:TEMP
    CARGO_TARGET_DIR = $env:CARGO_TARGET_DIR
    CARGO_HOME = $env:CARGO_HOME
    npm_config_cache = $env:npm_config_cache
    PLAYWRIGHT_BROWSERS_PATH = $env:PLAYWRIGHT_BROWSERS_PATH
    ELECTRON_CACHE = $env:ELECTRON_CACHE
    ARX_OBSERVER_ROOT = $env:ARX_OBSERVER_ROOT
    ARX_SCRATCH_ROOT = $env:ARX_SCRATCH_ROOT
    CFreeBytes = $cFree
}
if ($cFree -lt 20000000000) {
    throw 'C: has fewer than 20 GB free; pause large builds per docs/dev-scratch.md'
}

function Assert-OwnerSource {
    Assert-OwnerPath $source
    $checkout = git -C $source rev-parse --show-toplevel
    if ($LASTEXITCODE -ne 0 -or ([string]$checkout).Replace('/', '\') -ine $source) {
        throw 'Expected a checkout rooted at the selected source path'
    }
    $head = git -C $source rev-parse HEAD
    if ($LASTEXITCODE -ne 0 -or $head -cne $pin) { throw 'Source HEAD does not match the selected pin' }
    git -C $source symbolic-ref --quiet HEAD | Out-Null
    if ($LASTEXITCODE -ne 1) { throw 'Expected a detached checkout' }
    $dirty = @(git -C $source status --porcelain --untracked-files=all)
    if ($LASTEXITCODE -ne 0 -or $dirty.Count) { throw 'Expected a clean checkout' }
}

function Get-OwnerFile([string]$Path, [long]$MaxBytes) {
    Assert-OwnerPath $Path
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.PSIsContainer -or $item.Length -gt $MaxBytes) { throw 'Owner test file failed type or size check' }
    $fsutil = Join-Path ([Environment]::SystemDirectory) 'fsutil.exe'
    $links = @(& $fsutil hardlink list $Path)
    if ($LASTEXITCODE -ne 0 -or $links.Count -ne 1) { throw 'Owner test file failed hardlink check' }
    $item
}

function Get-OwnerFileSha([string]$Path, [long]$MaxBytes) {
    $file = Get-OwnerFile $Path $MaxBytes
    (Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash.ToLowerInvariant()
}

function Get-OwnerUiManifest([string]$Directory, [switch]$Protected) {
    Assert-OwnerPath $Directory
    if (-not (Test-Path -LiteralPath $Directory -PathType Container)) { throw 'Expected the dashboard directory' }
    $map = [System.Collections.Specialized.OrderedDictionary]::new([StringComparer]::Ordinal)
    $queue = [Collections.Generic.Queue[string]]::new()
    $queue.Enqueue($Directory)
    $entries = 0
    while ($queue.Count) {
        $path = $queue.Dequeue()
        $item = Get-Item -LiteralPath $path -Force
        if (++$entries -gt 512 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Refused reparse point or excess UI entry'
        }
        if ($Protected) {
            $acl = Get-Acl -LiteralPath $path
            $trusted = 'S-1-5-18', 'S-1-5-32-544'
            if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted -or
                @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
                    $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $trusted
                }).Count) { throw 'Retained dashboard ACL did not match G2' }
        }
        if ($item.PSIsContainer) {
            foreach ($child in Get-ChildItem -LiteralPath $path -Force | Sort-Object Name) { $queue.Enqueue($child.FullName) }
        } else {
            $name = [IO.Path]::GetRelativePath($Directory, $path).Replace('\', '/')
            if ($name -cnotmatch '\A[A-Za-z0-9_-][A-Za-z0-9_.-]*(/[A-Za-z0-9_-][A-Za-z0-9_.-]*){0,8}\z') {
                throw 'Refused UI relative path spelling'
            }
            $map.Add($name, (Get-OwnerFileSha $path 8MB))
        }
    }
    if ($map.Count -notin (1..256)) { throw 'Unexpected UI file count' }
    $map
}

function Read-OwnerReceipt {
    Assert-OwnerSource
    $file = Get-OwnerFile $receiptPath 4096
    $receipt = Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json
    if ($receipt.SourceCommit -cne $pin -or $receipt.BinarySha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
        $receipt.UiManifestSha256 -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Build receipt does not match the selected pin' }
    $receipt
}

function Assert-OwnerUi([string]$Directory, [string]$ManifestSha, [switch]$Protected) {
    if ((Get-OwnerFileSha $manifestPath 65536) -cne $ManifestSha) { throw 'Dashboard manifest digest mismatch' }
    $expected = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json -AsHashtable
    $actual = Get-OwnerUiManifest $Directory -Protected:$Protected
    if ($actual.Count -ne $expected.Count) { throw 'Dashboard file set mismatch' }
    foreach ($name in $actual.Keys) {
        if ($actual[$name] -cne $expected[$name]) { throw 'Dashboard path or file digest mismatch' }
    }
}

function Assert-OwnerBuild {
    $receipt = Read-OwnerReceipt
    if ((Get-OwnerFileSha $arxdFg 128MB) -cne $receipt.BinarySha256) { throw 'Foreground arxd.exe digest mismatch' }
    Assert-OwnerUi $dist $receipt.UiManifestSha256
    $receipt
}

function Assert-OriginalPin {
    if ($pin -cne $originalPin) { throw 'Select the original pin in Step 1 for this baseline check' }
}

function Get-VerifiedInstalledArxd {
    Assert-OriginalPin
    $receipt = Read-OwnerReceipt
    $image = 'C:\Program Files\Arxcovo\arxd.exe'
    if ((Get-OwnerFileSha $image 128MB) -cne $receipt.BinarySha256) {
        throw 'Installed arxd.exe digest does not match the original receipt'
    }
    $image
}

function Assert-RetainedDashboardCredentials {
    $directory = 'C:\ProgramData\Arxcovo\state\dashboard'
    $lock = Join-Path $directory 'dashboard-owner.lock'
    $verifier = Join-Path $directory 'dashboard-owner.phc'
    $trusted = 'S-1-5-18', 'S-1-5-32-544'
    foreach ($path in $directory, $lock, $verifier) {
        $item = if ($path -ceq $directory) {
            Assert-OwnerPath $path
            Get-Item -LiteralPath $path -Force -ErrorAction Stop
        } else {
            Get-OwnerFile $path 256
        }
        if ($item.PSIsContainer -ne ($path -ceq $directory) -or
            ($path -ceq $lock -and $item.Length -ne 0) -or
            ($path -ceq $verifier -and $item.Length -notin (1..256))) {
            throw 'Retained dashboard credential layout mismatch'
        }
        $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
        $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
        if (-not $acl.AreAccessRulesProtected -or
            $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne 'S-1-5-18' -or
            $rules.Count -ne 2 -or $trusted[0] -notin $rules.IdentityReference.Value -or
            $trusted[1] -notin $rules.IdentityReference.Value -or
            @($rules | Where-Object { $_.AccessControlType -ne 'Allow' -or $_.FileSystemRights -ne 'FullControl' }).Count) {
            throw 'Retained dashboard credential ACL mismatch'
        }
    }
}

function Invoke-RetainedService {
    param([Parameter(Mandatory)][ValidateSet('stop', 'start', 'install', 'uninstall')][string]$Action)
    Assert-RetainedDashboardCredentials
    & (Get-VerifiedInstalledArxd) service $Action
    if ($LASTEXITCODE -ne 0) { throw "service $Action failed (exit $LASTEXITCODE)" }
}
```

### 2. Create the owner-only checkout (choose one route after Step 1)

**Privilege:** Unelevated PowerShell 7.4+ (same window after running the Step 1 prelude).

**Option A — Standalone clone (preferred so no `.git` metadata is shared with agent checkouts):**

```powershell
$ErrorActionPreference = 'Stop'
git clone https://github.com/Dytschgo/arxcovo.git $source
if ($LASTEXITCODE -ne 0) { throw 'git clone failed' }

git -C $source checkout --detach $pin
if ($LASTEXITCODE -ne 0) { throw 'git checkout failed' }

Assert-OwnerSource
Set-Location -LiteralPath $source
```

**Option B — Detached worktree from an existing local clone (`<existing-repo>`):**

```powershell
$ErrorActionPreference = 'Stop'
git -C '<existing-repo>' worktree add --detach $source $pin
if ($LASTEXITCODE -ne 0) { throw 'git worktree add failed' }

Assert-OwnerSource
Set-Location -LiteralPath $source
```

### 3. Build the release binaries, production UI, and verified build receipt

**Privilege:** Unelevated PowerShell 7.4+ (after running the Step 1 prelude).

**Sources:** `Cargo.toml`, `crates/arxd/Cargo.toml`, `crates/arx-guest/Cargo.toml`, `crates/arxd/src/bin/arx-vm-qualify/main.rs`, `package.json`, `ui/package.json`, `tools/acceptance/g2/owner-batch.ps1:373-396`, `docs/g3-staging-run-sheet.md` § "Before the owner session".

The Cargo workspace contains three Windows binaries:
- `arxd.exe` — main daemon, service supervisor/owner CLI, MCP stdio bridge, and owner worker (`crates/arxd/src/main.rs`).
- `arx-vm-qualify.exe` — owner-local Windows VM qualification runner (`crates/arxd/src/bin/arx-vm-qualify/main.rs`).
- `arx-guest.exe` — Windows guest agent for Windows VMs (`crates/arx-guest/src/main.rs`; Linux Ubuntu guest images require a separate Linux x86_64 build of `arx-guest`).

Build from the selected detached, clean source using the selected D: target and caches. Keep the sealed build and receipt together once issued. If a receipt or manifest already exists, use the verified build for that pin.

```powershell
$ErrorActionPreference = 'Stop'
Assert-OwnerSource
Set-Location -LiteralPath $source
if ($env:CARGO_TARGET_DIR -cne "$root\target") { throw 'Reapply the selected pin prelude before building' }
if ((Test-Path -LiteralPath $receiptPath) -or (Test-Path -LiteralPath $manifestPath)) {
    throw 'Keep the existing sealed build and receipt'
}
if (Test-Path -LiteralPath "$env:CARGO_TARGET_DIR\release") { Assert-OwnerPath "$env:CARGO_TARGET_DIR\release" }
Assert-OwnerPath "$source\ui"
if (Test-Path -LiteralPath $dist) { Assert-OwnerPath $dist }
if ((Get-PSDrive C).Free -lt 20000000000) {
    throw 'C: has fewer than 20 GB free; pause large builds per docs/dev-scratch.md'
}

$activeRust = rustc -vV
if ($LASTEXITCODE -ne 0 -or $activeRust -cnotcontains 'release: 1.95.0' -or
    $activeRust -cnotcontains 'host: x86_64-pc-windows-msvc') { throw 'Activate the pinned x64 MSVC Rust toolchain' }
$node = node --version
if ($LASTEXITCODE -ne 0 -or $node -cne 'v24.18.0') { throw 'Node 24.18.0 is required' }
$npm = npm --version
if ($LASTEXITCODE -ne 0 -or $npm -cne '11.16.0') { throw 'npm 11.16.0 is required' }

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

Seal the build in the same console. The pin receipt records the release `arxd.exe` and UI manifest using the bounds, relative-path allowlist, reparse and hardlink checks from `tools/acceptance/g2/owner-batch.ps1:220-252, 373-396`.

```powershell
$ErrorActionPreference = 'Stop'
Assert-OwnerSource
$binHash = Get-OwnerFileSha $arxdFg 128MB
$uiManifest = Get-OwnerUiManifest $dist
$manifestJson = $uiManifest | ConvertTo-Json -Depth 2
$manifestBytes = [Text.UTF8Encoding]::new($false, $true).GetBytes($manifestJson)
if ($manifestBytes.Length -gt 65536) { throw 'Manifest exceeds 64 KiB G2 bound' }

if (-not (Test-Path -LiteralPath $releaseDir)) {
    New-Item -ItemType Directory -Path $releaseDir | Out-Null
}
Assert-OwnerPath $releaseDir
if ((Test-Path -LiteralPath $receiptPath) -or (Test-Path -LiteralPath $manifestPath)) {
    throw 'Keep the existing manifest and receipt'
}
[IO.File]::WriteAllBytes($manifestPath, $manifestBytes)
$uiManifestSha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($manifestBytes)).ToLowerInvariant()
$receipt = [pscustomobject]@{
    SourceCommit = $pin
    BinarySha256 = $binHash
    UiManifestSha256 = $uiManifestSha
    UiFileCount = $uiManifest.Count
}
$receipt | ConvertTo-Json | Set-Content -LiteralPath $receiptPath -Encoding utf8NoBOM
Assert-OwnerBuild
```

Keep `release\build-receipt.json` and `release\dashboard-manifest.json` privately under the selected root. The original receipt also binds the source commit to the G2 artifacts. If you saved that receipt as a private text record, write its recorded `SourceCommit`, `BinarySha256` and `UiManifestSha256` as JSON in the original `release\build-receipt.json` alongside the retained manifest. Use the recorded values so the installed checks can detect a change in the files. Foreground preparation and launch use `Assert-OwnerBuild` to check the clean detached source, receipt, executable and dashboard again. Stop on any mismatch. Keep the verified source, release files and generated session inputs in place while testing.

> **Electron note:** `desktop/` can be started with `npm start -w desktop`, but the desktop shell currently answers every `/api/*` request with HTTP 503 `unavailable` until host connection is designed (`docs/dashboard-api.md` § "Desktop", `docs/m6-acceptance.md` § "What it does not prove"). Use a browser against the attributed loopback URL for live testing.

### 4. Installed Windows service — First-Time Install (ADR 0086 owner profile)

All installed-service steps are **unverified on real hardware** (`docs/g2-acceptance.md`, [live Windows owner-profile procedure](service-install.md#windows)). Steps marked **[Admin / UAC]** require an **elevated** prompt under the **same owner login** so `TokenUser` equals `--owner-sid` (`docs/adr/0086-windows-service-dashboard-and-owner-worker.md` § "PR 2 config shape (as built)" & § "PR 6 (as built)", `crates/arxd/src/service/owner_cli.rs:528-543`).

Steps 4.1–4.2 are first-install only. If the `arxd` SCM row or either the `C:\Program Files\Arxcovo` or `C:\ProgramData\Arxcovo` tree exists, use **Step 4.4**. Repeat Step 4.3 after any verified same-pin start.

#### Step 4.1 — Read-only clean-state preflight (fail on inconclusive errors) **[Unelevated]**

**Sources:** `tools/acceptance/g2/owner-batch.ps1:264-266, 398-401`, `docs/g2-acceptance.md:92-100`.

Every check below uses `-ErrorAction Stop` (never `SilentlyContinue`) so an inconclusive CIM or TCP query halts immediately. The port check enumerates **all** IPv4 and IPv6 listeners on `47613` (including wildcard `0.0.0.0` / `::` binds):

```powershell
$ErrorActionPreference = 'Stop'
$svc = Get-CimInstance -ClassName Win32_Service -Filter "Name = 'arxd'" -OperationTimeoutSec 5 -ErrorAction Stop
if ($null -ne $svc) { throw 'SCM service arxd already exists; stop and inspect or use Step 4.4' }

if ((Test-Path -LiteralPath 'C:\Program Files\Arxcovo') -or (Test-Path -LiteralPath 'C:\ProgramData\Arxcovo')) {
    throw 'Retained installed-service files found; see Step 4.4'
}

$listeners = @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -Filter "LocalPort = 47613 AND State = 2" -OperationTimeoutSec 5 -ErrorAction Stop)
if ($listeners.Count -ne 0) {
    throw "Port 47613 is already bound across IPv4/IPv6 (count=$($listeners.Count)); stop and inspect"
}
'CLEAN_FIRST_INSTALL_PREFLIGHT_PASS'
```

#### Step 4.2 — Verified staging, install, configure, password & start via the pinned G2 runbook **[Admin / UAC via G2 batch]**

**Sources:** `docs/g2-acceptance.md` § "Medium preparation" & § "Owner-approved elevation batches", `tools/acceptance/g2/collect.ps1`, `tools/acceptance/g2/launch-owner.ps1`, `tools/acceptance/g2/owner-batch.ps1:21-25, 220-252, 268-281, 368-430`, and the live [Windows owner-profile procedure](service-install.md#windows).

Select the original pin in Step 1. In the Medium console run `Assert-OriginalPin; $originalReceipt = Assert-OwnerBuild; Set-Location -LiteralPath $source` before following the checked-in [G2 Medium preparation and Install batch](g2-acceptance.md#medium-preparation). The pinned batch uses `D:\Temp\arx-g2-pr7` as its fixed staging root. Stop on a foreign or ambiguous root or existing release or observer data from another run. Preserve those files and use the foreground route while resolving custody. Stage `$arxdFg`, `$dist`, and `$manifestPath` there as `release\arxd.exe`, `release\dashboard\`, and `release\dashboard-manifest.json`. Verify them against the original Step 3 receipt, which stays under `D:\ArxcovoOwnerTest\release`. In the linked G2 snippets, `$root` means the fixed G2 staging root. Reapply Step 1 when returning to this kit.

1. Use the Step 3 `SourceCommit`, `BinarySha256`, and `UiManifestSha256` for the G2 collection. Use the G2 runbook's batch hash and an unused 12-digit lowercase hex run ID. Use the observer ACL setup and require `G2_CAPTURED Preflight`. Use an ordinary `D:\ArxcovoData\work` directory owned by the current Windows login and a local `$toolPath` containing the reviewed Cargo tool directory. Use the same login for the private client directory. The batch handles protected staging and configures the current `--owner-sid` profile described in [Windows service installation](service-install.md#windows). The historical dedicated-account instructions apply only when inspecting an already configured explicit legacy profile; they are not setup instructions for a new install.
2. Use the G2 setup command to produce a new `$env:USERPROFILE\.arxcovo\g2-client.json` in the owner's unelevated console. Keep the registration variable and client file local. Use that same file in Step 7.
3. Follow [Owner-approved elevation batches](g2-acceptance.md#owner-approved-elevation-batches) and [First batch and started smoke](g2-acceptance.md#first-batch-and-started-smoke) for the Install action. Pass `RunId`, `BatchSha256`, `BinarySha256`, and `UiManifestSha256` in `@launch` and pass `Workspace`, `ToolPath`, and `Registration` separately. Use the standard profile and omit the optional VM fixture for the baseline. The batch authenticates its inputs, stages the protected dashboard tree, configures the owner profile, and prompts for the dashboard password. At `G2_WAIT initial-denial`, perform the documented Medium credential-refusal check, then signal success. The batch starts the service and reports `G2_SUPERVISOR_ATTRIBUTED` before waiting at `initial-complete`.
4. Finish the Started checks and signals in the G2 runbook, including Step 4.3 here before entering the browser password. Require a successful Install collector invocation with `G2_OWNER_BATCH_READ install exit=0 OK` as in Step 4.4. Keep the original `@g2` values, private observer run directory and protected Install log with the original pin receipt. Record an unavailable second-account check as unverified. Reboot, rotation and recovery are separate G2 acceptance tasks.

#### Step 4.3 — Full post-start image, session, and endpoint attribution (required before password entry) **[Admin + Unelevated]**

**Sources:** `tools/acceptance/g2/owner-batch.ps1:268-281`, `docs/g2-acceptance.md:199-203, 248-253`, `docs/service-install.md` § "PR 7 owner-present checks" item 2.

Before entering your dashboard password at `http://127.0.0.1:47613/`, confirm that the running SCM `arxd` process matches the original G2 binary hash, runs in Session 0 as `S-1-5-18` (SYSTEM), and owns the sole `127.0.0.1:47613` listener. Run Step 1 with the original pin in an **elevated** shell, then:

```powershell
$ErrorActionPreference = 'Stop'
$arxd = Get-VerifiedInstalledArxd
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

#### Step 4.4 — Restart, same-pin re-install, and recovery on retained state

Use only the first `$svc = Get-CimInstance …` assignment from Step 4.1 for retained-state discovery. A successful empty query establishes SCM absence. A failed query leaves the state unknown. Both same-pin routes below require evidence of completed provisioning and matching current custody.

**Confirm the original G2 Install completed.** In the Medium console select the original pin in Step 1. Restore the original Step 4.2 `@g2` values (`RunId`, `SourceCommit`, `BatchSha256`, `BinarySha256`, `UiManifestSha256` and `Port` 47613). Keep the original private observer directory `D:\Temp\arx-g2-pr7\observer\<RunId>` and protected `C:\Program Files\Arxcovo-g2-<RunId>\owner-install.log`. Run the pinned read-only collector from the original source checkout:

```powershell
Assert-OriginalPin
$originalReceipt = Read-OwnerReceipt
if ($g2.SourceCommit -cne $originalReceipt.SourceCommit -or
    $g2.BinarySha256 -cne $originalReceipt.BinarySha256 -or
    $g2.UiManifestSha256 -cne $originalReceipt.UiManifestSha256 -or $g2.Port -ne 47613 -or
    $g2.BatchSha256 -cne '38b31b6dfbfa9ebd95623e26e0b8e158e48e46ddd46698dfa38739be6cdbe30f') {
    throw 'Original G2 inputs do not match the pin receipt'
}
Set-Location -LiteralPath $source
$installEvidence = @(& .\tools\acceptance\g2\collect.ps1 -Action ReadOwnerBatch -OwnerAction Install @g2)
if (-not $? -or $installEvidence -cnotcontains 'G2_OWNER_BATCH_READ install exit=0 OK') {
    throw 'Original G2 Install completion could not be verified'
}
```

The collector checks the protected log's path, ACL, run and artifact hashes and the ordered success markers. The Install log must include `G2_NATIVE_EXIT arxd-dashboard-password 0`, `G2_PROVISIONING_VERIFIED`, `G2_NATIVE_EXIT arxd-start 0`, `G2_SUPERVISOR_ATTRIBUTED`, `G2_OWNER_BATCH_COMPLETE` and `G2_OWNER_BATCH_EXIT 0 OK`. `G2_WAIT initial-complete` records arrival at the wait. The original receipt ties the source pin to the log's artifact hashes.

**Verify current custody before any lifecycle action.** Use an elevated local console under the same owner login. Select the original pin in Step 1 and use the same original receipt confirmed above. Refresh SCM with the single CIM assignment below. Verify the installed image, the protected config's owner identity, current credentials and the protected dashboard against the original receipt and manifest. The credential check uses ordinary-path, file size and ACL metadata only, including when the running service holds the lock. It checks for an empty lock, a nonempty verifier up to 256 bytes, and a protected SYSTEM-owned DACL granting full control only to SYSTEM and Administrators on the directory and both files. Keep credential contents private. See `Confirm-G2Provisioning` in `tools/acceptance/g2/owner-batch.ps1` and the record bounds in `crates/arxd/src/service/owner_windows/dashboard.rs`. The manifest stays in owner build staging.

```powershell
Assert-OriginalPin
$originalReceipt = Read-OwnerReceipt
$svc = Get-CimInstance -ClassName Win32_Service -Filter "Name = 'arxd'" -OperationTimeoutSec 5 -ErrorAction Stop
$arxd = Get-VerifiedInstalledArxd
if ($svc -and ($svc.PathName -ine ('"{0}" service run' -f $arxd) -or $svc.State -notin 'Running', 'Stopped')) {
    throw 'SCM registration or state is inconclusive'
}
$config = Get-OwnerFile 'C:\ProgramData\Arxcovo\config\arxd.json' 16KB
$configAcl = Get-Acl -LiteralPath $config.FullName
$owner = (Get-Content -LiteralPath $config.FullName -Raw | ConvertFrom-Json).owner.identity
if (-not $configAcl.AreAccessRulesProtected -or
    $configAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne 'S-1-5-18' -or
    $owner -cne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) {
    throw 'Installed configuration custody mismatch'
}
Assert-OwnerUi 'C:\Program Files\Arxcovo\dashboard' $originalReceipt.UiManifestSha256 -Protected
Assert-RetainedDashboardCredentials
```

After both the original Install completion and current custody checks pass, use the applicable branch below. `Invoke-RetainedService` rechecks current credential metadata and the original installed image before each native command and requires exit 0.

- **Verified registered install.** If Running, run `Invoke-RetainedService stop`. Refresh the CIM query and require Stopped, PID 0, `ExitCode` 0 and `ServiceSpecificExitCode` 0. If already Stopped, require the same state and codes. Then run `Invoke-RetainedService start` and repeat Step 4.3.
- **Verified retained state after intentional uninstall.** Require both successful SCM absence and the owner's private record of a successful intentional uninstall in Step 9. Run `Invoke-RetainedService install`, then `Invoke-RetainedService start` and repeat Step 4.3.
- **Interrupted or inconclusive state.** If the Install completion evidence, current custody, SCM query or required uninstall record is missing, incomplete, foreign or mismatched, stop before stop/start/install or a clean-batch retry. Preserve the files, logs and observer directory locally. Report the affected step and last sanitized marker. An interrupted batch can leave registration and owner config before credential provisioning and readback complete. A reviewed recovery procedure for that checkpoint is pending.

Installed re-pin is pending a reviewed protected staging and rollback procedure. Keep the installed service on the original pin. For an accepted foreground re-pin, use the separate pin root in Steps 1–3 and fresh state in Route 5.

### 5. Foreground `current_user` sequences (M2 relay, M6 dashboard & direct M5/VM client)

**Privilege:** Unelevated PowerShell **7.4+**. Run Step 1 in every console with the same pin and `$sessionName` for the session you are using. Confirm the printed `SourceCommit`, `OwnerRoot` and full `Session` match across consoles. Keep the generated configs and client files in their prepared session.

**Sources:** `docs/m2-acceptance.md:21, 74-135`, `tools/acceptance/m2/prepare-owner.ps1:4-19, 261-334`, `tools/acceptance/m2/acceptance-stdio.py:22, 228-283, 367-385`, `docs/dashboard-api.md` § "Authentication: local owner password", `docs/windows-execution-accounts.md`.

#### Route 5A — Verified M2 acceptance relay sequence (one-shot M2 evidence; **unverified on real hardware**)

`prepare-owner.ps1` requires D: scratch (`TMP`, `TEMP`, `CARGO_HOME`, `CARGO_TARGET_DIR`) and creates a **fresh** session directory each run (`prepare-owner.ps1:261-289`). Choose a new `$sessionName` in Step 1 for each preparation. The generated configs capture absolute paths to the selected relay, binary, UI, client file, state and evidence.

1. **Prepare the session (Console 1, unelevated, after Step 1 prelude):**

   ```powershell
   $ErrorActionPreference = 'Stop'
   Assert-OwnerBuild | Out-Null
   & "$source\tools\acceptance\m2\prepare-owner.ps1" `
     -ArxExe $arxdFg `
     -ArxRelay $relay `
     -ArxSession $session `
     -ArxDist $dist
   if ($LASTEXITCODE -ne 0) { throw "prepare-owner.ps1 failed (exit $LASTEXITCODE)" }
   ```

   Expect `Private owner session and M2/M6 configs created.`

2. **Start the M2 foreground daemon (Console 1 — keep running until step 4):**

   ```powershell
   $ErrorActionPreference = 'Stop'
   Assert-OwnerBuild | Out-Null
   Assert-OwnerPath $session
   & $arxdFg --config (Join-Path $session 'private\m2-daemon.json')
   if ($LASTEXITCODE -ne 0) { throw "m2-daemon exited with code $LASTEXITCODE" }
   ```

3. **Run the one-shot M2 relay via Claude Code (Console 2, unelevated, after Step 1 prelude):**

   `acceptance-stdio.py` restricts MCP calls to `list_hosts({})`, exactly one `run_command` (`cargo --version`, `timeout_s: 10`, `output_bytes: 4096`), and `list_activity` (`limit: 20` or `activity_id` only; it rejects `source: vault`) (`tools/acceptance/m2/acceptance-stdio.py:273-282`). Set `$claude` to the absolute path of your Claude Code executable, clear ambient API-key/alternate-provider variables in this window, set `CLAUDE_CONFIG_DIR` and cwd to `claude-work`, launch, accept workspace trust for `claude-work` only, confirm `/mcp` shows `arxcovo-owner` connected, run the M2 prompt from `docs/m2-acceptance.md:92-98`, and finish with `/exit` so the relay cleanly flushes `evidence\m2-mcp.jsonl` (`docs/m2-acceptance.md:74-116`):

   ```powershell
   $ErrorActionPreference = 'Stop'
   Assert-OwnerBuild | Out-Null
   Assert-OwnerPath $session
   $claude = '<C:\Path\To\claude.exe>'

   Remove-Item Env:ANTHROPIC_API_KEY, Env:ANTHROPIC_AUTH_TOKEN, Env:ANTHROPIC_BASE_URL, Env:CLAUDE_CODE_USE_BEDROCK, Env:CLAUDE_CODE_USE_VERTEX -ErrorAction SilentlyContinue
   $env:CLAUDE_CONFIG_DIR = Join-Path $session 'claude-config'
   Set-Location -LiteralPath (Join-Path $session 'claude-work')

   & $claude --strict-mcp-config --mcp-config (Join-Path $session 'claude-work\.mcp.json') --tools '' --permission-mode default --no-chrome
   if ($LASTEXITCODE -ne 0) { throw "Claude exited with code $LASTEXITCODE" }
   ```

4. **Verify the relay evidence, stop the daemon, then check the database:**

   After Claude exits, require the four successful sanitized JSONL exchanges in [M2 evidence](m2-acceptance.md#evidence). Match the activity page action ID to the exact lookup. Any relay failure fails the run even when some exchanges succeeded. Keep only the sanitized evidence and fixed result. Confirm the client and relay exited, then stop the daemon with Ctrl+C. Extract the captured Python path and run `--verify`:

   ```powershell
   $ErrorActionPreference = 'Stop'
   Assert-OwnerSource
   Assert-OwnerPath $session
   $rowId = 2 # replace with your confirmed integer row ID from list_activity
   $mcpCfg = Get-Content -LiteralPath (Join-Path $session 'claude-work\.mcp.json') -Raw | ConvertFrom-Json
   $python = $mcpCfg.mcpServers.'arxcovo-owner'.command

   & $python -I -B $relay `
     --verify $rowId `
     --database (Join-Path $session 'state\activity.sqlite3')
   if ($LASTEXITCODE -ne 0) { throw "M2 durable verify failed (exit $LASTEXITCODE)" }
   ```

   Expect `PASS durable M2 row <ID>`.

#### Route 5B — Foreground dashboard (`m6-daemon.json`, port `47623`) with endpoint attribution

After finishing Route 5A and stopping its daemon, use that session's generated `m6-daemon.json`. For a dashboard-only test, run Route 5A step 1 with a fresh session path and use the same path in both consoles. Before launching `m6-daemon.json`, confirm port `47623` is free across both IPv4 and IPv6, provision the state password while stopped, start the daemon, **attribute the `127.0.0.1:47623` listener to your exact foreground `arxd.exe` PID before entering the password**, and run local tool discovery so the terminal offers `cargo`:

```powershell
$ErrorActionPreference = 'Stop'
Assert-OwnerBuild | Out-Null
Assert-OwnerPath $session

# 1. Confirm port 47623 has zero listeners across IPv4/IPv6 before start (fail on inconclusive errors):
$busy = @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -Filter "LocalPort = 47623 AND State = 2" -OperationTimeoutSec 5 -ErrorAction Stop)
if ($busy.Count -ne 0) { throw "Port 47623 already has $($busy.Count) listener(s); stop and inspect" }

# 2. Provision foreground dashboard password while stopped:
& $arxdFg dashboard-password --state-dir (Join-Path $session 'state')
if ($LASTEXITCODE -ne 0) { throw "dashboard-password failed (exit $LASTEXITCODE)" }

# 3. Start m6-daemon.json in this console (keep running):
Assert-OwnerBuild | Out-Null
& $arxdFg --config (Join-Path $session 'private\m6-daemon.json')
if ($LASTEXITCODE -ne 0) { throw "m6-daemon exited with code $LASTEXITCODE" }
```

In Console 2 (unelevated, after Step 1 prelude), attribute the foreground HTTP listener **before** opening `http://localhost:47623/` or typing your password, then run local tool discovery using the captured Python executable:

```powershell
$ErrorActionPreference = 'Stop'
$fgReceipt = Assert-OwnerBuild
Assert-OwnerPath $session
$mySid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$expectedBinSha = $fgReceipt.BinarySha256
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
& $python -I -B $relay `
  --discover `
  --arxd $arxdFg `
  --client-config (Join-Path $session 'private\client.json')
if ($LASTEXITCODE -ne 0) { throw "Local discovery failed (exit $LASTEXITCODE)" }
```

Expect `FOREGROUND_DASHBOARD_ATTRIBUTED_PASS` and `Local discovery succeeded. Cargo found under current_user.` (`docs/m2-acceptance.md:128-135`), then open `http://localhost:47623/`.

#### Route 5C — Local foreground client for the M5 vault

Use a fresh inventory-only session and synthetic scripts. Keep the raw MCP replies in a local unelevated terminal with no transcription or recording. Use the sanitized Route 5A relay for cloud-assisted calls.

1. Set `$sessionName = 'session-m5-01'` in Step 1, choosing a new name for each repeat. Run Route 5A steps 1 and 2 with that fresh session's `private\m2-daemon.json` and leave it running. Use that same session, store and principal for all four M5 checks. For the optional M2.4 restart read-back only, select the pin and session name used for the original M2 run in both consoles. Skip preparation and restart its existing `private\m2-daemon.json` with Route 5A step 2.
2. Save the following local client as `$root\scratch\owner-vault-client.py`. The client reuses the pinned relay's checked file handles and bounded RPC transport. It accepts one JSON object per line with `name` and `arguments`.

```python
import hashlib
import itertools
import json
import os
import re
import runpy
import sys
from pathlib import Path

TOOLS = {
    "template_tools", "vault_list", "vault_get", "vault_add_version",
    "vault_activate", "vault_test_version", "list_activity",
}


def main():
    helper, binary, client, pin = sys.argv[1:]
    if not re.fullmatch(r"[0-9a-f]{64}", pin):
        raise ValueError("binary pin")
    bridge = runpy.run_path(str(Path(helper).resolve(strict=True)))
    with bridge["checked_file"](binary, share_read=True) as image, \
            bridge["checked_file"](client, share_read=True):
        if os.fstat(image.fileno()).st_size > 128 * 1024 * 1024:
            raise ValueError("binary bound")
        if hashlib.file_digest(image, "sha256").hexdigest() != pin:
            raise ValueError("binary pin")
        child = bridge["open_child"](binary, client)
        ids = itertools.count(1)

        def call(method, params):
            return bridge["rpc"](child, {
                "jsonrpc": "2.0", "method": method, "id": next(ids), "params": params,
            })

        try:
            hello = call("initialize", {
                "protocolVersion": "2025-03-26", "capabilities": {},
                "clientInfo": {"name": "arxcovo-owner-local", "version": "1"},
            })
            if "result" not in hello:
                raise ValueError("initialize")
            bridge["rpc"](child, {"jsonrpc": "2.0", "method": "notifications/initialized"})
            print("LOCAL_MCP_READY")
            while line := sys.stdin.readline(8193):
                if len(line) > 8192:
                    raise ValueError("input bound")
                if line.strip() == "quit":
                    break
                request = json.loads(line)
                if request.get("name") not in TOOLS or not isinstance(request.get("arguments"), dict):
                    raise ValueError("call")
                print(json.dumps(call("tools/call", request)))
            child.stdin.close()
            if child.wait(timeout=5):
                raise ValueError("bridge exit")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            child.stdin.close()
            child.stdout.close()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("LOCAL_MCP_FAILED", file=sys.stderr)
        sys.exit(1)
```

3. In a second unelevated console, run Step 1 with the same pin and session name as Console 1:

```powershell
$fgReceipt = Assert-OwnerBuild
Assert-OwnerPath $session
$mcpCfg = Get-Content -LiteralPath (Join-Path $session 'claude-work\.mcp.json') -Raw | ConvertFrom-Json
$python = $mcpCfg.mcpServers.'arxcovo-owner'.command
$clientArgs = @(
    "$root\scratch\owner-vault-client.py"
    $relay
    $arxdFg
    (Join-Path $session 'private\client.json')
    $fgReceipt.BinarySha256
)
& $python -I -B @clientArgs
if ($LASTEXITCODE -ne 0) { throw "Local MCP failed (exit $LASTEXITCODE)" }
```

Wait for `LOCAL_MCP_READY`. Enter `{"name":"template_tools","arguments":{}}`, then the checklist calls. For M5.4, enter `{"name":"vault_test_version","arguments":{"version_id":"<M5.2 version_id>","request_id":"<fresh timestamped ID>"}}`. The raw JSON-RPC reply must have `result.isError` equal to `true` and `result.structuredContent` equal to `{"ok":false,"reason":"tester_unavailable"}`. For the optional M2.4 read-back, call `list_activity` for the same row ID instead. Type `quit` and confirm the client has exited before stopping the daemon with Ctrl+C. Report fixed reasons or pass/fail fields only. Native TEST and static journeys use their separately provisioned fixtures in the linked runbooks.

### 6. Where data lives, disk caps, and reserves

**Sources:** `crates/arxd/src/service/layout.rs:78-89, 164-172`, `docs/dev-host-setup.md` § "Owner update 2026-11-23" & § "Native qualification runbook", `docs/dev-scratch.md`, `docs/adr/0084-owner-gate-decisions-2026-11-29.md` § "Decision", `docs/adr/0086-windows-service-dashboard-and-owner-worker.md`.

| Location | Purpose | Custody / notes |
| --- | --- | --- |
| Selected `$root` (`D:\ArxcovoOwnerTest` or `D:\ArxcovoOwnerTest-<accepted SHA>`) | `src`, `target`, caches, `release` receipt and manifest, and `session-*` state and evidence | Owner-only. Use the original receipt for installed G2. See [pin policy](v1-feedback.md#test-install-pin-rule). |
| `C:\Program Files\Arxcovo\arxd.exe` | Fixed installed Windows service binary | Protected ACL (`SYSTEM`/`Administrators` Full, `Users` RX) |
| `C:\Program Files\Arxcovo\dashboard\` | Fixed installed dashboard UI asset snapshot | Per-object integrity checked at install/start (`ADR 0086`) |
| `C:\Program Files\Arxcovo-g2-<RunId>\owner-install.log` | Protected G2 batch markers and exit statuses | Retain with the private evidence under `D:\Temp\arx-g2-pr7\observer` |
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

### 7. Verify the installed service with the local MCP probe

Select the original pin in Step 1. Run the pinned [G2 local probe](../tools/acceptance/g2/mcp_probe.py) from your Medium console with the Step 4.2 client file and the original Step 3 receipt. It authenticates the installed executable, handles inventory and activity locally, and attempts the Cargo command after confirming the Ready worker's execution gate is closed. The probe emits a fixed marker.

```powershell
Assert-OriginalPin
$originalReceipt = Read-OwnerReceipt
Set-Location -LiteralPath $source
$client = Join-Path $env:USERPROFILE '.arxcovo\g2-client.json'
$probe = & python -I -B .\tools\acceptance\g2\mcp_probe.py $client $originalReceipt.BinarySha256
if ($LASTEXITCODE -ne 0 -or "$probe" -cne 'G2_MCP_PASS owner_dispatch_unverified') {
    throw 'Installed service MCP check failed'
}
$probe
```

An absent or refused worker leaves the Ready-worker check unverified. Keep any additional raw installed-service replies in a local-only client.

### 8. Check status (read-only)

Use this unelevated Windows SCM query for unknown, foreign or known installs. A successful empty result establishes absence. A query failure leaves the state unknown.

```powershell
$svc = Get-CimInstance -ClassName Win32_Service -Filter "Name = 'arxd'" -OperationTimeoutSec 5 -ErrorAction Stop
if ($null -eq $svc) {
    'not-installed'
} else {
    $svc | Select-Object State, ProcessId, ExitCode, ServiceSpecificExitCode, PathName
}
```

For a known running install, use Step 4.3 for endpoint attribution and Step 7 for the bounded local G2 probe. Keep SCM paths and other private details local.

### 9. Uninstall cleanly (and what uninstall preserves)

**Privilege:** **[Admin / UAC]**.

**Sources:** `crates/arxd/src/service/owner_cli.rs:173, 580-587`, `docs/service-install.md:228-234, 586-607`.

Complete Step 4.4's Install completion and current custody checks and require a matching registered service before uninstalling.

```powershell
Invoke-RetainedService uninstall
```

After exit 0, repeat only the Step 4.4 CIM query and require SCM absence. Privately record the uninstall exit code and SCM absence with the timestamp, original G2 run ID and receipt. This is the end of normal teardown. The command disables boot start, stops the service, confirms it stopped, deregisters SCM and prints a batch-right provenance line (`batch-right-not-recorded` or `batch-right-already-absent` for this profile).

**What `service uninstall` intentionally preserves** (`docs/service-install.md:586-607`):
- `C:\ProgramData\Arxcovo\config\arxd.json` (plus `owner.lock` / `owner-record.json` if present)
- `C:\ProgramData\Arxcovo\state\` (`activity.sqlite3` and `dashboard\dashboard-owner.phc`)
- `C:\Program Files\Arxcovo\arxd.exe` and `C:\Program Files\Arxcovo\dashboard\`
- `$env:USERPROFILE\.arxcovo\g2-client.json`
- `D:\ArxcovoData\`, the original `D:\ArxcovoOwnerTest\` and any accepted pin roots
- The original G2 observer directory, protected Install log and private uninstall record

Preserve those retained roots and credentials. Step 4.4 covers a verified same-pin re-install and identifies the pending retained-state re-pin procedure. For a deliberate reset or profile migration (for example changing the configured owner SID or switching profiles), first confirm the retained files belong to this test install and preserve any activity history or data you want to keep. Follow [Profile and identity changes](service-install.md#profile-and-identity-changes) and the live [Windows owner-profile procedure](service-install.md#windows). The historical dedicated-account instructions apply only to an already configured explicit legacy profile; do not use them to set up or migrate this owner-profile installation. If anything suggests a foreign or pre-existing installation, stop and inspect before deleting anything.

### 10. What NOT to touch

**Sources:** `AGENTS.md`, `docs/KICKOFF.md` § "Development environment rules", `docs/dev-host-setup.md`, `docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/g2-acceptance.md`, `docs/g3-staging-run-sheet.md`.

- **`D:\Code\LabManager`** — old Lab Manager source, installed app, and state (read-only reference at most; never modify or stop).
- **Hyper-V VM `agent-windows-test`** and any other existing VMs or host Hyper-V / hypervisor settings (additive changes only).
- **Windows ICS / `SharedAccess`** and host network routing outside a controlled qualification run.
- **Frozen M4 and static staging artifacts:** `D:\Temp\arx-m4-stage\*`, `D:\ArxcovoData\qualify\bin\*`, `D:\ArxcovoData\qualify\stage\*`, and `D:\ArxcovoData\qualify-static\bin\*` (leave intact unless intentionally running the deferred M4/G3 runbooks).
- **Ratchet agent scratch folders.** The kit uses the Step 1 owner pin roots and the verified owner-controlled `D:\Temp\arx-g2-pr7` G2 directory.

---

## (b) Owner Test Checklist

Covers every v1 acceptance journey from `docs/KICKOFF.md` and `docs/adr/0058-v1-scope-static-vms-and-cloudflare.md`, including the technical safety fences you should observe refusing. Reapply Step 1 in every new test shell. For deterministic commands that use a relative path or Cargo workspace, run `Assert-OwnerSource; Set-Location -LiteralPath $source` in that shell first.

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
| M1.1 | Verify pinned commit | `Assert-OwnerSource; git -C $source rev-parse HEAD` | Prints the selected `$pin` from Step 1. [Main CI run 47463252137](https://github.com/Dytschgo/arxcovo/actions/runs/47463252137) is the evidence for the original pin. | `[ ] Pass  [ ] Fail` |
| M1.2 | Run CI policy/tooling unit tests | From the selected `$source` (Step 1 prelude set): `python -I -B -m unittest discover -s tools/ci; if ($LASTEXITCODE -ne 0) { throw 'tools/ci failed' }` | Exits 0 (the original pin had 223 tests with 3 Unix-only skips on Windows). | `[ ] Pass  [ ] Fail` |
| M1.3 | Verify UI lint & unit checks | From the selected `$source` (Step 1 prelude set): `npm run lint; if ($LASTEXITCODE -ne 0) { throw 'lint failed' }; npm test; if ($LASTEXITCODE -ne 0) { throw 'ui test failed' }` | Both exit 0; no demo/stand-in data leaks into `ui\dist`. | `[ ] Pass  [ ] Fail` |

### M2 — Single host (inventory, `current_user` command, durable activity & service fences)

*Sources: `docs/KICKOFF.md` § "Scope of THIS run: v1, in order" item 2, `docs/m2-acceptance.md:74-135`, `docs/windows-execution-accounts.md`, `docs/g2-acceptance.md:223-268`, `docs/adr/0029-owner-selectable-windows-execution-account.md`, `docs/adr/0086-windows-service-dashboard-and-owner-worker.md`, `crates/arxd/src/service/owner_worker/dispatch.rs:40-63`, `tools/acceptance/m2/acceptance-stdio.py:228-283`.*

*Note: Prior owner-PC M2 evidence used the historical direct client (`docs/PROGRESS.md:1588`); the corrected relay route in M2.2–M2.4 is **unverified on real hardware** (`docs/PROGRESS.md:2432`).*

| # | What to try | Exact command / MCP call / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M2.1 | Installed service status and disarmed dispatch fence (**unverified on real hardware**) | Read SCM state as in Step 8. With a verified Ready worker in your Medium logon, run the bounded local probe in Step 7. | SCM reports `Running` and the probe exits 0 with `G2_MCP_PASS owner_dispatch_unverified`. Other worker reasons leave this check unverified. The optional VM enrollment is outside the baseline. | `[ ] Pass  [ ] Fail  [ ] Deferred` |
| M2.2 | Foreground `current_user` host inventory via M2 relay (**unverified on real hardware**) | Follow **Route 5A** (`prepare-owner.ps1` + `m2-daemon.json` + Claude Code in `claude-work` via `.mcp.json`); verify `/mcp` shows `arxcovo-owner` connected; call `list_hosts` (`{}`). | Relay returns `inventory_observed: true` with 1 Windows host and `execution.available: true`, `mode: current_user`, `matches_current_user: true`, `integrity: medium`, `elevated: false`, `dedicated: false`, `isolation: false`, `rights_is_null: true` (`tools/acceptance/m2/acceptance-stdio.py:229-243`). | `[ ] Pass  [ ] Fail` |
| M2.3 | Foreground `current_user` build command (**unverified on real hardware** via relay) | MCP: `run_command` with `{"tool":"cargo","args":["--version"],"timeout_s":10,"output_bytes":4096}` (one-shot relay allows 1 command per session; finish with `/exit` and require clean relay exit). | **M2 relay** returns `cargo_version` (`cargo 1.95.0 ...`), `exit_code: 0`, `stop_reason: exited`, `execution_mode: current_user`, `matches_current_user: true`, `cleanup_confirmed: true` (`acceptance-stdio.py:244-252`). (**Direct client** returns `stdout` instead of `cargo_version`.) Treat any relay error as a failed run. | `[ ] Pass  [ ] Fail` |
| M2.4 | Activity feed & stopped-database durability check (**unverified on real hardware** via relay) | In the same session call `list_activity` (`{"limit":20}`), note integer `$rowId`, call `list_activity` (`{"activity_id":<ID>}`), `/exit` Claude, stop `m2-daemon.json` with Ctrl+C, then run the exact captured `$python` `--verify $rowId --database (Join-Path $session 'state\activity.sqlite3')` command from **Route 5A step 4** (checking `$LASTEXITCODE`). (For the optional restart read-back, use **Route 5C** with this same pin and session.) | Exact lookup shows `outcome: succeeded`, `identity_mode: current_user`, `integrity_rid: 8192`, `tree_boundary: windows_job`, `identity_matches_pin: true`, `cleanup_confirmed: true`, `raw_identity_and_rights_are_null: true`; verifier exits 0 and prints `PASS durable M2 row <ID>` (`docs/m2-acceptance.md:117-127`). | `[ ] Pass  [ ] Fail` |
| M2.5 | Elevation & privilege safety fences (original installed baseline only) | Select the original pin in Step 1 in both consoles. Elevated: `$out = & (Get-VerifiedInstalledArxd) client-config new --principal test --out (Join-Path $env:TMP 'bad.json') 2>&1; if ($LASTEXITCODE -ne 4 -or ($out -join '').Trim() -cne 'arxd: client-config-elevated') { throw 'Unexpected elevated refusal' }`. Unelevated: `$out = & (Get-VerifiedInstalledArxd) service status 2>&1; if ($LASTEXITCODE -ne 4 -or ($out -join '').Trim() -cne 'arxd: service-owner-required') { throw 'Unexpected unelevated refusal' }`. | First exits **4** with `arxd: client-config-elevated`. Second exits **4** with `arxd: service-owner-required`. Both commands verify the original installed image before invoking it. | `[ ] Pass  [ ] Fail` |

### M3 — Multiple hosts (cluster join, mTLS, Raft, cross-host build)

*Sources: `docs/KICKOFF.md` § "Scope of THIS run: v1, in order" item 3 (line 75), `docs/PROGRESS.md:1226-1228, 1673`, `docs/host-onboarding.md` § "What works today and what does not", `crates/arxd/src/service/owner_cli.rs:188-261, 370-375, 591-593`, `crates/arxd/src/service/cluster_install.rs:86-96`.*

M3 hosted Linux acceptance already records a three-node container cluster surviving one node going offline without losing acknowledged writes and rejecting expired or reused join codes (`docs/KICKOFF.md:75`, `docs/PROGRESS.md:1226-1228, 1673`). The Windows refusal and Linux homelab preflight below are separate checks; physical multi-host onboarding remains **unverified on real hardware**.

| # | What to try | Exact command / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M3.1 | Windows fails closed on Linux-only cluster config (exact exit code & token) | Verify the selected receipt with `Assert-OwnerBuild`, then run with synthetic POSIX inputs on Windows: `$out = & $arxdFg service cluster-config --role founder --out /arx/config/cluster.json --workspace /arx/work --state /arx/state --credentials /arx/credentials --wrap /arx/wrap --custody /arx/custody --history /arx/history --owner-socket /arx/run/owner.sock --peer 192.168.248.10:47614 --enrollment 192.168.248.10:47615 --operator-account operator --control-group arxcovo-control --agent-account arxagent --build-account arxbuild 2>&1; if ($LASTEXITCODE -ne 7 -or ($out -join '') -notmatch 'arxd: cluster-config-unsupported') { throw "Unexpected result: exit=$LASTEXITCODE out=$out" }` | Exits **7** with `arxd: cluster-config-unsupported`. (Missing/unrecognized flags return `arxd: usage`, exit 2; parsed invalid path/address values return `arxd: cluster-config-argument`, exit 3.) | `[ ] Pass  [ ] Fail` |
| M3.2 | Expired / reused join-code & enrollment fence tests | From the selected `$source` (Step 1 prelude set): `cargo test --locked -p arxd --lib cluster::enrollment::; if ($LASTEXITCODE -ne 0) { throw 'cluster enrollment tests failed' }` | Deterministic cluster enrollment tests pass, proving expired/reused join codes and invalid codecs are rejected. | `[ ] Pass  [ ] Fail` |
| M3.3 | Multi-host Linux cluster onboarding preflight (homelab, **unverified on real hardware**) | Follow `docs/host-onboarding.md` § "Pre-onboarding read-only checklist" on the Linux homelab host (cluster runtime is Linux-only). | Pre-onboarding read-only checks match expected UID/GID, directory modes, and systemd >= 254 requirements; physical multi-host cluster operation stays **unverified on real hardware**. | `[ ] Pass  [ ] Fail  [ ] Deferred` |

### M4 — Windows host + QEMU/WHPX test VMs

*Sources: `docs/KICKOFF.md` § "Scope of THIS run: v1, in order" item 4, `docs/dev-host-setup.md:27-28, 448-455`, `docs/m4-acceptance.md:103-119, 153-162`, `docs/adr/0079-defer-m4-owner-host-acceptance.md`, `crates/arxd/src/mcp/vm/inventory_reads.rs:133-158, 203-209`, `crates/arxd/src/mcp/vm/selected_test.rs:679`.*

| # | What to try | Exact command / MCP call / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M4.1 | Original owner fixture: verify reviewed QEMU payload hashes **before** executing unsigned QEMU | Verify `RECEIPT.txt` (`e0e33d3fb433c467f5f530bcb8cc8ce41bb8c3b10133bd54718915b7357b852e`), `MANIFEST.sha256` (`f1cf73c8ecae163e31467a3985fc13749aee1f12a8747756eb136108a1015759`), and every payload file in `D:\ArxcovoData\qemu\11.1.3\MANIFEST.sha256` first (`docs/dev-host-setup.md:27-28, 448-455`). **Only after all 136 payload hashes pass**, run `& 'D:\ArxcovoData\qemu\11.1.3\qemu-system-x86_64.exe' --version; if ($LASTEXITCODE -ne 0) { throw 'qemu --version failed' }` and `& 'D:\ArxcovoData\qemu\11.1.3\qemu-system-x86_64.exe' -accel help; if ($LASTEXITCODE -ne 0) { throw 'qemu -accel help failed' }`. | Receipt, manifest, and all 136 payload hashes match; QEMU reports `11.1.3` and `-accel help` lists `whpx` (confirms WHPX support in the binary only; real guest boot remains **unverified on real hardware**). | `[ ] Pass  [ ] Fail` |
| M4.2 | Deterministic unqualified launch-refusal fence | On Windows x64 from the pinned checkout after the D: prelude, run `cargo test --locked -p arxd --lib absent_and_unverified_opt_in_refuse_foreground_admission_without_charge`. Require exit 0. | Unqualified admission refuses with zero charge. Live VM capability and creation are assessed by the deferred qualification below. | `[ ] Pass  [ ] Fail` |
| M4.3 | Deterministic M4 acceptance client, custody & ledger suite | From the selected `$source` (Step 1 prelude set): `cargo test --locked -p arxd --test m4_acceptance; if ($LASTEXITCODE -ne 0) { throw 'm4_acceptance failed' }` (non-ignored checks; launches no QEMU) | Exits 0; verifies M4 acceptance client, schema, custody, and lease guards. | `[ ] Pass  [ ] Fail` |
| M4.4 | Full live Windows 11 + Ubuntu test VM journey (**accepted as deferred**, **unverified on real hardware**) | Only after completing Steps 3–5 qualification, preparing a private `ARX_M4_ACCEPTANCE_PLAN`, and ensuring an active, unlocked idle console (~5 h): `$env:ARX_M4_ACCEPTANCE_PLAN = '<private-plan.json>'; cargo test --locked -p arxd --test m4_acceptance -j 4 -- owner::owner_host_m4 --exact --ignored --nocapture; if ($LASTEXITCODE -ne 0) { throw 'owner_host_m4 failed' }` (`docs/m4-acceptance.md:103-119`) | Builds/selects both goldens, runs scripts, breaks Ubuntu marker (exit 7), restores snapshot, and confirms lease expiry cleanup. | `[ ] Pass  [ ] Fail  [ ] Deferred` |

### M5 — Script vault & templates over MCP (use Route 5C direct client, NOT the M2 relay)

*Sources: `docs/KICKOFF.md` § "Scope of THIS run: v1, in order" item 5 (line 82), `docs/m5-acceptance.md:61-86, 111-122`, `docs/adr/0057-script-vault.md`, `crates/arxd/src/vault/mcp.rs`, `crates/arxd/src/vault/store.rs:241-290, 465-466`, `crates/arxd/src/vault/read.rs:13-23, 75-146`, `crates/arxd/src/vm/model.rs:17-39`.*

| # | What to try | Exact command / MCP call / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M5.1 | Read declared template tool inventory | Direct foreground MCP (**Route 5C**): `template_tools` with `{}` | Returns Ubuntu recipe declared tools (`["arx-guest"]`) and Windows `recipe_unavailable` (`crates/arxd/src/vault/mcp.rs:186-192`). | `[ ] Pass  [ ] Fail` |
| M5.2 | Add, read back, list, and audit an immutable draft script | Generate a fresh timestamped `request_id` (`<ts16-rand16-hex>`). Call `vault_add_version` (`{"os":"ubuntu","name":"owner-smoke","script":"exit 0","request_id":"<ts16-rand16-hex>"}`), then `vault_get` (`{"version_id":"<version_id>"}`), then `vault_list` (`{}` — follow `next_cursor` if `owner-smoke` is past page 1), then `list_activity` (`{"source":"vault"}`). | `vault_add_version` returns `ok: true`, `operation_id`, and `version_id`. `vault_get` confirms that exact `version_id` with `state: "draft"`. `vault_list` shows `owner-smoke` (with `script_id` and optional `active_version_id`). `list_activity({"source":"vault"})` contains the audit row matching that exact `operation_id` and `version_id` (no delete tool exists in MCP — `ADR 0057`). | `[ ] Pass  [ ] Fail` |
| M5.3 | Safety fence: untested draft cannot activate | Direct MCP (**Route 5C**): `vault_activate` (`{"version_id":"<version_id>","request_id":"<fresh-ts16-rand16-hex>"}`) | Refused with `pass_required` (`docs/m5-acceptance.md`). | `[ ] Pass  [ ] Fail` |
| M5.4 | Test admission and deferred live broken-script acceptance | In the **same inventory-only foreground session, store and principal** as M5.2, send Route 5C's `vault_test_version` call with that draft's `version_id` and a fresh timestamped `request_id`. Separately run `Assert-OwnerSource; Set-Location -LiteralPath $source; cargo test --locked -p arxd --test m5_acceptance; if ($LASTEXITCODE -ne 0) { throw 'm5_acceptance failed' }` after Step 1. | The JSON-RPC reply has `result.isError: true` and `result.structuredContent: {"ok":false,"reason":"tester_unavailable"}`. The deterministic test exits 0. The deferred [live M5 journey](m5-acceptance.md) uses the qualified TEST fixture. The broken version queues, completes as `exited` with exit 7, and activation returns `pass_required` while the previously passing version stays active. The live journey is **unverified on real hardware**. | `[ ] Pass  [ ] Fail  [ ] Deferred` |

### M6 — Dashboard (record Foreground vs. Installed Service separately)

*Sources: `docs/KICKOFF.md` § "Scope of THIS run: v1, in order" item 6, `docs/m6-acceptance.md:10-40, 260-306`, `docs/dashboard-api.md`, `docs/g2-acceptance.md:199-203, 248-270`, `ui/tests/live/playwright.live.config.ts:17-60`, `ui/tests/live/dashboard.live.ts:96-267`, `ui/src/app/views/HostDetailView.tsx:258`.*

The foreground localhost dashboard has prior acceptance evidence (`docs/PROGRESS.md:1675, 1720`). Every installed-service dashboard check below is expected from source and **unverified on real hardware**. Check the separate Foreground and Installed boxes below so a foreground pass cannot appear as an installed-service pass.

| # | What to try | Exact command / browser action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| M6.1 | Endpoint attribution, login, wrong-password rejection & production bundle | Complete **Step 4.3** attribution before opening `http://127.0.0.1:47613/` (Installed service, **unverified on real hardware**), or complete **Route 5B** attribution before opening `http://localhost:47623/` (Foreground `m6-daemon.json`). Try a wrong password once, then sign in as `owner`. | No "Demo data" banner. Wrong password returns 401; valid password returns 200 and sets `__Host-arx_session` (`HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`). | Foreground: `[ ] Pass [ ] Fail`<br>Installed: `[ ] Pass [ ] Fail` |
| M6.2 | Literal Host boundary (installed only, **unverified on real hardware**) | After Step 4.3, send a credential-free request to the attributed socket with a deliberately different Host: `$http = curl.exe -q --noproxy "*" --connect-timeout 3 --max-time 5 --silent --show-error --output NUL --write-out "%{http_code}" --header "Host: localhost:47613" http://127.0.0.1:47613/api/v1/session; if ($LASTEXITCODE -ne 0 -or $http -cne "403") { throw "Installed Host probe failed" }`. | Curl exits 0 and reports HTTP 403 from the bound service. A connection failure cannot satisfy the test. | Installed: `[ ] Pass [ ] Fail` |
| M6.3 | Hosts, VMs, and Activity views | Open the signed-in dashboard and select Hosts, VMs, and Activity. | Hosts lists this x86_64 machine and may show no tools in the installed profile. Activity paginates newest-first. The baseline installed VMs view is empty. An installed profile with VM enrollment returns a typed 503 while dispatch is disarmed. Foreground VMs reflect the fixture linked to that daemon. | Foreground: `[ ] Pass [ ] Fail`<br>Installed: `[ ] Pass [ ] Fail` |
| M6.4 | Terminal and Console behavior | Open Host Terminal. Check VM Console only for a recognized foreground fixture VM. | Foreground terminal after Route 5B discovery runs an allowed tool such as `cargo --version`. An installed Ready worker returns HTTP 503 `owner_dashboard_isolation_unverified`, or the typed worker refusal if unavailable. The baseline installed Console has no VM to open and returns 404 if requested. A recognized foreground VM with no capture source returns HTTP 503 `unavailable`. | Foreground: `[ ] Pass [ ] Fail`<br>Installed Terminal: `[ ] Pass [ ] Fail`<br>Installed Console: Unavailable |
| M6.5 | Sign-out & session revocation | Click Sign out, then refresh or open `/api/v1/session` | `DELETE /api/v1/session` returns 204; subsequent `GET /api/v1/session` returns 401 and UI returns to Sign in. | Foreground: `[ ] Pass [ ] Fail`<br>Installed: `[ ] Pass [ ] Fail` |
| M6.6 | Isolated live-backend Playwright suite (optional, foreground fixture only) | Run the standalone sequence below in a fresh unelevated PowerShell 7.4+ shell (sets repo cwd, Step 1 D: scratch, checks port `47624` free across IPv4/IPv6, isolates `ARX_LIVE_ROOT` & `ARX_LIVE_SHOTS`, clears ambient `ARX_LIVE_PASSWORD`/`ARX_LIVE_RUN`). | All 8 tests (`reuseExistingServer: false`) pass against their own localhost foreground fixture (including its 503 unavailable-terminal fixture check, independent of both the real foreground Cargo terminal and the installed service) and write masked screenshots under the selected `$env:ARX_LIVE_SHOTS`. | Fixture: `[ ] Pass [ ] Fail` |

Complete runnable sequence for **M6.6** (re-applies D: scratch and verifies port `47624` across IPv4/IPv6 before launch):

```powershell
$ErrorActionPreference = 'Stop'
# Run Step 1 for the selected pin in this shell first:
Assert-OwnerBuild | Out-Null
Set-Location -LiteralPath $source
$portBusy = @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -Filter "LocalPort = 47624 AND State = 2" -OperationTimeoutSec 5 -ErrorAction Stop)
if ($portBusy.Count -ne 0) { throw "Port 47624 is already bound across IPv4/IPv6 (count=$($portBusy.Count))" }

$env:ARX_LIVE_PORT = '47624'
$runSuffix = [guid]::NewGuid().ToString('N')
$env:ARX_LIVE_ROOT = "$env:TMP\arx-live-dashboard-$runSuffix"
$env:ARX_LIVE_SHOTS = "$env:TMP\m6-live-screenshots\$runSuffix"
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
| SV.1 | Static VM and backup deletion fences | After the D: prelude, run `cargo test --locked -p arxd --lib foreground_snapshot_precheck_distinguishes_test_static_and_owned_compose_backup` and `cargo test --locked -p arxd --lib static_snapshot_keeps_origin_and_refuses_a_durable_b2_route`. Require exit 0 after each. | The deterministic tests verify static restore point protection. Live evidence needs the separately enrolled disposable fixture in the [static runbook](static-vm-acceptance.md). | `[ ] Pass  [ ] Fail` |
| SV.2 | Unqualified static Compose admission fence | After the D: prelude, run `cargo test --locked -p arxd --lib static_compose_network_fence_unverified_closes_foreground_admission`. Require exit 0. | The deterministic fixture withdraws the Compose recipe and reports `network_fence_unverified` for the enrolled capability. A missing `static_compose` field cannot establish the admission result. | `[ ] Pass  [ ] Fail` |
| SV.3 | Deterministic static VM schema, refusal mapping & offline restore tests | From the selected `$source` (Step 1 prelude set): `cargo test --locked -p arxd --test static_vm_acceptance; if ($LASTEXITCODE -ne 0) { throw 'static_vm_acceptance failed' }` (non-ignored checks) | Exits 0; verifies deterministic schema/refusal mapping, ledger assertions, and offline backup restore verification logic. | `[ ] Pass  [ ] Fail` |
| SV.4 | Live static Ubuntu VM, Calm Life Compose deploy & offline backup restore (**accepted as deferred**, **unverified on real hardware**) | Only after M4 + Docker qualification & G3 staging: follow `docs/static-vm-acceptance.md` (`static_vm_create`, `vm_start`, `compose_deploy`, `compose_backup`, `arxd.exe backup-verify-restore --plan <restore-plan.json>`) | Static VM survives lifetime sweep, serves private HTTPS markers, `backup-verify-restore` exits 0 with `{"version":1,"code":"verified",...}`, and agent delete attempts are refused. | `[ ] Pass  [ ] Fail  [ ] Deferred` |

### Cloudflare Tunnel publishing (OFF by default — ADR 0058)

*Sources: `docs/adr/0058-v1-scope-static-vms-and-cloudflare.md`, `docs/static-vm-acceptance.md` § "Optional public tunnel journey", `scripts/seal-cloudflare-credentials.ps1`, `scripts/test-seal-cloudflare-credentials.ps1:9, 38-42, 564-566`, `crates/arxd/src/mcp/vm.rs:167, 1276-1283`, `crates/arxd/src/mcp/vm/mutation.rs:83-87`, `crates/arxd/src/mcp/vm/tests/publication_admission.rs:19-59`, `crates/arxd/tests/static_vm_acceptance/owner.rs:596-617`.*

| # | What to try | Exact command / MCP call / action | Expected result | Pass / Fail |
| --- | --- | --- | --- | --- |
| CF.1 | Publishing stays off by default | After the D: prelude, run `cargo test --locked -p arxd --lib cloudflare_publication_follows_foreground_policy_origin_and_dns` and the ledger checks in SV.3. Require exit 0. | The fake-backed test proves `public_sites_disabled` on the default route before qualification and exercises opt-in publish and unpublish against fake dependencies. For the deferred live witness, use the [static VM acceptance fixture](static-vm-acceptance.md#optional-public-tunnel-journey). A default-off refusal may record a local audit row while public bindings stay empty. | `[ ] Pass  [ ] Fail` |
| CF.2 | Synthetic DPAPI credential-sealing self-test (no real Cloudflare secrets; optional) | Select the original pin in Step 1. Unelevated, **only if you intend to let the script create and clean up temporary private `D:\ArxcovoData\tmp-seal-test-*` directories**: `Assert-OriginalPin; Assert-OwnerSource; pwsh -NoProfile -File "$source\scripts\test-seal-cloudflare-credentials.ps1"; if ($LASTEXITCODE -ne 0) { throw "test-seal-cloudflare-credentials failed (exit $LASTEXITCODE)" }` (`scripts/test-seal-cloudflare-credentials.ps1:9, 38-42, 564-566`) | Exits 0 using synthetic values; confirms secrets are never taken as CLI args/env vars, active transcripts are refused, and daemon config is never edited to enable publishing. | `[ ] Pass  [ ] Fail` |
| CF.3 | Explicit opt-in publish & reversible unpublish (**accepted as deferred**, **unverified on real hardware**) | Original owner fixture only, after SV.4 passes: seal real credentials with `scripts\seal-cloudflare-credentials.ps1`, prepare the complete separate public profile (`allow_agent_public_sites: true`) and independent witness procedure in `docs/static-vm-acceptance.md#optional-public-tunnel-journey`, and run `owner::owner_host_public_tunnel --exact --ignored` under `cargo test --locked -p arxd --test static_vm_acceptance`. | `publish_site` exposes the enrolled route, restart requires explicit republish, and `unpublish_site` stops local ingress and removes owned DNS records. | `[ ] Pass  [ ] Fail  [ ] Deferred` |

---

## (c) Deferred or Unverified on Real Hardware

Taken from `docs/PROGRESS.md`, `docs/ROADMAP.md`, and the ADRs listed below. No entry here counts as a hardware pass.

| Area | Status & source | What you will see instead |
| --- | --- | --- |
| **M2 corrected acceptance relay (`acceptance-stdio.py`)** | Implemented and unit-tested (`test_m2_relay.py`), **unverified on real hardware** (`docs/PROGRESS.md:2432`, `docs/m2-acceptance.md:8-9`). Prior M2 pass used the direct client (`docs/PROGRESS.md:1588`). | Expected from source: `prepare-owner.ps1` routes Claude Code through `acceptance-stdio.py` and writes sanitized `evidence\m2-mcp.jsonl` with derived fields. |
| **M4 live Steps 3–5 & full TEST qualification (`owner_host_m4`)** | Accepted as deferred (owner 2026-11-28), **unverified on real hardware** (`docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/m4-acceptance.md`, `docs/PROGRESS.md`). Steps 1–2 passed on 2026-11-28 with manual workarounds; Steps 3–5 not run. | Foreground `vm_catalog({})` returns `ok: true` with `capability.available: false` and a native refusal such as `qualification_missing`; the M4 acceptance driver reports `admission_closed`, `daemon_qualification_evidence_unavailable`, or `windows_boot_evidence_unavailable`. |
| **M5 live throwaway-VM script testing (`owner_host_m5`)** | Deferred by dependence on M4 qualification, **unverified on real hardware** (`docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/m5-acceptance.md`). | In Route 5C, `vault_test_version` on the same owned draft with a fresh request ID returns `result.isError: true` and `result.structuredContent: {"ok":false,"reason":"tester_unavailable"}`. On a separately enrolled unqualified `test_vms` profile, a fresh test of its own draft returns `vm_admission_closed`. `vault_activate` refuses an untested draft with `pass_required`. |
| **Live static VM, Docker Compose hosting, Calm Life deploy & backup/restore (G3)** | Accepted as deferred (owner 2026-11-28), **unverified on real hardware** (`docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/adr/0084-owner-gate-decisions-2026-11-29.md`, `docs/static-vm-acceptance.md`, `docs/g3-staging-run-sheet.md`, `crates/arxd/src/mcp/vm.rs:155, 324`, `crates/arxd/src/mcp/vm/selected_static.rs:270, 361-365`). | On a static Compose profile without qualification/network proof, `vm_catalog` reports `capability.static_compose` as unavailable with MCP wire reason `network_fence_unverified` and withdraws the Compose recipe. Internally, host-port/mode startup mismatches fail with `EgressRefusal::ModeUnqualified` or `EgressRefusal::HostPortUnheld`. |
| **Live Cloudflare Tunnel publishing (`owner_host_public_tunnel`)** | Accepted as deferred (owner 2026-11-28), **unverified on real hardware** (`docs/adr/0058-v1-scope-static-vms-and-cloudflare.md`, `docs/adr/0079-defer-m4-owner-host-acceptance.md`, `docs/static-vm-acceptance.md`). | `publish_site` refuses with `public_sites_disabled` by default; explicit publishing stays closed until a qualified static VM, sealed DPAPI credentials, and enrolled `cloudflared` connector exist. |
| **Installed Windows service owner-worker dispatch, service dashboard & logged-off behavior (G2 PR 7)** | Owner-present G2 smoke pending; installed SCM, service dashboard, session-0→interactive launch, UAC/Entra token observations, and all logged-off paths are **unverified on real hardware** (`docs/adr/0086-windows-service-dashboard-and-owner-worker.md:125-130, 168-172`, `docs/g2-acceptance.md`, `docs/PROGRESS.md`). | Expected from source: service serves inventory, activity, and dashboard read views; with a Ready worker, MCP execution/VM calls return `owner_dispatch_unverified` and dashboard terminal mint returns HTTP 503 `owner_dashboard_isolation_unverified`; when the worker is absent or logged off, calls return `owner_session_absent` or the worker's typed refusal. |
| **Static VMs surviving Windows owner logoff (ADR 0086 Option B)** | Deferred to post-v1 (`docs/adr/0086-windows-service-dashboard-and-owner-worker.md` § "Owner decision on static VMs at logoff", `docs/ROADMAP.md` § "Known issues / later release"). | The design stops owner-worker-owned VMs at Windows sign-out and recovers their state at the next eligible logon. Production VM dispatch is disarmed at this pin, so this kit cannot exercise that lifecycle. |
| **Legacy Windows dedicated-account execution** | Explicit legacy configuration remains compatible; it is not the installing-owner default or a setup requirement (ADR 0094). The foreground dedicated choice still reports `dedicated_account_setup_required`; installed dedicated-profile acceptance remains **unverified on real hardware** (`docs/service-install.md`, `docs/windows-execution-accounts.md`, `docs/adr/0029-owner-selectable-windows-execution-account.md`). | Do not create an account for new owner-profile setup, migrate a retained config automatically, or fall back between identities. The Windows owner profile uses `--owner-sid` and still needs G2 owner-present acceptance. |
| **Dashboard VM Console, deployed HTTPS (`dashboard.tls`), and Electron live host connection** | Console screendump capture unwired; deployed HTTPS **unverified on real hardware**; Electron host picker post-v1 (`docs/m6-acceptance.md`, `docs/dashboard-api.md` § "Desktop"). | `POST /api/v1/vms/{id}/console` returns HTTP 503 `unavailable` with no frame; Electron shell answers every `/api/*` call with HTTP 503 `unavailable`. |
| **Linux owner-account service execution & Linux homelab L2 onboarding** | Staged on the Linux homelab host at 0 secret cards; Linux owner-execution backend not yet built; live systemd activation **unverified on real hardware** (`docs/adr/0091-linux-owner-account-service-profile.md`, `docs/adr/0088-homelab-agent-sudo-via-secret-cards.md`, `docs/PROGRESS.md`). | `service configure --owner-account <user>` and lifecycle verbs work in source, while command execution fails closed with `owner_session_absent` (`execution.available: false`). |
| **macOS `launchd` service & Mac mini onboarding** | Absence tuple pinned from hosted CI, loaded-job grammar synthetic, no macOS UID-sweep executor, no cluster support; **unverified on real hardware** (`docs/host-onboarding.md`, `docs/service-install.md`). | `service status` fails closed with `arxd: service-manager` if real `launchctl` loaded output differs from the synthetic grammar; execution reports `available: false`; `service cluster-config` returns `arxd: cluster-config-unsupported`. |
| **Cluster cross-host build & physical multi-host hardware (M3)** | Linux-only in source; hosted Linux three-container acceptance is recorded in CI (with C14 non-blocking and three C13 signatures quarantined: `mint-refused`, `promotion-transfer-process-exited`, and `join-refused` at admission exchange — `docs/ROADMAP.md:61, 102`); **physical multi-host hardware** is **unverified on real hardware** (`docs/host-onboarding.md`, `docs/adr/0048-linux-cluster-build-executor.md`, `docs/adr/0049-target-authorized-build.md`). | Windows and macOS refuse `service cluster-config` (`arxd: cluster-config-unsupported`, exit 7) and `service configure --cluster-config` (`arxd: service-config`, exit 3); targeted cross-host `run_command` exists only on Linux cluster nodes. |
| **Homelab observer packet & Windows ARM64 observer DLL** | Pending re-pin (#556/#563/#595) and live deployment; **unverified on real hardware** (`docs/PROGRESS.md`, `docs/ROADMAP.md`). | Off-host G3 receiver capture stays offline until the re-pinned observer packet is reviewed and deployed. |

---

## (d) Bug Reporting and Re-Pinning

Found a bug, mismatch, or unexpected refusal during testing? Use the bug report template, triage rules, and pin policy in **[docs/v1-feedback.md](v1-feedback.md)**.
