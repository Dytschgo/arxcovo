<#
.SYNOPSIS
Builds and stages the ADR 0087 policy v2 patched QEMU/libslirp bundle.

.DESCRIPTION
Non-elevated and offline. Every write goes under -Root, which must be a new
or empty directory on D:. The script never writes the -InstallPath; that
string is only the configure prefix baked into the bundle. Installing the
staged bundle is a separate, later copy into a new directory.

Stages: verify pinned inputs and toolchain, extract, apply the patch,
configure, build with a resource monitor, run the libslirp policy tests,
package the portable payload, then write MANIFEST.sha256, RECEIPT.txt and
the JSON receipt (public-egress-v2-receipt.json) under -Root.

Determinism: the inputs are pinned by SHA-256, the toolchain package set
is checked against the lock and full inventory pin below, every UCRT64
package's installed files are checked against their package hashes,
SOURCE_DATE_EPOCH=315532800 (1980-01-01, the earliest ZIP time QEMU's Python
venv accepts) fixes embedded and PE timestamps, and -ffile-prefix-map removes
the build root from debug and __FILE__ strings, so a rebuild from another
-Root produces the same payload. The receipts record no machine-specific
data: the build root appears only as <root>, the job count is omitted, and
the policy harness runs with a fixed GLib seed. Two builds from distinct
roots must match byte-for-byte in the payload, MANIFEST.sha256, RECEIPT.txt
and the JSON receipt; that comparison is a separate check.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Root,
    [Parameter(Mandatory)] [string] $Downloads,
    [string] $Toolchain = 'D:/ArxcovoData/toolchains/msys64',
    [string] $Patch = (Join-Path $PSScriptRoot 'arxcovo-public-egress-v2.patch'),
    [string] $InstallPath = 'D:/ArxcovoData/qemu/11.1.3-arx-egress-3',
    [switch] $RefusalTrace,
    [ValidateRange(1, 8)] [int] $Jobs = 4,
    [long] $RamReserve = 16GB,
    [long] $CFloor = 20GB
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Build = '11.1.3-arx-egress-3'
$ReceiptName = 'public-egress-v2-receipt.json'
$BuildDescription = 'ADR 0087 PR 2a, patched libslirp implementing egress policy versions 1 and 2.'
if ($RefusalTrace) {
    $Build = '11.1.3-arx-egress-4'
    $ReceiptName = 'public-egress-refusal-trace-receipt.json'
    $BuildDescription = 'ADR 0087 amendment 2, patched libslirp with fixture-only refusal observation.'
    if (!$PSBoundParameters.ContainsKey('InstallPath')) {
        $InstallPath = "D:/ArxcovoData/qemu/$Build"
    }
}
$Pins = [ordered]@{
    'qemu-11.1.3.tar.xz'       = '5a8289c7940dc77d3873c81a6c29ba3afe1446fc9d36e77fa1658cdbecb84b22'
    'qemu-11.1.3.tar.xz.sig'   = '362dc9aacb38575aea217380b55065416843dc84cbaf0dd58aab5a5e44d41c8f'
    'libslirp-v4.9.7.tar.bz2'  = '363dfacf2821758c52388303b691093030b43ce8fd63142a55e878cbeb9a889c'
    'PKGBUILD.libslirp'        = 'a5ed73ec3656c530a2c92dd136a0ecdb7ed15c0087f1c3630141829e420bbebc'
}
$Fingerprint = 'CEACC9E15534EBABB82D3FA03353C9CEF108B584'
$Packages = @(
    'mingw-w64-ucrt-x86_64-binutils 2.47-5'
    'mingw-w64-ucrt-x86_64-gcc 16.2.0-7'
    'mingw-w64-ucrt-x86_64-gettext-runtime 1.0-1'
    'mingw-w64-ucrt-x86_64-glib2 2.90.1-1'
    'mingw-w64-ucrt-x86_64-libiconv 1.19.1-1'
    'mingw-w64-ucrt-x86_64-meson 1.12.1-2'
    'mingw-w64-ucrt-x86_64-ninja 1.13.2-1'
    'mingw-w64-ucrt-x86_64-pcre2 10.49-2'
    'mingw-w64-ucrt-x86_64-pixman 0.46.4-3'
    'mingw-w64-ucrt-x86_64-pkgconf 1~3.0.11-2'
    'mingw-w64-ucrt-x86_64-python 3.14.10-4'
    'mingw-w64-ucrt-x86_64-zlib 1.4-2'
    'mingw-w64-ucrt-x86_64-zstd 1.5.7-2'
)
# SHA-256 of the complete `pacman -Q` inventory, one LF-terminated line per
# package (132 packages, 45 of them UCRT64).
$Inventory = '91484b418f4684a8e908926adc8780534eb1dc3930c93eac50ba6781b439cbad'
# A fixed GLib test seed keeps the harness output reproducible.
$TestSeed = 'R02S00000000000000000000000000000000'
$Targets = @(
    'qemu-system-x86_64.exe', 'qemu-img.exe', 'trace/trace-events-all',
    'pc-bios/edk2-aarch64-code.fd', 'pc-bios/edk2-arm-code.fd', 'pc-bios/edk2-arm-vars.fd',
    'pc-bios/edk2-riscv-code.fd', 'pc-bios/edk2-riscv-vars.fd', 'pc-bios/edk2-i386-code.fd',
    'pc-bios/edk2-i386-secure-code.fd', 'pc-bios/edk2-i386-vars.fd', 'pc-bios/edk2-x86_64-code.fd',
    'pc-bios/edk2-x86_64-secure-code.fd', 'pc-bios/edk2-loongarch64-code.fd',
    'pc-bios/edk2-loongarch64-vars.fd', 'subprojects/slirp/arx-egress-test.exe'
)

function Sha([string] $File) { (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant() }
function WriteLf([string] $Path, [string] $Text) {
    [IO.File]::WriteAllText($Path, $Text.Replace("`r", '').TrimEnd([char]10) + [char]10)
}
function Posix([string] $Path) {
    $p = [IO.Path]::GetFullPath($Path).Replace('\', '/')
    '/' + $p.Substring(0, 1).ToLowerInvariant() + $p.Substring(2)
}
function Step([string] $Name) { "== $Name $([DateTime]::UtcNow.ToString('o'))" }

# --- Root, scratch and resource admission ---------------------------------
$Root = [IO.Path]::GetFullPath($Root).TrimEnd('\')
if ($Root -notmatch '^D:\\[^\\]') { throw 'Root must be a directory on D:' }
if ((Test-Path -LiteralPath $Root) -and (Get-ChildItem -LiteralPath $Root -Force)) {
    throw 'Root must be new or empty'
}
New-Item -ItemType Directory -Force -Path $Root | Out-Null
# Neither the root nor any ancestor may be a junction, symlink or other
# reparse point, so every write stays on the verified D: path.
for ($dir = Get-Item -LiteralPath $Root -Force; $dir; $dir = $dir.Parent) {
    if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point at $($dir.FullName)" }
}
foreach ($dir in 'tmp', 'logs', 'msys-home', 'gnupg', 'stage') {
    New-Item -ItemType Directory -Force -Path "$Root\$dir" | Out-Null
}
$Git = @((Get-Command git -CommandType Application).Source)[0]
$Downloads = [IO.Path]::GetFullPath($Downloads).Replace('\', '/')
$env:TMP = $env:TEMP = "$Root\tmp"
$env:CARGO_TARGET_DIR = "$Root\cargo-target"
$env:ARX_OBSERVER_ROOT = "$Root\observer"
$env:ARX_SCRATCH_ROOT = $Root
$env:HOME = "$Root\msys-home"
$env:GNUPGHOME = Posix "$Root\gnupg"
$env:MSYSTEM = 'UCRT64'
$env:MSYS2_PATH_TYPE = 'minimal'
$env:PYTHONNOUSERSITE = '1'
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:XDG_CACHE_HOME = "$Root\xdg-cache"
$env:SOURCE_DATE_EPOCH = '315532800'
$env:PATH = "$Toolchain/ucrt64/bin;$Toolchain/usr/bin;$env:SystemRoot\System32;$env:SystemRoot"
$Log = "$Root\logs"
$Bash = "$Toolchain/usr/bin/bash.exe"
$Python = "$Toolchain/ucrt64/bin/python.exe"

function Resources {
    $ram = (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory * 1KB
    [pscustomobject]@{ CFree = (Get-PSDrive C).Free; Ram = $ram }
}
$r = Resources
"TMP=$env:TMP TEMP=$env:TEMP CARGO_TARGET_DIR=$env:CARGO_TARGET_DIR CFree=$($r.CFree) AvailableRam=$($r.Ram) Jobs=$Jobs"
if ($r.CFree -lt $CFloor) { throw 'C: is below the free-space floor' }
if ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Refusing an elevated token' }

# --- Pinned inputs, signature and toolchain lock ---------------------------
Step 'verify inputs'
foreach ($name in $Pins.Keys) {
    $actual = Sha "$Downloads/$name"
    if ($actual -ne $Pins[$name]) { throw "Pinned input $name has SHA-256 $actual" }
}
$slirpCommit = (Get-Content -Raw -LiteralPath "$Downloads/PKGBUILD.libslirp.commit").Trim()
& "$Toolchain/usr/bin/gpg.exe" --batch --import "$Downloads/$Fingerprint" *> "$Log/gpg-import.log"
$status = & "$Toolchain/usr/bin/gpg.exe" --batch --status-fd 1 --verify `
    "$Downloads/qemu-11.1.3.tar.xz.sig" "$Downloads/qemu-11.1.3.tar.xz" 2> "$Log/qemu-signature.log"
$status | Set-Content -LiteralPath "$Log/qemu-signature-status.log"
if (!($status -match "^\[GNUPG:\] VALIDSIG $Fingerprint ")) { throw 'QEMU signature did not verify' }
$installed = & "$Toolchain/usr/bin/pacman.exe" -Q --root $Toolchain 2> $null
$installed | Set-Content -LiteralPath "$Log/pacman-versions.txt"
foreach ($package in $Packages) {
    if ($installed -notcontains $package) { throw "Toolchain lock mismatch: $package" }
}
$inventoryHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData(
        [Text.Encoding]::ASCII.GetBytes(($installed -join "`n") + "`n"))).ToLowerInvariant()
if ($inventoryHash -ne $Inventory) { throw "Toolchain inventory has SHA-256 $inventoryHash" }
# Every installed UCRT64 file must match its package's recorded SHA-256.
$ucrt = @($installed | ForEach-Object { ($_ -split ' ')[0] } | Where-Object { $_ -like 'mingw-w64-ucrt-x86_64-*' })
$check = & "$Toolchain/usr/bin/pacman.exe" -Qkk --root $Toolchain @ucrt 2>&1
$check | Set-Content -LiteralPath "$Log/pacman-verify.log"
$clean = @($check | Where-Object { $_ -match '^\S+: \d+ total files, 0 altered files$' })
if ($LASTEXITCODE -or $clean.Count -ne $ucrt.Count -or $check.Count -ne $ucrt.Count) {
    throw 'UCRT64 toolchain files do not match their packages'
}
$patches = [ordered]@{ 'arxcovo-public-egress-v2.patch' = $Patch }
if ($RefusalTrace) {
    $patches['arxcovo-refusal-trace.patch'] = Join-Path $PSScriptRoot 'arxcovo-refusal-trace.patch'
}
$patchHashes = [ordered]@{}
foreach ($name in $patches.Keys) {
    $patchHashes[$name] = Sha $patches[$name]
    "patch $name $($patchHashes[$name])"
}
$patchHash = $patchHashes['arxcovo-public-egress-v2.patch']
$patchLines = ($patchHashes.Keys | ForEach-Object { "Patch tools/qemu/$_ SHA-256 $($patchHashes[$_])" }) -join "`n"

# --- Source tree -------------------------------------------------------------
Step 'extract'
$source = "$Root\source\qemu-11.1.3"
& $Python -I -B "$PSScriptRoot/extract-source.py" "$Downloads/qemu-11.1.3.tar.xz" $source 'qemu-11.1.3' *> "$Log/extract-qemu.log"
if ($LASTEXITCODE) { throw 'QEMU extraction failed' }
& $Python -I -B "$PSScriptRoot/extract-source.py" "$Downloads/libslirp-v4.9.7.tar.bz2" "$source\subprojects\slirp" 'libslirp-v4.9.7' *> "$Log/extract-slirp.log"
if ($LASTEXITCODE) { throw 'libslirp extraction failed' }
Push-Location -LiteralPath $source
try {
    foreach ($name in $patches.Keys) {
        & $Git -c core.autocrlf=false apply --check $patches[$name] *>> "$Log/patch.log"
        if ($LASTEXITCODE) { throw "Patch does not apply: $name" }
        & $Git -c core.autocrlf=false apply $patches[$name] *>> "$Log/patch.log"
        if ($LASTEXITCODE) { throw "Patch apply failed: $name" }
    }
} finally { Pop-Location }

# --- Configure ---------------------------------------------------------------
Step 'configure'
$buildDir = "$Root\build"
New-Item -ItemType Directory -Path $buildDir | Out-Null
$prefixMap = "-ffile-prefix-map=$(([IO.Path]::GetFullPath($Root)).Replace('\', '/'))=/arx"
$arguments = @(
    '--target-list=x86_64-softmmu', '--enable-whpx', '--enable-tools',
    '--enable-slirp', '--enable-zstd', '--disable-gtk', '--disable-sdl',
    '--disable-opengl', '--disable-vnc', '--disable-spice', '--disable-guest-agent',
    '--disable-docs', '--disable-werror', '--disable-download', '--enable-strip',
    "--extra-cflags=$prefixMap", "--prefix=$InstallPath", '--bindir=.', '--datadir=.',
    '--with-suffix=share'
)
$quoted = ($arguments | ForEach-Object { "'" + $_.Replace("'", "'\''") + "'" }) -join ' '
# The receipts name the build root only as <root>.
$recordedArguments = @($arguments | ForEach-Object {
        if ($_ -eq "--extra-cflags=$prefixMap") { '--extra-cflags=-ffile-prefix-map=<root>=/arx' } else { $_ }
    })
$configure = "set -euo pipefail; export PATH=/ucrt64/bin:/usr/bin:/c/Windows/System32:/c/Windows " +
    "TMPDIR=$(Posix "$Root\tmp") SOURCE_DATE_EPOCH=315532800; cd $(Posix $buildDir); " +
    "$(Posix $source)/configure $quoted"
& $Bash -c $configure *> "$Log/configure.log"
if ($LASTEXITCODE) { throw 'configure failed' }
foreach ($want in 'WHPX support\s*:\s*YES', 'slirp support\s*:\s*YES') {
    if (!(Select-String -Quiet -LiteralPath "$Log/configure.log" $want)) { throw "configure lacks $want" }
}

# --- Build under the owner reserve ------------------------------------------
Step 'build'
$ninja = Start-Process -FilePath "$Toolchain/ucrt64/bin/ninja.exe" -PassThru -WindowStyle Hidden `
    -ArgumentList (@('-C', $buildDir, '-j', "$Jobs") + $Targets) `
    -RedirectStandardOutput "$Log/build.log" -RedirectStandardError "$Log/build.err"
while (!$ninja.WaitForExit(3000)) {
    $r = Resources
    if ($r.Ram -lt $RamReserve -or $r.CFree -lt $CFloor) {
        "Reserve reached CFree=$($r.CFree) Ram=$($r.Ram); stopping task-owned ninja $($ninja.Id)"
        taskkill.exe /F /T /PID $ninja.Id | Out-Null
        exit 125
    }
}
if ($ninja.ExitCode) { Get-Content "$Log/build.log" -Tail 30; throw 'build failed' }

# --- libslirp policy tests ---------------------------------------------------
Step 'test'
& "$buildDir\subprojects\slirp\arx-egress-test.exe" "--seed=$TestSeed" *> "$Log/unit.log"
$unit = $LASTEXITCODE
Get-Content "$Log/unit.log"
if ($unit -or (Select-String -Quiet -LiteralPath "$Log/unit.log" '^not ok')) { throw 'arx-egress tests failed' }
# The receipt keeps only the plan and result lines; the raw TAP stays in logs.
$results = @(Get-Content -LiteralPath "$Log/unit.log" | Where-Object { $_ -match '^(1\.\.\d+|ok \d+ \S+)$' })
$plan = @($results | Where-Object { $_ -match '^1\.\.' })
if ($plan.Count -ne 1 -or $results.Count -ne 1 + [int]$plan[0].Substring(3)) { throw 'Incomplete arx-egress TAP' }

# --- Package -----------------------------------------------------------------
Step 'package'
$stage = "$Root\stage\$Build"
New-Item -ItemType Directory -Path $stage | Out-Null
$bin = "$Toolchain\ucrt64\bin"
$intro = Get-Content -LiteralPath "$buildDir\meson-info\intro-installed.json" -Raw | ConvertFrom-Json -AsHashtable
$prefix = [IO.Path]::GetFullPath($InstallPath)
$firmware = @($intro.GetEnumerator() | Where-Object {
        [IO.Path]::GetFullPath($_.Value).StartsWith("$prefix\share\", [StringComparison]::OrdinalIgnoreCase)
    } | Sort-Object { $_.Value })
if ($firmware.Count -lt 20) { throw 'Incomplete Meson firmware install manifest' }
foreach ($entry in $firmware) {
    $from = [IO.Path]::GetFullPath($entry.Key)
    if (!$from.StartsWith("$buildDir\", [StringComparison]::OrdinalIgnoreCase) -and
        !$from.StartsWith("$source\", [StringComparison]::OrdinalIgnoreCase)) { throw "Firmware origin $from" }
    $to = Join-Path $stage ([IO.Path]::GetRelativePath($prefix, $entry.Value))
    New-Item -ItemType Directory -Force -Path (Split-Path $to) | Out-Null
    Copy-Item -LiteralPath $from -Destination $to
}
Copy-Item -LiteralPath "$source\COPYING", "$source\COPYING.LIB" -Destination $stage
Copy-Item -LiteralPath "$source\subprojects\slirp\COPYRIGHT" -Destination "$stage\COPYING.libslirp"
$queue = [Collections.Generic.Queue[string]]::new()
$seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($name in 'qemu-system-x86_64.exe', 'qemu-img.exe') {
    Copy-Item -LiteralPath "$buildDir\$name" -Destination $stage
    & "$bin\strip.exe" --strip-debug "$stage\$name"
    if ($LASTEXITCODE) { throw "strip failed for $name" }
    $queue.Enqueue($name); $null = $seen.Add($name)
}
$imports = [Collections.Generic.List[string]]::new()
while ($queue.Count) {
    $name = $queue.Dequeue()
    $data = & "$bin\objdump.exe" -p "$stage\$name"
    if ($LASTEXITCODE -or !($data -match 'file format pei-x86-64')) { throw "Invalid x64 PE $name" }
    foreach ($m in ($data | Select-String 'DLL Name:\s+([A-Za-z0-9_.+-]+\.dll)\s*$')) {
        $dll = $m.Matches[0].Groups[1].Value
        if ($dll -match '^libslirp') { throw 'QEMU links a shared libslirp' }
        if (Test-Path -LiteralPath "$bin\$dll" -PathType Leaf) {
            $imports.Add("$name -> $dll (UCRT64)")
            if ($seen.Add($dll)) { Copy-Item -LiteralPath "$bin\$dll" -Destination $stage; $queue.Enqueue($dll) }
        } elseif ($dll -match '^(api|ext)-ms-win-' -or (Test-Path -LiteralPath "$env:SystemRoot\System32\$dll" -PathType Leaf)) {
            $imports.Add("$name -> $dll (Windows)")
        } else { throw "Unresolved import $dll in $name" }
    }
}
$imports | Set-Content -LiteralPath "$Log/imports.log"

# --- Manifest and receipts -----------------------------------------------------
Step 'receipt'
$entries = Get-ChildItem -LiteralPath $stage -Recurse -Force
if ($entries | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }) { throw 'Reparse point in payload' }
$files = @($entries | Where-Object { !$_.PSIsContainer } |
        ForEach-Object { [IO.Path]::GetRelativePath($stage, $_.FullName).Replace('\', '/') })
[Array]::Sort($files, [StringComparer]::Ordinal)
WriteLf "$stage\MANIFEST.sha256" (($files | ForEach-Object { "$(Sha "$stage\$_")  $_" }) -join "`n")
$qemu = Sha "$stage\qemu-system-x86_64.exe"
$img = Sha "$stage\qemu-img.exe"
$manifest = Sha "$stage\MANIFEST.sha256"
$size = { param($p) (Get-Item -LiteralPath "$stage\$p").Length }
$tools = @($installed | Where-Object { $Packages -contains $_ })
WriteLf "$stage\RECEIPT.txt" @"
# QEMU $Build Windows x64 receipt

Build: $BuildDescription
Configure prefix: $InstallPath (the staged payload is relocatable).

## Pinned inputs

QEMU archive qemu-11.1.3.tar.xz SHA-256 $($Pins['qemu-11.1.3.tar.xz'])
QEMU detached signature SHA-256 $($Pins['qemu-11.1.3.tar.xz.sig']), GnuPG VALIDSIG $Fingerprint
libslirp archive libslirp-v4.9.7.tar.bz2 SHA-256 $($Pins['libslirp-v4.9.7.tar.bz2'])
libslirp provenance: MSYS2 4.9.7-2 recipe at $slirpCommit, recipe SHA-256 $($Pins['PKGBUILD.libslirp'])
$patchLines
Policy versions implemented: 1 (public-only) and 2 (mode=open|public_only, optional host_port).

## Toolchain and configure

MSYS2 UCRT64 from the verified x64 base 20261120, SOURCE_DATE_EPOCH=315532800.
$($tools -join "`n")
Full pacman inventory: $($installed.Count) packages, SHA-256 $Inventory.
Every file of the $($ucrt.Count) UCRT64 packages matched its package SHA-256 (pacman -Qkk).
The MSYS runtime packages are inventoried by version only.
Configure arguments: $($recordedArguments -join ' ')
slirp: patched 4.9.7 statically linked.

## Payload

qemu-system-x86_64.exe $(& $size 'qemu-system-x86_64.exe') bytes SHA-256 $qemu
qemu-img.exe $(& $size 'qemu-img.exe') bytes SHA-256 $img
share/edk2-x86_64-code.fd $(& $size 'share/edk2-x86_64-code.fd') bytes SHA-256 $(Sha "$stage\share\edk2-x86_64-code.fd")
share/edk2-i386-vars.fd $(& $size 'share/edk2-i386-vars.fd') bytes SHA-256 $(Sha "$stage\share\edk2-i386-vars.fd")
MANIFEST.sha256 lists $($files.Count) payload files, excluding itself and this receipt.
MANIFEST.sha256 SHA-256 $manifest
Neither executable imports a shared libslirp. Imports resolved from UCRT64 or Windows only.

## libslirp policy tests

arx-egress-test --seed=$TestSeed
$($results -join "`n")

Guest boot, open and public-only egress, the host-port path and route drift are
**unverified on real hardware**.
"@
$receipt = Sha "$stage\RECEIPT.txt"
$pin = { param($p) [ordered]@{ size = (& $size $p); sha256 = (Sha "$stage\$p") } }
$json = [ordered]@{
    schema_version = 1
    build = $Build
    manifest_id = 'qemu-11.1.3-arx-public-egress-windows-x64'
    architecture = 'windows-x86_64'
    install_path = $InstallPath
    max_policy_version = 2
    qemu_source = [ordered]@{
        version = '11.1.3'; url = 'https://download.qemu.org/qemu-11.1.3.tar.xz'
        sha256 = $Pins['qemu-11.1.3.tar.xz']; signature_sha256 = $Pins['qemu-11.1.3.tar.xz.sig']
        signature_fingerprint = $Fingerprint
    }
    libslirp_source = [ordered]@{
        version = '4.9.7'
        url = 'https://gitlab.freedesktop.org/slirp/libslirp/-/archive/v4.9.7/libslirp-v4.9.7.tar.bz2'
        sha256 = $Pins['libslirp-v4.9.7.tar.bz2']; msys2_recipe_commit = $slirpCommit
        msys2_recipe_sha256 = $Pins['PKGBUILD.libslirp']; linkage = 'static'
    }
    patch_file = 'tools/qemu/arxcovo-public-egress-v2.patch'
    patch_sha256 = $patchHash
    build_script_sha256 = (Sha $PSCommandPath)
    extract_script_sha256 = (Sha "$PSScriptRoot/extract-source.py")
    toolchain = [ordered]@{
        name = 'MSYS2 UCRT64'; msys2_base = '20261120'
        base_sha256 = 'adde59fcb53760bd0fd2aa3c3e8da516f03159b771dc62b77c340e4ac187fcdd'
        source_date_epoch = 315532800; packages = $tools
        inventory_count = $installed.Count; inventory_sha256 = $Inventory
        ucrt64_verified_packages = $ucrt.Count
    }
    configure = [ordered]@{ arguments = $recordedArguments }
    test_seed = $TestSeed
    test_results = $results
    manifest_file = 'MANIFEST.sha256'; manifest_sha256 = $manifest
    manifest_size = (& $size 'MANIFEST.sha256')
    payload_file_count = $files.Count
    receipt_file = 'RECEIPT.txt'; receipt_sha256 = $receipt; receipt_size = (& $size 'RECEIPT.txt')
    qemu_system = (& $pin 'qemu-system-x86_64.exe')
    qemu_img = (& $pin 'qemu-img.exe')
    firmware_code = (& $pin 'share/edk2-x86_64-code.fd')
    firmware_vars = (& $pin 'share/edk2-i386-vars.fd')
}
if ($RefusalTrace) {
    $json.refusal_trace = [ordered]@{
        wire_version = 2
        patch_file = 'tools/qemu/arxcovo-refusal-trace.patch'
        patch_sha256 = $patchHashes['arxcovo-refusal-trace.patch']
    }
}
WriteLf "$Root\$ReceiptName" ($json | ConvertTo-Json -Depth 6)
Step 'done'
[pscustomobject]@{ Stage = $stage; Receipt = $receipt; Manifest = $manifest; QemuSystem = $qemu; Files = $files.Count }
