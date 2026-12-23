# Measure the release unit-test harness against disposable dashboard and store fixtures.
[CmdletBinding()]
param(
    [string]$ScratchRoot = 'D:/Temp/arx-r7-bench',
    [ValidateSet('Both', 'Latency', 'Profile')]
    [string]$Mode = 'Both',
    [switch]$Smoke
)

$ErrorActionPreference = 'Stop'

function Assert-ScratchPath {
    param([string]$Path)
    $current = [IO.DirectoryInfo]::new($Path)
    while ($null -ne $current) {
        if ($current.Exists -and ($current.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Scratch path crosses a reparse point: $($current.FullName)"
        }
        $current = $current.Parent
    }
}

function Add-SqliteProbe {
    param(
        [string]$Source,
        [string]$Name,
        [string]$Signature,
        [string]$Arguments,
        [int]$Kind
    )
    $definition = $Signature + '{'
    $position = $Source.IndexOf($definition, [StringComparison]::Ordinal)
    if ($position -lt 0 -or $position -ne $Source.LastIndexOf($definition, [StringComparison]::Ordinal)) {
        throw "Expected exactly one SQLite definition for $Name"
    }
    $original = $Signature.Replace($Name, "arx_perf_original_$Name")
    $wrapper = @"
extern sqlite3_uint64 arx_perf_begin(void);
extern void arx_perf_end(unsigned int kind, sqlite3_uint64 start);
$original;
$Signature{
  sqlite3_uint64 start = arx_perf_begin();
  int rc = arx_perf_original_$Name($Arguments);
  arx_perf_end($Kind, start);
  return rc;
}
$original{
"@
    return $Source.Remove($position, $definition.Length).Insert($position, $wrapper)
}

function New-SqliteProfileSource {
    param([string]$Destination)
    $vendor = 'vendor/libsqlite3-sys-0.35.0'
    $copy = Join-Path $Destination 'libsqlite3-sys-0.35.0'
    Assert-ScratchPath $copy
    New-Item -ItemType Directory -Force $Destination | Out-Null
    Copy-Item -LiteralPath $vendor -Destination $Destination -Recurse -Force
    $path = Join-Path $copy 'sqlite3/sqlite3.c'
    $source = [IO.File]::ReadAllText($path).Replace("`r`n", "`n")
    $prepareSignature = @"
static int sqlite3LockAndPrepare(
  sqlite3 *db,              /* Database handle. */
  const char *zSql,         /* UTF-8 encoded SQL statement. */
  int nBytes,               /* Length of zSql in bytes. */
  u32 prepFlags,            /* Zero or more SQLITE_PREPARE_* flags */
  Vdbe *pOld,               /* VM being reprepared */
  sqlite3_stmt **ppStmt,    /* OUT: A pointer to the prepared statement */
  const char **pzTail       /* OUT: End of parsed string */
)
"@
    $source = Add-SqliteProbe $source 'sqlite3LockAndPrepare' $prepareSignature.Replace("`r`n", "`n") 'db,zSql,nBytes,prepFlags,pOld,ppStmt,pzTail' 0
    $source = Add-SqliteProbe $source 'sqlite3_step' 'SQLITE_API int sqlite3_step(sqlite3_stmt *pStmt)' 'pStmt' 1
    $source = Add-SqliteProbe $source 'sqlite3OsSync' 'SQLITE_PRIVATE int sqlite3OsSync(sqlite3_file *id, int flags)' 'id,flags' 2
    [IO.File]::WriteAllText($path, $source)
    return $copy
}

function Invoke-ArxdBenchmark {
    param([string]$Pass, [string[]]$Config = @())
    if ($IsWindows) {
        $os = Get-CimInstance Win32_OperatingSystem
        if ((Get-PSDrive C).Free -lt 20GB -or $os.FreePhysicalMemory * 1KB -lt 16GB) {
            throw 'The Windows host is below the disk or memory reserve for local builds.'
        }
    }
    $env:ARX_PERF_SQL = $Pass
    $fileName = $Pass
    if ($Smoke) {
        $Config += @('--config', 'profile.release.package.arxd.opt-level=0')
        $fileName = "$Pass-smoke"
    }
    $log = Join-Path $scratch "$fileName.log"
    $output = Join-Path $scratch "$fileName.json"
    [Console]::Error.WriteLine("Running $Pass pass. Cargo log: $log")
    & cargo @Config test --locked --release -p arxd --lib dashboard::tests::perf::arxd_performance -- --exact --ignored --nocapture *> $log
    if ($LASTEXITCODE -ne 0) {
        Get-Content -LiteralPath $log -Tail 40 | ForEach-Object { [Console]::Error.WriteLine($_) }
        throw "Cargo failed for $Pass (exit $LASTEXITCODE)."
    }
    $result = @(Get-Content -LiteralPath $log | Where-Object { $_.StartsWith('{') })
    if ($result.Count -ne 1) {
        throw "Expected one $Pass JSON result in $log."
    }
    $measurement = $result[0] | ConvertFrom-Json
    if ($measurement.mode -ne $Pass -or $measurement.valid_for_comparison -isnot [bool]) {
        throw "Unexpected measurement schema in $log."
    }
    if (-not $measurement.valid_for_comparison) {
        [Console]::Error.WriteLine("INVALID FOR COMPARISON: $($measurement.comparison_reason)")
    }
    Set-Content -LiteralPath $output -Value $result[0]
    [Console]::Error.WriteLine("Saved $output")
    $result[0]
}

if (-not ($IsWindows -or $IsLinux)) {
    throw 'The arxd fixture supports Windows and Linux.'
}
if (-not [IO.Path]::IsPathFullyQualified($ScratchRoot)) {
    throw 'Use an absolute, task-owned scratch path.'
}
$scratch = [IO.Path]::GetFullPath($ScratchRoot)
if ($IsWindows -and -not $scratch.StartsWith('D:\Temp\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Windows benchmark scratch must be under D:/Temp.'
}
$env:TMP = Join-Path $scratch 'tmp'
$env:TEMP = $env:TMP
$env:TMPDIR = $env:TMP
$env:CARGO_TARGET_DIR = Join-Path $scratch 'target'
$env:CARGO_HOME = Join-Path $scratch 'cargo'
$env:CARGO_BUILD_JOBS = '2'
$env:ARX_SCRATCH_ROOT = Join-Path $scratch 'scratch'
foreach ($directory in $env:TMP,$env:CARGO_TARGET_DIR,$env:CARGO_HOME,$env:ARX_SCRATCH_ROOT) {
    Assert-ScratchPath $directory
    New-Item -ItemType Directory -Force $directory | Out-Null
}

Push-Location (Join-Path $PSScriptRoot '..')
try {
    $env:ARX_PERF_SMOKE = $Smoke.IsPresent.ToString().ToLowerInvariant()
    $env:ARX_PERF_REVISION = git rev-parse HEAD
    if ($LASTEXITCODE -ne 0) { throw 'Could not read Git revision.' }
    $changes = git status --porcelain
    if ($LASTEXITCODE -ne 0) { throw 'Could not read Git worktree status.' }
    $env:ARX_PERF_DIRTY = ([bool]$changes).ToString().ToLowerInvariant()
    if ($Mode -in 'Both', 'Latency') {
        Invoke-ArxdBenchmark 'latency'
    }
    if ($Mode -in 'Both', 'Profile') {
        $source = New-SqliteProfileSource (Join-Path $env:ARX_SCRATCH_ROOT 'sqlite-profile')
        $tomlPath = ConvertTo-Json -Compress $source.Replace('\', '/')
        Invoke-ArxdBenchmark 'profile' @('--config', "patch.crates-io.libsqlite3-sys.path=$tomlPath")
    }
} finally {
    Pop-Location
}
