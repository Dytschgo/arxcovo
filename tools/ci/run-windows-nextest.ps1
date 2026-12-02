param(
    [Parameter(Mandatory)] [string]$Fallback
)

$ErrorActionPreference = 'Stop'
# Capture each nextest exit code so a failing partition still fails the job
# and the other partition gets its own run with nextest's default fail-fast.
$PSNativeCommandUseErrorActionPreference = $false

function Get-MatchingTests {
    param([string[]]$FilterArgs)

    $json = cargo nextest list @reuseArgs @FilterArgs --message-format json
    if ($LASTEXITCODE -ne 0) { throw "nextest list failed with exit code $LASTEXITCODE" }
    $listing = $json | ConvertFrom-Json -AsHashtable
    $tests = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($suite in $listing['rust-suites'].GetEnumerator()) {
        if ($suite.Value.status -ne 'listed') { continue }
        foreach ($test in $suite.Value.testcases.GetEnumerator()) {
            if ($test.Value['filter-match'].status -eq 'matches') {
                [void]$tests.Add("$($suite.Key) $($test.Key)")
            }
        }
    }
    return ,$tests
}

function Measure-FixtureIo {
    param([string]$Root)

    $directory = [IO.Directory]::CreateDirectory((Join-Path $Root "arx-io-$([guid]::NewGuid())"))
    $bytes = [byte[]]::new(4096)
    try {
        $timer = [Diagnostics.Stopwatch]::StartNew()
        for ($i = 0; $i -lt 128; $i++) {
            $path = Join-Path $directory.FullName "$i.bin"
            [IO.File]::WriteAllBytes($path, $bytes)
            [void][IO.File]::ReadAllBytes($path)
            [IO.File]::Delete($path)
        }
        return [math]::Round($timer.Elapsed.TotalMilliseconds, 1)
    } finally {
        [IO.Directory]::Delete($directory.FullName)
    }
}

# PathPin::pin_observed calls verify_ntfs before walking a path. The filter
# covers callers using real fixtures (including through shared fixture
# constructors), plus the config custody module.
$ntfsFilter = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'windows-ntfs-tests.filter') -Raw).Trim()
$scratchArgs = @('-E', "not ($ntfsFilter)")
$ntfsArgs = @('-E', $ntfsFilter)
$proofRoot = Join-Path $env:RUNNER_TEMP 'arx-bound-sqlite'
$binaries = Join-Path $proofRoot 'nextest-binaries.json'
$metadata = Join-Path $proofRoot 'metadata.json'

cargo nextest list --workspace --locked --list-type binaries-only --message-format json > $binaries
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$reuseArgs = @('--binaries-metadata', $binaries, '--cargo-metadata', $metadata)

$all = Get-MatchingTests
$scratch = Get-MatchingTests -FilterArgs $scratchArgs
$ntfs = Get-MatchingTests -FilterArgs $ntfsArgs
$union = [Collections.Generic.HashSet[string]]::new($scratch, [StringComparer]::Ordinal)
$union.UnionWith($ntfs)
if ($scratch.Count -eq 0 -or $ntfs.Count -eq 0 -or $scratch.Overlaps($ntfs) -or -not $all.SetEquals($union)) {
    throw "Windows nextest partitions do not cover the runnable suite exactly once (unfiltered: $($all.Count), scratch: $($scratch.Count), NTFS: $($ntfs.Count))"
}
Write-Host "Windows nextest coverage: $($scratch.Count) scratch + $($ntfs.Count) NTFS = $($all.Count) runnable tests, no overlaps"

cargo nextest run @reuseArgs @scratchArgs
$scratchExit = $LASTEXITCODE

$savedTmp = $env:TMP
$savedTemp = $env:TEMP
$ntfsRunArgs = @()
try {
    & (Join-Path $PSScriptRoot 'use-ntfs-test-temp.ps1') -Fallback $Fallback
    if ($env:TMP -ne $savedTmp) {
        # Hosted public Windows runners have four CPUs. Cap the relocated
        # fixtures at two workers to leave headroom for C: I/O contention.
        $ntfsRunArgs = @('--test-threads', '2')
        Write-Host 'Windows NTFS fallback concurrency: 2 nextest workers'

        # Compare small fixture operations on both volumes of this runner.
        # These buffered timings characterize this job, not raw disk throughput.
        try {
            $defender = (Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled
            Write-Host "Windows Defender real-time protection: $defender"
        } catch {
            Write-Host 'Windows Defender real-time protection: unavailable'
        }
        try {
            $scratchMs = Measure-FixtureIo $savedTmp
            $ntfsMs = Measure-FixtureIo $env:TMP
            Write-Host "Windows fixture I/O (128 create/read/delete cycles): runner scratch ${scratchMs}ms, NTFS fallback ${ntfsMs}ms"
        } catch {
            Write-Host 'Windows fixture I/O comparison: unavailable'
        }
    }
    cargo nextest run @reuseArgs @ntfsArgs @ntfsRunArgs
    $ntfsExit = $LASTEXITCODE
} finally {
    $env:TMP = $savedTmp
    $env:TEMP = $savedTemp
}

if ($scratchExit -ne 0) { exit $scratchExit }
exit $ntfsExit
