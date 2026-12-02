param(
    [Parameter(Mandatory)] [ValidateSet(1, 2)] [int]$Shard,
    [scriptblock]$GetNtfsTestTemp = { & (Join-Path $PSScriptRoot 'windows-ntfs-test-temp.ps1') }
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

# PathPin::pin_observed calls verify_ntfs before walking a path. The filter
# covers callers using real fixtures (including through shared fixture
# constructors), plus the config custody module.
$ntfsFilter = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'windows-ntfs-tests.filter') -Raw).Trim()
$proofRoot = Join-Path $env:RUNNER_TEMP 'arx-bound-sqlite'
$binaries = Join-Path $proofRoot 'nextest-binaries.json'
$metadata = Join-Path $proofRoot 'metadata.json'
$reuseArgs = @('--binaries-metadata', $binaries, '--cargo-metadata', $metadata)

# List all four slices from this job's SQLite-verified build. Run with the
# exact selectors that were checked, so the guard also covers the active shard.
$all = Get-MatchingTests
$union = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$selectors = @{}
$counts = @{}
foreach ($index in 1, 2) {
    $partition = @('--partition', "hash:$index/2")
    $selectors[$index] = @{
        scratch = @('-E', "not ($ntfsFilter)") + $partition
        ntfs = @('-E', $ntfsFilter) + $partition
    }
    $counts[$index] = @{}
    foreach ($volume in 'scratch', 'ntfs') {
        $tests = Get-MatchingTests -FilterArgs $selectors[$index][$volume]
        if ($tests.Count -eq 0 -or $union.Overlaps($tests)) {
            throw "Windows nextest shard $index/2 $volume selection is empty or overlaps an earlier slice"
        }
        $union.UnionWith($tests)
        $counts[$index][$volume] = $tests.Count
    }
}
if (-not $all.SetEquals($union)) {
    throw "Windows nextest shards do not cover the runnable suite exactly once (unfiltered: $($all.Count), union: $($union.Count))"
}
Write-Host "Windows nextest shard coverage: 1/2 ($($counts[1].scratch) scratch, $($counts[1].ntfs) NTFS) + 2/2 ($($counts[2].scratch) scratch, $($counts[2].ntfs) NTFS) = $($all.Count) runnable tests, no overlaps"
$scratchCount = $counts[$Shard].scratch
$ntfsCount = $counts[$Shard].ntfs
Write-Host "Windows nextest coverage: $scratchCount scratch + $ntfsCount NTFS = $($scratchCount + $ntfsCount) runnable tests, no overlaps"

$ntfsTemp = & $GetNtfsTestTemp
$scratchArgs = $selectors[$Shard].scratch
$ntfsArgs = $selectors[$Shard].ntfs
cargo nextest run @reuseArgs @scratchArgs --no-tests fail
$scratchExit = $LASTEXITCODE

$savedTmp = $env:TMP
$savedTemp = $env:TEMP
try {
    $env:TMP = $ntfsTemp
    $env:TEMP = $ntfsTemp
    cargo nextest run @reuseArgs @ntfsArgs --no-tests fail
    $ntfsExit = $LASTEXITCODE
} finally {
    $env:TMP = $savedTmp
    $env:TEMP = $savedTemp
}
if ($scratchExit -ne 0) { exit $scratchExit }
exit $ntfsExit
