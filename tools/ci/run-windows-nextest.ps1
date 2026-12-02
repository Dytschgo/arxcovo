param(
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

$ntfsTemp = & $GetNtfsTestTemp
cargo nextest run @reuseArgs @scratchArgs
$scratchExit = $LASTEXITCODE

$savedTmp = $env:TMP
$savedTemp = $env:TEMP
try {
    $env:TMP = $ntfsTemp
    $env:TEMP = $ntfsTemp
    cargo nextest run @reuseArgs @ntfsArgs
    $ntfsExit = $LASTEXITCODE
} finally {
    $env:TMP = $savedTmp
    $env:TEMP = $savedTemp
}
if ($scratchExit -ne 0) { exit $scratchExit }
exit $ntfsExit
