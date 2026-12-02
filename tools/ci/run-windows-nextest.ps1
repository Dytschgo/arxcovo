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
                if ($suite.Key -match '[\x00-\x1f]' -or $test.Key -match '[\x00-\x1f]') {
                    throw 'Invalid Windows nextest test identity'
                }
                [void]$tests.Add("$($suite.Key)`t$($test.Key)")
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
$reuseArgs = @('--binaries-metadata', $binaries, '--cargo-metadata', $metadata, '-P', 'windows-ci')

# Shard 1 also runs Windows Clippy. The main-run JUnit timings assigned about
# 40% of test time to these families, leaving the rest for shard 2. Both
# selectors are intersected with the existing filesystem filters below.
$shardOneFilters = @{
    scratch = 'binary_id(=arxd) & test(/^mcp::vm::/)'
    ntfs = 'binary_id(=arxd) & test(/^vm::windows::qualification::production::(clone|disposal)::tests::/)'
}
$volumeFilters = @{ scratch = "not ($ntfsFilter)"; ntfs = $ntfsFilter }

# List all four slices from this job's SQLite-verified build. Run with the
# exact selectors that were checked, so the guard also covers the active shard.
$all = Get-MatchingTests
$union = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$selectors = @{}
$counts = @{}
$manifestRows = [Collections.Generic.List[string]]::new()
foreach ($index in 1, 2) {
    $selectors[$index] = @{}
    $counts[$index] = @{}
    foreach ($volume in 'scratch', 'ntfs') {
        $filter = $shardOneFilters[$volume]
        if ($index -eq 2) { $filter = "not ($filter)" }
        $selectors[$index][$volume] = @('-E', "($($volumeFilters[$volume])) & ($filter)")
        $tests = Get-MatchingTests -FilterArgs $selectors[$index][$volume]
        if ($tests.Count -eq 0 -or $union.Overlaps($tests)) {
            throw "Windows nextest shard $index/2 $volume selection is empty or overlaps an earlier slice"
        }
        $union.UnionWith($tests)
        $counts[$index][$volume] = $tests.Count
        foreach ($identity in $tests) {
            $manifestRows.Add("$identity`t$index`t$volume")
        }
    }
}
if (-not $all.SetEquals($union)) {
    throw "Windows nextest shards do not cover the runnable suite exactly once (unfiltered: $($all.Count), union: $($union.Count))"
}
Write-Host "Windows nextest shard coverage: 1/2 ($($counts[1].scratch) scratch, $($counts[1].ntfs) NTFS) + 2/2 ($($counts[2].scratch) scratch, $($counts[2].ntfs) NTFS) = $($all.Count) runnable tests, no overlaps"
$scratchCount = $counts[$Shard].scratch
$ntfsCount = $counts[$Shard].ntfs
Write-Host "Windows nextest coverage: $scratchCount scratch + $ntfsCount NTFS = $($scratchCount + $ntfsCount) runnable tests, no overlaps"

$evidence = Join-Path $proofRoot 'windows-nextest-evidence'
New-Item -ItemType Directory -Path $evidence -Force | Out-Null
$manifestRows.Sort([StringComparer]::Ordinal)
$manifest = Join-Path $evidence 'inventory.tsv'
($manifestRows -join "`n") + "`n" | Set-Content -LiteralPath $manifest -Encoding utf8 -NoNewline

# Nextest uses the workspace-relative store even when CARGO_TARGET_DIR is set.
$report = Join-Path (Get-Location).Path 'target/nextest/windows-ci/junit.xml'
if (Test-Path -LiteralPath $report) { throw 'Unexpected existing Windows nextest report' }
$ntfsTemp = & $GetNtfsTestTemp
$scratchArgs = $selectors[$Shard].scratch
$ntfsArgs = $selectors[$Shard].ntfs
cargo nextest run @reuseArgs @scratchArgs --no-tests fail
$scratchExit = $LASTEXITCODE
if ($scratchExit -eq 0) {
    Move-Item -LiteralPath $report -Destination (Join-Path $evidence 'scratch.xml') -Force
} elseif (Test-Path -LiteralPath $report) {
    Remove-Item -LiteralPath $report
}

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
if ($ntfsExit -eq 0) {
    Move-Item -LiteralPath $report -Destination (Join-Path $evidence 'ntfs.xml') -Force
    # Bind the inventory and both actual execution receipts to this job.
    $hashes = [ordered]@{}
    foreach ($file in 'inventory.tsv', 'scratch.xml', 'ntfs.xml') {
        $hashes[$file] = (Get-FileHash -LiteralPath (Join-Path $evidence $file) -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    [ordered]@{
        run_id = $env:GITHUB_RUN_ID
        sha = $env:GITHUB_SHA
        attempt = $env:GITHUB_RUN_ATTEMPT
        shard = [string]$Shard
        sha256 = $hashes
    } | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $evidence 'evidence.json') -Encoding utf8 -NoNewline
}
exit $ntfsExit
