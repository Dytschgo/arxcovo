param(
    [Parameter(Mandatory)] [ValidateSet(1, 2, 3, 4)] [int]$Shard,
    [scriptblock]$GetNtfsTestTemp = { & (Join-Path $PSScriptRoot 'windows-ntfs-test-temp.ps1') }
)

$ErrorActionPreference = 'Stop'
# The evidence checker and the ci.yml matrix expect the same shard count.
$shardCount = 4
# Capture each nextest exit code so a failing partition still fails the job
# and the other partition gets its own run with nextest's default fail-fast.
$PSNativeCommandUseErrorActionPreference = $false

function Get-MatchingTests {
    param([string[]]$FilterArgs, [Collections.Generic.HashSet[string]]$IgnoredTests)

    $json = cargo nextest list @reuseArgs @FilterArgs --message-format json
    if ($LASTEXITCODE -ne 0) { throw "nextest list failed with exit code $LASTEXITCODE" }
    $listing = $json | ConvertFrom-Json -AsHashtable
    $tests = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $collectIgnores = $null -ne $IgnoredTests
    foreach ($suite in $listing['rust-suites'].GetEnumerator()) {
        if ($suite.Value.status -ne 'listed') { continue }
        foreach ($test in $suite.Value.testcases.GetEnumerator()) {
            $case = $test.Value
            $matchesFilter = $case['filter-match'].status -eq 'matches'
            if ($collectIgnores -and $case['ignored'] -isnot [bool]) {
                throw 'Missing or invalid Windows nextest ignore metadata'
            }
            if ($collectIgnores -and $case['ignored'] -and $matchesFilter) {
                throw 'Windows nextest listed an ignored test as runnable by default'
            }
            if ($matchesFilter -or ($collectIgnores -and $case['ignored'])) {
                if ($suite.Key -match '[\x00-\x1f]' -or $test.Key -match '[\x00-\x1f]') {
                    throw 'Invalid Windows nextest test identity'
                }
                $identity = "$($suite.Key)`t$($test.Key)"
                if ($matchesFilter) {
                    [void]$tests.Add($identity)
                } else {
                    [void]$IgnoredTests.Add($identity)
                }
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
$workspace = (Get-Location).Path
$target = Join-Path $workspace 'target'
$binaries = Join-Path $target 'nextest/binaries-metadata.json'
$metadata = Join-Path $target 'nextest/cargo-metadata.json'
$reuseArgs = @('--binaries-metadata', $binaries, '--cargo-metadata', $metadata,
    '--workspace-remap', $workspace, '--target-dir-remap', $target, '-P', 'windows-ci')
if ($env:WINDOWS_BUILD_DIGEST -cnotmatch '^[a-f0-9]{64}$') { throw 'Missing Windows nextest build proof digest' }

# List every shard's scratch and NTFS slices from the shared SQLite-verified
# build. Run with the exact selectors that were checked, so the guard also
# covers the active shard.
$ignored = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$all = Get-MatchingTests -IgnoredTests $ignored
$union = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$selectors = @{}
$counts = @{}
$manifestRows = [Collections.Generic.List[string]]::new()
foreach ($index in 1..$shardCount) {
    $partition = @('--partition', "hash:$index/$shardCount")
    $selectors[$index] = @{
        scratch = @('-E', "not ($ntfsFilter)") + $partition
        ntfs = @('-E', $ntfsFilter) + $partition
    }
    $counts[$index] = @{}
    foreach ($volume in 'scratch', 'ntfs') {
        $tests = Get-MatchingTests -FilterArgs $selectors[$index][$volume]
        if ($tests.Count -eq 0 -or $union.Overlaps($tests)) {
            throw "Windows nextest shard $index/$shardCount $volume selection is empty or overlaps an earlier slice"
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
$coverage = foreach ($index in 1..$shardCount) { "$index/$shardCount ($($counts[$index].scratch) scratch, $($counts[$index].ntfs) NTFS)" }
Write-Host "Windows nextest shard coverage: $($coverage -join ' + ') = $($all.Count) runnable tests, no overlaps"
$scratchCount = $counts[$Shard].scratch
$ntfsCount = $counts[$Shard].ntfs
Write-Host "Windows nextest coverage: $scratchCount scratch + $ntfsCount NTFS = $($scratchCount + $ntfsCount) runnable tests, no overlaps"

# Every worker lists the full build. A digest of sorted identities allows their
# advisory reports to agree on the inventory as well as its size.
$ignoredRows = [Collections.Generic.List[string]]::new($ignored)
$ignoredRows.Sort([StringComparer]::Ordinal)
$ignoredBytes = [Text.Encoding]::UTF8.GetBytes($ignoredRows -join "`n")
$ignoredDigest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($ignoredBytes)).ToLowerInvariant()
Write-Host "Windows nextest Rust ignores: $($ignored.Count) (sha256 $ignoredDigest)"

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
        build_digest = $env:WINDOWS_BUILD_DIGEST
        sha256 = $hashes
    } | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $evidence 'evidence.json') -Encoding utf8 -NoNewline
}
exit $ntfsExit
