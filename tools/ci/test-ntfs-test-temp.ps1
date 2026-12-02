$ErrorActionPreference = 'Stop'
$runner = Join-Path $PSScriptRoot 'run-windows-nextest.ps1'
$savedRunnerTemp = $env:RUNNER_TEMP
$savedTmp = $env:TMP
$savedTemp = $env:TEMP
$savedRunId = $env:GITHUB_RUN_ID
$savedSha = $env:GITHUB_SHA
$savedAttempt = $env:GITHUB_RUN_ATTEMPT
$root = Join-Path $env:TMP "arx-test-ntfs-$([guid]::NewGuid())"
$proofRoot = Join-Path $root 'arx-bound-sqlite'
$scratchTemp = Join-Path $root 'scratch-tmp'
$scratchAlt = Join-Path $root 'scratch-temp'
$imageTemp = Join-Path $root 'image-tmp'
$report = Join-Path $root 'target/nextest/windows-ci/junit.xml'
$evidence = Join-Path $proofRoot 'windows-nextest-evidence'
$runs = [Collections.Generic.List[string]]::new()
$lists = [Collections.Generic.List[string]]::new()
$ntfsFilter = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'windows-ntfs-tests.filter') -Raw).Trim()
$scratchShardOne = 'binary_id(=arxd) & test(/^mcp::vm::/)'
$ntfsShardOne = 'binary_id(=arxd) & test(/^vm::windows::qualification::production::(clone|disposal)::tests::/)'
$expectedFilters = @{
    "(not ($ntfsFilter)) & ($scratchShardOne)" = '1|scratch'
    "($ntfsFilter) & ($ntfsShardOne)" = '1|ntfs'
    "(not ($ntfsFilter)) & (not ($scratchShardOne))" = '2|scratch'
    "($ntfsFilter) & (not ($ntfsShardOne))" = '2|ntfs'
}

# Model nextest's unfiltered inventory and each slice, then record both runs.
function cargo {
    $filter = $args.IndexOf('-E')
    $slice = if ($filter -lt 0) { 'all' } else { $expectedFilters[$args[$filter + 1]] }
    if (-not $slice -or $args -contains '--partition' -or @($args -ceq '-E').Count -gt 1) {
        throw 'Expected one complementary shard-and-filesystem filter per slice'
    }
    if ($args[2] -ne '--binaries-metadata' -or $args[3] -ne (Join-Path $proofRoot 'nextest-binaries.json') -or
        $args[4] -ne '--cargo-metadata' -or $args[5] -ne (Join-Path $proofRoot 'metadata.json') -or
        ($args[6..7] -join ' ') -ne '-P windows-ci') {
        throw 'Expected reuse of the same verified build and profile'
    }
    $exitCode = 0
    if ($args[1] -eq 'run') {
        $runs.Add("$slice|${env:TMP}|${env:TEMP}")
        if ($args -contains '--test-threads' -or $args -contains '-j' -or ($args[-2..-1] -join ' ') -ne '--no-tests fail') {
            throw 'Expected default concurrency and fail-closed empty runs'
        }
        $exitCode = if ($slice.EndsWith('|scratch')) { $scratchCode } else { $ntfsCode }
        if ($exitCode -eq 0) {
            $slice | Set-Content -LiteralPath $report
        }
    } else {
        $lists.Add($slice)
        $names = switch ($slice) {
            'all' { 'portable_a', 'portable_b', 'pin_a', 'pin_b', 'pin_c' }
            '1|scratch' { 'portable_a' }
            '1|ntfs' { 'pin_a' }
            '2|scratch' { 'portable_b' }
            '2|ntfs' {
                if ($inventory -ne 'empty') { 'pin_b' }
                if ($inventory -eq 'valid') { 'pin_c' }
                if ($inventory -eq 'wrong') { 'foreign' }
                if ($inventory -eq 'overlap') { 'pin_a', 'pin_c' }
                if ($inventory -eq 'cross-volume') { 'portable_a', 'pin_c' }
            }
            default { throw "Unexpected slice $slice" }
        }
        $cases = @{}
        foreach ($name in $names) { $cases[$name] = @{ 'filter-match' = @{status = 'matches'} } }
        @{ 'rust-suites' = @{ arxd = @{status = 'listed'; testcases = $cases} } } | ConvertTo-Json -Depth 8
    }
    Set-Variable -Name LASTEXITCODE -Value $exitCode -Scope 1
}

function Test-Run([string]$ntfsTemp, [int]$scratchCode, [int]$ntfsCode, [string]$inventory = 'valid',
    [string]$expectedError, [int]$shard = 1) {
    $runs.Clear()
    $lists.Clear()
    try {
        & $runner -Shard $shard -GetNtfsTestTemp {
            if ($inventory -ne 'valid') { throw 'Setup ran before the coverage guard' }
            if (-not $ntfsTemp) { throw 'Windows NTFS test VHDX setup failed' }
            $ntfsTemp
        } 6>&1
    } catch {
        if ($expectedError -and $_.Exception.Message -like $expectedError -and $runs.Count -eq 0) { return }
        throw
    }
    $code = $LASTEXITCODE
    if ($expectedError) { throw "Runner did not report '$expectedError'" }
    $expectedExit = if ($scratchCode) { $scratchCode } else { $ntfsCode }
    $expectedRuns = "$shard|scratch|$scratchTemp|$scratchAlt,$shard|ntfs|$ntfsTemp|$ntfsTemp"
    if ($lists -join ',' -ne 'all,1|scratch,1|ntfs,2|scratch,2|ntfs') {
        throw "Incorrect coverage listing: $lists"
    }
    if ($runs -join ',' -ne $expectedRuns -or $code -ne $expectedExit -or
        $env:TMP -ne $scratchTemp -or $env:TEMP -ne $scratchAlt) {
        throw "Incorrect partition runs, temp paths or exit (runs=$runs, exit=$code)"
    }
    if ($expectedExit -eq 0) {
        foreach ($volume in 'scratch', 'ntfs') {
            if ((Get-Content -LiteralPath (Join-Path $evidence "$volume.xml")) -ne "$shard|$volume") {
                throw "Missing or incorrect execution receipt for $volume"
            }
        }
        $binding = Get-Content -LiteralPath (Join-Path $evidence 'evidence.json') -Raw | ConvertFrom-Json -AsHashtable
        if ($binding.run_id -ne $env:GITHUB_RUN_ID -or $binding.sha -ne $env:GITHUB_SHA -or
            $binding.attempt -ne $env:GITHUB_RUN_ATTEMPT -or $binding.shard -cne [string]$shard) {
            throw 'Missing or incorrect workflow binding'
        }
        foreach ($file in 'inventory.tsv', 'scratch.xml', 'ntfs.xml') {
            $hash = (Get-FileHash -LiteralPath (Join-Path $evidence $file) -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($binding.sha256[$file] -cne $hash) { throw "Missing or incorrect digest for $file" }
        }
    }
    [IO.File]::Delete($report)
}

try {
    $env:RUNNER_TEMP = $root
    $env:TMP = $scratchTemp
    $env:TEMP = $scratchAlt
    $env:GITHUB_RUN_ID = '42'
    $env:GITHUB_SHA = 'a' * 40
    $env:GITHUB_RUN_ATTEMPT = '2'
    New-Item -ItemType Directory -Path $proofRoot,$scratchTemp,$scratchAlt,$imageTemp -Force | Out-Null
    New-Item -ItemType Directory -Path (Split-Path -Parent $report) -Force | Out-Null
    Push-Location $root
    Test-Run $scratchTemp 0 0
    $firstInventoryHash = (Get-FileHash -LiteralPath (Join-Path $evidence 'inventory.tsv')).Hash
    Test-Run $imageTemp 0 0 -shard 2
    if ((Get-FileHash -LiteralPath (Join-Path $evidence 'inventory.tsv')).Hash -cne $firstInventoryHash) {
        throw 'The selected worker changed the shared inventory'
    }
    Test-Run $imageTemp 0 101
    Test-Run $imageTemp 100 0
    Test-Run $imageTemp 100 101
    Test-Run $imageTemp 0 0 missing -expectedError 'Windows nextest shards do not cover*'
    Test-Run $imageTemp 0 0 wrong -expectedError 'Windows nextest shards do not cover*'
    Test-Run $imageTemp 0 0 empty -expectedError 'Windows nextest shard 2/2 ntfs selection is empty*'
    Test-Run $imageTemp 0 0 overlap -expectedError 'Windows nextest shard 2/2 ntfs selection is empty or overlaps*'
    Test-Run $imageTemp 0 0 cross-volume -expectedError 'Windows nextest shard 2/2 ntfs selection is empty or overlaps*'
    Test-Run '' 0 0 -expectedError 'Windows NTFS test VHDX setup failed'
} finally {
    Pop-Location
    $env:TMP = $savedTmp
    $env:TEMP = $savedTemp
    $env:GITHUB_RUN_ID = $savedRunId
    $env:GITHUB_SHA = $savedSha
    $env:GITHUB_RUN_ATTEMPT = $savedAttempt
    $env:RUNNER_TEMP = $savedRunnerTemp
    foreach ($file in 'inventory.tsv', 'evidence.json', 'scratch.xml', 'ntfs.xml') {
        [IO.File]::Delete((Join-Path $evidence $file))
    }
    [IO.File]::Delete($report)
    foreach ($path in $evidence, "$root/target/nextest/windows-ci", "$root/target/nextest", "$root/target",
        $proofRoot, $scratchTemp, $scratchAlt, $imageTemp, $root) {
        [IO.Directory]::Delete($path)
    }
}
Write-Host 'Windows nextest partition regressions passed'
exit 0
