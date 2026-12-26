$ErrorActionPreference = 'Stop'
$runner = Join-Path $PSScriptRoot 'run-windows-nextest.ps1'
$savedRunnerTemp = $env:RUNNER_TEMP
$savedTmp = $env:TMP
$savedTemp = $env:TEMP
$savedRunId = $env:GITHUB_RUN_ID
$savedSha = $env:GITHUB_SHA
$savedAttempt = $env:GITHUB_RUN_ATTEMPT
$savedDigest = $env:WINDOWS_BUILD_DIGEST
$root = Join-Path $env:TMP "arx-test-ntfs-$([guid]::NewGuid())"
$proofRoot = Join-Path $root 'arx-bound-sqlite'
$scratchTemp = Join-Path $root 'scratch-tmp'
$scratchAlt = Join-Path $root 'scratch-temp'
$imageTemp = Join-Path $root 'image-tmp'
$report = Join-Path $root 'target/nextest/windows-ci/junit.xml'
$evidence = Join-Path $proofRoot 'windows-nextest-evidence'
$target = Join-Path $root 'target'
$shardCount = 8
$runs = [Collections.Generic.List[string]]::new()
$lists = [Collections.Generic.List[string]]::new()

# Model nextest's unfiltered inventory and each slice, then record both runs.
function cargo {
    if ($args -contains '--run-ignored' -or $args -contains '--ignored' -or $args -contains '--include-ignored') {
        throw 'Expected the ordinary nextest selection'
    }
    $filter = $args.IndexOf('-E')
    $partition = if ($filter -lt 0) { 'all' }
        elseif ($args[$filter + 1].StartsWith('not (')) { 'scratch' }
        else { 'ntfs' }
    $partitionIndex = $args.IndexOf('--partition')
    $slice = if ($partitionIndex -ge 0) { $args[$partitionIndex + 1] } else { 'none' }
    $expectedReuseArgs = @('--binaries-metadata', (Join-Path $target 'nextest/binaries-metadata.json'),
        '--cargo-metadata', (Join-Path $target 'nextest/cargo-metadata.json'),
        '--workspace-remap', $root, '--target-dir-remap', $target, '-P', 'windows-ci')
    if (($args[2..11] -join '|') -cne ($expectedReuseArgs -join '|')) {
        throw 'Expected reuse of the same verified build and profile'
    }
    $exitCode = 0
    if ($args[1] -eq 'run') {
        $runs.Add("$slice|$partition|${env:TMP}|${env:TEMP}")
        if ($args -contains '--test-threads' -or $args -contains '-j' -or ($args[-2..-1] -join ' ') -ne '--no-tests fail') {
            throw 'Expected default concurrency and fail-closed empty runs'
        }
        $exitCode = if ($partition -eq 'scratch') { $scratchCode } else { $ntfsCode }
        if ($exitCode -eq 0) {
            "$slice|$partition" | Set-Content -LiteralPath $report
        }
    } else {
        $lists.Add("$slice|$partition")
        $index = if ($slice -match "^hash:([1-9][0-9]*)/$shardCount$") { [int]$Matches[1] } else { 0 }
        $names = if ("$slice|$partition" -eq 'none|all') {
            (1..$shardCount | ForEach-Object { "portable_$_", "pin_$_" }) + 'pin_extra'
        } elseif ($index -lt 1 -or $index -gt $shardCount) {
            throw "Unexpected slice $slice|$partition"
        } elseif ($partition -eq 'scratch') {
            if ($inventory -ne 'empty-scratch' -or $index -ne $shardCount - 1) { "portable_$index" }
        } elseif ($index -lt $shardCount) {
            "pin_$index"
        } else {
            if ($inventory -ne 'empty') { "pin_$index" }
            if ($inventory -in 'valid', 'no-ignores', 'invalid-ignores', 'matched-ignore') { 'pin_extra' }
            if ($inventory -eq 'wrong') { 'foreign' }
            if ($inventory -eq 'overlap') { 'pin_1', 'pin_extra' }
            if ($inventory -eq 'cross-volume') { 'portable_1', 'pin_extra' }
        }
        $cases = @{}
        foreach ($name in $names) {
            $cases[$name] = @{ ignored = $false; 'filter-match' = @{status = 'matches'} }
        }
        $suites = @{ arxd = @{status = 'listed'; testcases = $cases} }
        if ($inventory -ne 'no-ignores') {
            $ignoredCase = @{ ignored = $true; 'filter-match' = @{status = 'mismatch'; reason = 'ignored'} }
            $cases['cluster::consensus::tls_engine_tests::authenticated_sender_mismatch_and_assumed_founder_control'] = $ignoredCase
            $cases['fixture_child'] = $ignoredCase
            $suites['arxd::integration'] = @{status = 'listed'; testcases = @{fixture_child = $ignoredCase}}
        }
        if ($inventory -eq 'invalid-ignores') { $cases['pin_1'].Remove('ignored') }
        if ($inventory -eq 'matched-ignore') { $cases['pin_1'].ignored = $true }
        @{ 'rust-suites' = $suites } | ConvertTo-Json -Depth 8
    }
    Set-Variable -Name LASTEXITCODE -Value $exitCode -Scope 1
}

function Test-Run([string]$ntfsTemp, [int]$scratchCode, [int]$ntfsCode, [string]$inventory = 'valid',
    [string]$expectedError, [int]$shard = 1) {
    $runs.Clear()
    $lists.Clear()
    try {
        $output = @(& $runner -Shard $shard -GetNtfsTestTemp {
            if ($inventory -notin 'valid', 'no-ignores') { throw 'Setup ran before the coverage guard' }
            if (-not $ntfsTemp) { throw 'Windows NTFS test VHDX setup failed' }
            $ntfsTemp
        } 6>&1)
    } catch {
        if ($expectedError -and $_.Exception.Message -like $expectedError -and $runs.Count -eq 0) { return }
        throw
    }
    $code = $LASTEXITCODE
    if ($expectedError) { throw "Runner did not report '$expectedError'" }
    $expectedExit = if ($scratchCode) { $scratchCode } else { $ntfsCode }
    $expectedRuns = "hash:$shard/$shardCount|scratch|$scratchTemp|$scratchAlt,hash:$shard/$shardCount|ntfs|$ntfsTemp|$ntfsTemp"
    $slices = foreach ($index in 1..$shardCount) { "hash:$index/$shardCount|scratch", "hash:$index/$shardCount|ntfs" }
    if ($lists -join ',' -ne (@('none|all') + $slices -join ',')) {
        throw "Incorrect coverage listing: $lists"
    }
    if ($runs -join ',' -ne $expectedRuns -or $code -ne $expectedExit -or
        $env:TMP -ne $scratchTemp -or $env:TEMP -ne $scratchAlt) {
        throw "Incorrect partition runs, temp paths or exit (runs=$runs, exit=$code)"
    }
    $expectedTotal = 2 * $shardCount + 1
    $expectedSplit = foreach ($index in 1..$shardCount) { "$index/$shardCount (1 scratch, $($index -eq $shardCount ? 2 : 1) NTFS)" }
    $expectedCoverage = "Windows nextest shard coverage: $($expectedSplit -join ' + ') = $expectedTotal runnable tests, no overlaps"
    if (@($output | Where-Object { [string]$_ -ceq $expectedCoverage }).Count -ne 1) {
        throw "Incorrect shard coverage report: $output"
    }
    $inventoryRows = @(Get-Content -LiteralPath (Join-Path $evidence 'inventory.tsv'))
    if ($inventoryRows.Count -ne $expectedTotal -or
        (@($inventoryRows | ForEach-Object { [int]($_ -split "`t")[2] } | Sort-Object -Unique) -join ',') -ne ((1..$shardCount) -join ',')) {
        throw "Inventory does not list every shard: $inventoryRows"
    }
    $ignoreReport = @($output | Where-Object { $_ -like 'Windows nextest Rust ignores:*' })
    $expectedIgnores = if ($inventory -eq 'no-ignores') {
        '0 (sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855)'
    } else {
        '3 (sha256 ac554b480f62c8639e8b262392aa37aa46e738150bd717656cd4fd86d7b69b92)'
    }
    if ($ignoreReport.Count -ne 1 -or [string]$ignoreReport[0] -cne "Windows nextest Rust ignores: $expectedIgnores") {
        throw "Incorrect Rust ignore inventory: $ignoreReport"
    }
    if ($expectedExit -eq 0) {
        foreach ($volume in 'scratch', 'ntfs') {
            if ((Get-Content -LiteralPath (Join-Path $evidence "$volume.xml")) -ne "hash:$shard/$shardCount|$volume") {
                throw "Missing or incorrect execution receipt for $volume"
            }
        }
        $binding = Get-Content -LiteralPath (Join-Path $evidence 'evidence.json') -Raw | ConvertFrom-Json -AsHashtable
        if ($binding.run_id -ne $env:GITHUB_RUN_ID -or $binding.sha -ne $env:GITHUB_SHA -or
            $binding.attempt -ne $env:GITHUB_RUN_ATTEMPT -or $binding.shard -cne [string]$shard -or
            $binding.build_digest -cne $env:WINDOWS_BUILD_DIGEST) {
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
    $env:WINDOWS_BUILD_DIGEST = 'b' * 64
    New-Item -ItemType Directory -Path $proofRoot,$scratchTemp,$scratchAlt,$imageTemp -Force | Out-Null
    New-Item -ItemType Directory -Path (Split-Path -Parent $report) -Force | Out-Null
    Push-Location $root
    Test-Run $scratchTemp 0 0
    foreach ($shard in 2..$shardCount) { Test-Run $imageTemp 0 0 -shard $shard }
    Test-Run $imageTemp 0 0 no-ignores
    Test-Run $imageTemp 0 0 invalid-ignores -expectedError 'Missing or invalid Windows nextest ignore metadata'
    Test-Run $imageTemp 0 0 matched-ignore -expectedError 'Windows nextest listed an ignored test as runnable by default'
    Test-Run $imageTemp 0 101
    Test-Run $imageTemp 100 0
    Test-Run $imageTemp 100 101
    Test-Run $imageTemp 0 0 missing -expectedError 'Windows nextest shards do not cover*'
    Test-Run $imageTemp 0 0 wrong -expectedError 'Windows nextest shards do not cover*'
    Test-Run $imageTemp 0 0 empty -expectedError "Windows nextest shard $shardCount/$shardCount ntfs selection is empty*"
    Test-Run $imageTemp 0 0 empty-scratch -expectedError "Windows nextest shard $($shardCount - 1)/$shardCount scratch selection is empty*"
    Test-Run $imageTemp 0 0 overlap -expectedError "Windows nextest shard $shardCount/$shardCount ntfs selection is empty or overlaps*"
    Test-Run $imageTemp 0 0 cross-volume -expectedError "Windows nextest shard $shardCount/$shardCount ntfs selection is empty or overlaps*"
    Test-Run '' 0 0 -expectedError 'Windows NTFS test VHDX setup failed'
} finally {
    Pop-Location
    $env:TMP = $savedTmp
    $env:TEMP = $savedTemp
    $env:GITHUB_RUN_ID = $savedRunId
    $env:GITHUB_SHA = $savedSha
    $env:GITHUB_RUN_ATTEMPT = $savedAttempt
    $env:WINDOWS_BUILD_DIGEST = $savedDigest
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
