$ErrorActionPreference = 'Stop'
$runner = Join-Path $PSScriptRoot 'run-windows-nextest.ps1'
$savedRunnerTemp = $env:RUNNER_TEMP
$savedTmp = $env:TMP
$savedTemp = $env:TEMP
$root = Join-Path $env:TMP "arx-test-ntfs-$([guid]::NewGuid())"
$proofRoot = Join-Path $root 'arx-bound-sqlite'
$scratchTemp = Join-Path $root 'scratch-tmp'
$scratchAlt = Join-Path $root 'scratch-temp'
$imageTemp = Join-Path $root 'image-tmp'
$runs = [Collections.Generic.List[string]]::new()

# Model nextest's unfiltered and filtered inventories, then record each run.
function cargo {
    $filter = $args.IndexOf('-E')
    $partition = if ($filter -lt 0) { 'all' }
        elseif ($args[$filter + 1].StartsWith('not (')) { 'scratch' }
        else { 'ntfs' }
    $exitCode = 0
    if ($args[1] -eq 'run') {
        $runs.Add("$partition|${env:TMP}|${env:TEMP}")
        if ($args -contains '--test-threads' -or $args -contains '-j') {
            throw 'Expected nextest default concurrency'
        }
        $exitCode = if ($partition -eq 'scratch') { $scratchCode } else { $ntfsCode }
    } elseif ($args -contains 'binaries-only') {
        '{}'
    } else {
        $names = switch ($partition) {
            'all' { 'portable', 'pin_a', 'pin_b' }
            'scratch' { 'portable' }
            'ntfs' {
                'pin_a'
                if ($inventory -ne 'missing') { 'pin_b' }
                if ($inventory -eq 'overlap') { 'portable' }
            }
        }
        $cases = @{}
        foreach ($name in $names) { $cases[$name] = @{ 'filter-match' = @{status = 'matches'} } }
        @{ 'rust-suites' = @{ arxd = @{status = 'listed'; testcases = $cases} } } | ConvertTo-Json -Depth 8
    }
    Set-Variable -Name LASTEXITCODE -Value $exitCode -Scope 1
}

function Test-Run([string]$ntfsTemp, [int]$scratchCode, [int]$ntfsCode, [string]$inventory = 'valid',
    [string]$expectedError) {
    $runs.Clear()
    try {
        & $runner -GetNtfsTestTemp {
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
    $expectedRuns = "scratch|$scratchTemp|$scratchAlt,ntfs|$ntfsTemp|$ntfsTemp"
    if ($runs -join ',' -ne $expectedRuns -or $code -ne $expectedExit -or
        $env:TMP -ne $scratchTemp -or $env:TEMP -ne $scratchAlt) {
        throw "Incorrect partition runs, temp paths or exit (runs=$runs, exit=$code)"
    }
}

try {
    $env:RUNNER_TEMP = $root
    $env:TMP = $scratchTemp
    $env:TEMP = $scratchAlt
    New-Item -ItemType Directory -Path $proofRoot,$scratchTemp,$scratchAlt,$imageTemp -Force | Out-Null
    Test-Run $scratchTemp 0 0
    Test-Run $imageTemp 0 0
    Test-Run $imageTemp 0 101
    Test-Run $imageTemp 100 0
    Test-Run $imageTemp 100 101
    Test-Run $imageTemp 0 0 missing -expectedError 'Windows nextest partitions do not cover*'
    Test-Run $imageTemp 0 0 overlap -expectedError 'Windows nextest partitions do not cover*'
    Test-Run '' 0 0 -expectedError 'Windows NTFS test VHDX setup failed'
} finally {
    $env:TMP = $savedTmp
    $env:TEMP = $savedTemp
    $env:RUNNER_TEMP = $savedRunnerTemp
    [IO.File]::Delete((Join-Path $proofRoot 'nextest-binaries.json'))
    foreach ($path in $proofRoot, $scratchTemp, $scratchAlt, $imageTemp, $root) {
        [IO.Directory]::Delete($path)
    }
}
Write-Host 'Windows nextest partition regressions passed'
