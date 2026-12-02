$ErrorActionPreference = 'Stop'
$runner = Join-Path $PSScriptRoot 'run-windows-nextest.ps1'
$savedRunnerTemp = $env:RUNNER_TEMP
$savedSummary = $env:GITHUB_STEP_SUMMARY
$savedTmp = $env:TMP
$root = Join-Path $env:TMP "arx-test-ntfs-$([guid]::NewGuid())"
$proofRoot = Join-Path $root 'arx-bound-sqlite'
$junction = Join-Path $root 'redirect'
$runs = [Collections.Generic.List[string]]::new()

# Model nextest's unfiltered and filtered inventories, then record each run.
function cargo {
    $filter = $args.IndexOf('-E')
    $partition = if ($filter -lt 0) { 'all' }
        elseif ($args[$filter + 1].StartsWith('not (')) { 'scratch' }
        else { 'ntfs' }
    $exitCode = 0
    if ($args[1] -eq 'run') {
        $runs.Add($partition)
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

function Test-Run([string]$format, [int]$scratchCode, [int]$ntfsCode, [string]$inventory = 'valid',
    [string]$expectedError, [string]$expectedTarget) {
    $runs.Clear()
    Set-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Value 'Existing summary'
    $output = try {
        & $runner -ReadFileSystem {
            param($handle, $finalPath)
            if ($expectedTarget -and (-not $finalPath.StartsWith('\\?\Volume{') -or
                -not $finalPath.EndsWith($expectedTarget, [StringComparison]::OrdinalIgnoreCase))) {
                throw 'Filesystem query did not receive the resolved junction target'
            }
            if ($format -eq 'probe-error') { throw 'Volume query failed' }
            $format
        } 6>&1
    } catch {
        if ($expectedError -and $_.Exception.Message -like $expectedError -and $runs.Count -eq 0 -and
            ((Get-Content -LiteralPath $env:GITHUB_STEP_SUMMARY) -join '|') -ceq 'Existing summary') { return }
        if ($inventory -ne 'valid' -and $_.Exception.Message -like 'Windows nextest partitions do not cover*' -and $runs.Count -eq 0) { return }
        if ($format -eq 'exFAT' -and $_.Exception.Message -like 'Unsupported Windows runner scratch filesystem*' -and $runs.Count -eq 0) { return }
        throw
    }
    $code = $LASTEXITCODE
    if ($inventory -ne 'valid' -or $format -eq 'exFAT' -or $expectedError) { throw 'Runner accepted an invalid inventory or filesystem probe' }
    $summary = @(Get-Content -LiteralPath $env:GITHUB_STEP_SUMMARY)
    $warnings = @($output | ForEach-Object { "$_" } | Where-Object { $_ -like '::warning::*' })
    if ($format -eq 'ReFS') {
        $message = 'Intentionally skipping 2 NTFS-dependent Windows tests on ReFS runner scratch. See https://github.com/Dytschgo/arxcovo/issues/533'
        if ($runs -join ',' -ne 'scratch' -or $code -ne $scratchCode -or
            $warnings -join ',' -ne "::warning::$message" -or
            $summary -join '|' -ne "Existing summary|$message||    arxd pin_a|    arxd pin_b") {
            throw "Incorrect ReFS runs, exit, warning or skipped identities (runs=$runs, exit=$code)"
        }
    } else {
        $expectedExit = if ($scratchCode) { $scratchCode } else { $ntfsCode }
        if ($runs -join ',' -ne 'scratch,ntfs' -or $code -ne $expectedExit -or
            $warnings.Count -ne 0 -or $summary -join '|' -ne 'Existing summary') {
            throw "Incorrect NTFS runs, exit or skip report (runs=$runs, exit=$code)"
        }
    }
}

try {
    $env:RUNNER_TEMP = $root
    $env:GITHUB_STEP_SUMMARY = Join-Path $root 'summary'
    [void][IO.Directory]::CreateDirectory($proofRoot)
    Test-Run ReFS 0 0
    Test-Run ReFS 100 0
    Test-Run NTFS 0 0
    Test-Run NTFS 0 101
    Test-Run NTFS 100 101
    Test-Run ReFS 0 0 missing
    Test-Run ReFS 0 0 overlap
    Test-Run exFAT 0 0
    Test-Run probe-error 0 0 -expectedError 'Volume query failed'
    $env:TMP = Join-Path $root 'missing'
    Test-Run NTFS 0 0 -expectedError '*Cannot find path*'

    # Put a junction in a parent component. On each simulated target filesystem
    # the native open must reach the real directory before the mock can answer.
    New-Item -ItemType Junction -Path $junction -Target $root | Out-Null
    $env:TMP = Join-Path $junction 'arx-bound-sqlite'
    $suffix = '\' + (Split-Path $root -Leaf) + '\arx-bound-sqlite'
    Test-Run ReFS 0 0 -expectedTarget $suffix
    Test-Run NTFS 0 0 -expectedTarget $suffix
} finally {
    $env:TMP = $savedTmp
    if (Test-Path -LiteralPath $junction) { [IO.Directory]::Delete($junction) }
    $env:RUNNER_TEMP = $savedRunnerTemp
    $env:GITHUB_STEP_SUMMARY = $savedSummary
    [IO.File]::Delete((Join-Path $root 'summary'))
    [IO.File]::Delete((Join-Path $proofRoot 'nextest-binaries.json'))
    [IO.Directory]::Delete($proofRoot)
    [IO.Directory]::Delete($root)
}
Write-Host 'Windows nextest partition and NTFS scratch helper regressions passed'
