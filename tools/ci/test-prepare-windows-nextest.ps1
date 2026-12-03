$ErrorActionPreference = 'Stop'
$prepare = Join-Path $PSScriptRoot 'prepare-windows-nextest.ps1'
$names = 'RUNNER_TEMP', 'GITHUB_WORKSPACE', 'GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT', 'GITHUB_SHA',
    'GITHUB_ENV', 'TMP', 'TEMP', 'CARGO_HOME', 'CARGO_TARGET_DIR', 'WINDOWS_BUILD_DIGEST'
$saved = @{}
foreach ($name in $names) { $saved[$name] = [Environment]::GetEnvironmentVariable($name) }

function python {
    if (($args -join ' ') -cne '-I -B scripts/check-bound-sqlite.py --check-loader-env') {
        throw 'Expected loader preflight'
    }
    $calls.Preflight = $true
}

function cargo-nextest {
    if (-not $calls.Preflight -or ($args -join '|') -cne
        "nextest|list|--archive-file|$archive|--extract-to|$env:GITHUB_WORKSPACE|--workspace-remap|$env:GITHUB_WORKSPACE|--list-type|binaries-only|--message-format|json") {
        throw 'Expected one extraction after the loader preflight'
    }
    $calls.Extracts++
}

function Assert-Rejected([string]$message) {
    try {
        & $prepare
    } catch {
        if ($_.Exception.Message -like $message -and $calls.Extracts -eq 0) { return }
        throw
    }
    throw "Expected rejection before nextest extraction: $message"
}

try {
    $env:RUNNER_TEMP = Join-Path $env:TMP "arx-test-archive-$([guid]::NewGuid())"
    $env:GITHUB_WORKSPACE = Join-Path $env:RUNNER_TEMP 'workspace'
    $env:GITHUB_ENV = Join-Path $env:RUNNER_TEMP 'github-env'
    $env:GITHUB_RUN_ID = '42'
    $env:GITHUB_RUN_ATTEMPT = '2'
    $env:GITHUB_SHA = 'a' * 40
    $proofRoot = Join-Path $env:RUNNER_TEMP 'arx-bound-sqlite'
    New-Item -ItemType Directory -Path $proofRoot,$env:GITHUB_WORKSPACE -Force | Out-Null
    $receipt = Join-Path $proofRoot 'build-proof.json'
    $archive = Join-Path $proofRoot 'workspace.tar.zst'
    $metadata = Join-Path $proofRoot 'metadata.json'
    $messages = Join-Path $proofRoot 'build-messages.jsonl'
    $files = [ordered]@{ archive_sha256 = $archive; metadata_sha256 = $metadata; build_messages_sha256 = $messages }
    $proof = [ordered]@{ run_id = '42'; sha = $env:GITHUB_SHA; attempt = '1' }
    $payloads = @{
        archive_sha256 = 'archive'
        metadata_sha256 = (@{ workspace_root = $env:GITHUB_WORKSPACE; target_directory = (Join-Path $env:GITHUB_WORKSPACE 'target') } | ConvertTo-Json)
        build_messages_sha256 = 'messages'
    }
    foreach ($key in $files.Keys) {
        Set-Content -LiteralPath $files[$key] -Value $payloads[$key] -NoNewline
        $proof[$key] = (Get-FileHash -LiteralPath $files[$key]).Hash.ToLowerInvariant()
    }
    function Write-Proof { $proof | ConvertTo-Json -Compress | Set-Content -LiteralPath $receipt -Encoding ascii -NoNewline }

    $calls = @{ Extracts = 0; Preflight = $false }
    $proof.run_id = '43'
    Write-Proof
    Assert-Rejected 'Windows nextest build proof belongs to a different run or SHA'
    $proof.run_id = '42'
    $proof.attempt = '3'
    Write-Proof
    Assert-Rejected 'Windows nextest build proof belongs to a different run or SHA'
    $proof.attempt = '1'
    Write-Proof

    foreach ($key in $files.Keys) {
        Set-Content -LiteralPath $files[$key] -Value 'tampered' -NoNewline
        Assert-Rejected "Windows nextest build proof digest mismatch: $key"
        Set-Content -LiteralPath $files[$key] -Value $payloads[$key] -NoNewline
    }
    $workspace = $env:GITHUB_WORKSPACE
    $env:GITHUB_WORKSPACE = Join-Path $env:RUNNER_TEMP 'different-workspace'
    Assert-Rejected 'Windows nextest build and worker paths differ'
    $env:GITHUB_WORKSPACE = $workspace

    & $prepare
    $digest = (Get-FileHash -LiteralPath $receipt).Hash.ToLowerInvariant()
    if ($calls.Extracts -ne 1 -or $env:WINDOWS_BUILD_DIGEST -cne $digest -or
        "WINDOWS_BUILD_DIGEST=$digest" -cnotin (Get-Content -LiteralPath $env:GITHUB_ENV)) {
        throw 'Expected a verified archive and its proof digest after extraction'
    }
    Write-Host 'Windows nextest archive proof regressions passed'
} finally {
    foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
}
