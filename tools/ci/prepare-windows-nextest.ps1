$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

$proofRoot = Join-Path $env:RUNNER_TEMP 'arx-bound-sqlite'
$receipt = Get-Item -LiteralPath (Join-Path $proofRoot 'build-proof.json')
$archive = Get-Item -LiteralPath (Join-Path $proofRoot 'workspace.tar.zst')
$metadata = Get-Item -LiteralPath (Join-Path $proofRoot 'metadata.json')
$messages = Get-Item -LiteralPath (Join-Path $proofRoot 'build-messages.jsonl')
foreach ($item in $receipt, $archive, $metadata, $messages) {
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Invalid Windows nextest build artifact file type'
    }
}
if ($receipt.Length -lt 1 -or $receipt.Length -gt 4096 -or
    $archive.Length -lt 1 -or $archive.Length -gt 1GB -or
    $metadata.Length -lt 1 -or $metadata.Length -gt 20000000 -or
    $messages.Length -lt 1 -or $messages.Length -gt 20000000) {
    throw 'Invalid Windows nextest build artifact size'
}
$proofBytes = [IO.File]::ReadAllBytes($receipt.FullName)
$proof = [Text.Encoding]::UTF8.GetString($proofBytes) | ConvertFrom-Json -AsHashtable
if ($proof.Count -ne 6 -or $proof.run_id -cne $env:GITHUB_RUN_ID -or $proof.sha -cne $env:GITHUB_SHA -or
    $proof.attempt -cnotmatch '^[1-9][0-9]{0,9}$' -or [long]$proof.attempt -gt [long]$env:GITHUB_RUN_ATTEMPT) {
    throw 'Windows nextest build proof belongs to a different run or SHA'
}
$files = @{
    archive_sha256 = $archive
    metadata_sha256 = $metadata
    build_messages_sha256 = $messages
}
foreach ($name in $files.Keys) {
    $actual = (Get-FileHash -LiteralPath $files[$name].FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -cne $proof[$name]) { throw "Windows nextest build proof digest mismatch: $name" }
}

$env:WINDOWS_BUILD_DIGEST = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($proofBytes)).ToLowerInvariant()
$env:TMP = Join-Path $proofRoot 'tmp'
$env:TEMP = $env:TMP
if (-not $env:CARGO_HOME) { $env:CARGO_HOME = Join-Path $HOME '.cargo' }
$env:CARGO_TARGET_DIR = Join-Path $env:GITHUB_WORKSPACE 'target'
# Several existing tests embed Cargo's absolute workspace and binary paths.
$paths = Get-Content -LiteralPath $metadata.FullName -Raw | ConvertFrom-Json -AsHashtable
if ([IO.Path]::GetFullPath($paths.workspace_root) -ine [IO.Path]::GetFullPath($env:GITHUB_WORKSPACE) -or
    [IO.Path]::GetFullPath($paths.target_directory) -ine [IO.Path]::GetFullPath($env:CARGO_TARGET_DIR)) {
    throw 'Windows nextest build and worker paths differ'
}
if (Test-Path -LiteralPath $env:CARGO_TARGET_DIR) { throw 'Unexpected existing Windows nextest target directory' }
New-Item -ItemType Directory -Path $env:TMP | Out-Null
python -I -B scripts/check-bound-sqlite.py --check-loader-env
# Extract once, then use the archived metadata for every listing and test run.
cargo-nextest nextest list --archive-file $archive.FullName --extract-to $env:GITHUB_WORKSPACE --workspace-remap $env:GITHUB_WORKSPACE --list-type binaries-only --message-format json | Out-Null
foreach ($name in 'TMP', 'TEMP', 'CARGO_HOME', 'CARGO_TARGET_DIR', 'WINDOWS_BUILD_DIGEST') {
    $value = [Environment]::GetEnvironmentVariable($name)
    if ($value -match '[\r\n]') { throw 'Invalid Windows nextest environment value' }
    Add-Content -LiteralPath $env:GITHUB_ENV -Value "$name=$value"
}
