#Requires -Version 7.4
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../../../scripts/g3-stage/elevation-bootstrap.ps1"
$path = [IO.Path]::Combine($PSScriptRoot, 'owner-batch.ps1')
$sha256 = (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant()
$runbook = Get-Content -LiteralPath "$PSScriptRoot/../../../docs/g2-acceptance.md" -Raw
if (-not $runbook.Contains("BatchSha256 = '$sha256'")) { throw 'G2 runbook batch pin does not match' }

# Use the real bootstrap in a fresh process at the caller's integrity.
# VerifyCommands returns before any SCM, credential, or socket operation.
$argsForChild = New-BundleChildArguments {
    param($pins)
    $script = Read-BundleScript $pins.script $pins.sha256
    & $script -Action VerifyCommands
} @{ script = $path; sha256 = $sha256 } -Policy RemoteSigned
if ($argsForChild[0] -ne '-NoProfile' -or $argsForChild[1] -ne '-NonInteractive') {
    throw 'G2 bootstrap is interactive'
}
$result = & (Join-Path $PSHOME 'pwsh.exe') @argsForChild
if ($LASTEXITCODE -ne 0 -or "$result" -cne 'G2_OWNER_COMMANDS_READY') {
    throw 'G2 restricted command-set fixture failed'
}
'G2 restricted command-set fixture passed'
