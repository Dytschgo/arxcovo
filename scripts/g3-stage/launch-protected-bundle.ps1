#Requires -Version 7.4
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][string]$PowerShellExe,
    [Parameter(Mandatory)][string]$Attempt,
    [Parameter(Mandatory)][string]$Build,
    [Parameter(Mandatory)][string]$InputSha256,
    [Parameter(Mandatory)][string]$LayoutSha256,
    [Parameter(Mandatory)][string]$EntrySha256,
    [Parameter(Mandatory)][string]$CommonSha256,
    [Parameter(Mandatory)][string]$NativeSha256,
    [Parameter(Mandatory)][string]$PreflightSha256,
    [string]$ManifestSha256,
    [switch]$Inspect,
    [switch]$Verify
)

. "$PSScriptRoot/elevation-bootstrap.ps1"

$ErrorActionPreference = 'Stop'
if (-not $IsWindows -or
    [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrator')) {
    throw 'Run the launcher in the original Medium owner console'
}
if ($PowerShellExe -cne [IO.Path]::Combine($PSHOME, 'pwsh.exe')) {
    throw 'Use the reviewed absolute executable of the current PowerShell installation'
}
if ($Attempt -cnotmatch '\A[0-9a-f]{16}\z' -or $Build -cnotin @('stock', 'v2')) { throw 'Invalid bundle selection' }
if ($Inspect -and ($Verify -or $PSBoundParameters.ContainsKey('ManifestSha256'))) {
    throw 'Inspect produces the source inventory for review'
}
if (-not $Inspect -and $ManifestSha256 -cnotmatch '\A[0-9a-f]{64}\z') {
    throw 'Expected the independently reviewed source manifest SHA-256'
}
foreach ($sha in @($InputSha256, $LayoutSha256, $EntrySha256, $CommonSha256, $NativeSha256, $PreflightSha256)) {
    if ($sha -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Expected a reviewed lowercase SHA-256 pin' }
}
Assert-G3ElevationHost $PowerShellExe

# This code is carried into the child inline. No script from the checkout runs
# in the child until its size, ordinary path and exact held bytes are checked.
$bootstrap = {
    param($pins)
    & (Read-BundleScript $pins.entry $pins.entryHash) $pins
}

$pins = @{
    entry = [IO.Path]::Combine($PSScriptRoot, 'stage-protected-bundle.ps1')
    entryHash = $EntrySha256
    commonHash = $CommonSha256
    nativeHash = $NativeSha256
    preflightHash = $PreflightSha256
    attempt = $Attempt
    build = $Build
    inputHash = $InputSha256
    layoutHash = $LayoutSha256
    manifestHash = $ManifestSha256
    mode = if ($Inspect) { 'Inspect' } elseif ($Verify) { 'Verify' } else { 'Stage' }
}
$childArguments = New-BundleChildArguments $bootstrap $pins
if ($Inspect -or $Verify) {
    & $PowerShellExe @childArguments
    if ($LASTEXITCODE -ne 0) { throw "Protected bundle $($pins.mode) exited $LASTEXITCODE" }
    if ($Verify) { 'Protected bundle bytes, ACLs and receipt verified at Medium' }
} else {
    $launch = @{
        FilePath = $PowerShellExe
        ArgumentList = $childArguments
        WorkingDirectory = $PSHOME
        Wait = $true
    }
    $child = Start-G3RunAs @launch
    if ($child.ExitCode -ne 0) { throw "Protected bundle staging exited $($child.ExitCode). Inspect the local session." }
    'Protected bundle staged. Run the same command with -Verify at Medium.'
}
