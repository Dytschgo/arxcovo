#Requires -Version 7.4
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][ValidateSet('Install','Rotate')][string]$Action,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{12}\z')][string]$RunId,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$BatchSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$BinarySha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$UiManifestSha256,
    [string]$Workspace,
    [string]$ToolPath,
    [ValidatePattern('\Aclaude-code=[0-9a-f]{64}\z')][string]$Registration,
    [ValidatePattern('\A[0-9a-f]{64}\z')][string]$VmFixtureSha256,
    [switch]$Recovery
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (($Action -eq 'Install' -and (-not $Workspace -or -not $ToolPath -or -not $Registration -or $Recovery)) -or
    ($Action -eq 'Rotate' -and ($Workspace -or $ToolPath -or $Registration -or $VmFixtureSha256))) {
    throw 'G2_LAUNCH_ARGUMENTS'
}

. "$PSScriptRoot/collect-medium.ps1"
Assert-G2Medium
. "$PSScriptRoot/../../../scripts/g3-stage/elevation-bootstrap.ps1"
$pwsh = Join-Path $PSHOME 'pwsh.exe'
Assert-G3ElevationHost $pwsh
$path = [IO.Path]::Combine($PSScriptRoot, 'owner-batch.ps1')
if ((Get-Item -LiteralPath $path).Length -gt 262144 -or
    (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() -cne $BatchSha256) { throw 'G2_BATCH_PIN' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $pins = @{
        action = $Action; script = $path; sha256 = $BatchSha256; run = $RunId; sid = $identity.User.Value
        binary = $BinarySha256; manifest = $UiManifestSha256
        workspace = $Workspace; tool_path = $ToolPath; registration = $Registration
        vm_fixture_sha256 = $VmFixtureSha256; recovery = [bool]$Recovery
    }
} finally { $identity.Dispose() }
# Caller paths can carry PowerShell provider metadata. Keep only the scalar
# values in the bootstrap envelope so the JSON serializer sees no PSObjects.
foreach ($key in @($pins.Keys)) { $pins[$key] = $pins[$key].PSObject.BaseObject }

$arguments = New-BundleChildArguments {
    param($pins)
    $batch = Read-BundleScript $pins.script $pins.sha256
    & $batch -Action $pins.action -Pins $pins
} $pins -Policy RemoteSigned
$null = Start-G3RunAs $pwsh $arguments $PSHOME
'G2_OWNER_BATCH_LAUNCHED'
