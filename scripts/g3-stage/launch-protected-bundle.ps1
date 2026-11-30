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

# This code is carried into the child inline. No script from the checkout runs
# in the child until its size, ordinary path and exact held bytes are checked.
$bootstrap = {
    param($Pins)
    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version Latest
    function Assert-BundleBootstrapPath([string]$Path) {
        if ($Path -cnotmatch '\A[A-Z]:\\[^:]+\z' -or $Path -cne [IO.Path]::GetFullPath($Path) -or
            [IO.DriveInfo]::new($Path.Substring(0,3)).DriveType -ne 'Fixed') { throw 'ERR_BUNDLE_SCRIPT_PATH' }
        $cursor = $Path.Substring(0,3)
        $parts = $Path.Substring(3).Split('\')
        foreach ($part in $parts) {
            if ($part -match '[\x00-\x1f<>"/|?*~]' -or $part.EndsWith('.') -or $part.EndsWith(' ') -or
                $part -match '\A(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(?:\.|\z)') { throw 'ERR_BUNDLE_SCRIPT_PATH' }
        }
        for ($i = -1; $i -lt $parts.Count; $i++) {
            if ($i -ge 0) { $cursor = [IO.Path]::Combine($cursor, $parts[$i]) }
            $attributes = [IO.File]::GetAttributes($cursor)
            if (($attributes -band [IO.FileAttributes]::ReparsePoint) -or
                [bool]($attributes -band [IO.FileAttributes]::Directory) -ne ($i -lt $parts.Count - 1)) {
                throw 'ERR_BUNDLE_SCRIPT_PATH'
            }
        }
    }
    function Read-BundleScript([string]$Path, [string]$Sha256) {
        Assert-BundleBootstrapPath $Path
        $file = [IO.File]::Open($Path, 'Open', 'Read', 'Read')
        try {
            Assert-BundleBootstrapPath $Path
            if ($file.Length -lt 2 -or $file.Length -gt 262144) { throw 'ERR_BUNDLE_SCRIPT_SIZE' }
            $bytes = [byte[]]::new($file.Length)
            $file.ReadExactly($bytes)
            if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant() -cne $Sha256) {
                throw 'ERR_BUNDLE_SCRIPT_HASH'
            }
            [scriptblock]::Create([Text.UTF8Encoding]::new($false, $true).GetString($bytes))
        } finally { $file.Dispose() }
    }
    try { & (Read-BundleScript $Pins.entry $Pins.entryHash) $Pins }
    catch {
        # The private paths and command line stay on the host.
        $message = $_.Exception.Message
        if ($message -cnotmatch '\AERR_BUNDLE_[A-Z_]+\z') { $message = 'ERR_BUNDLE_OPERATION' }
        [Console]::Error.WriteLine($message)
        exit 1
    }
}

$pins = @{
    entry = Join-Path $PSScriptRoot 'stage-protected-bundle.ps1'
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
$data = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($pins | ConvertTo-Json -Compress)))
$command = "& {$bootstrap} ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$data')) | ConvertFrom-Json -AsHashtable)"
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
$childArguments = @('-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded)
if ($Inspect -or $Verify) {
    & $PowerShellExe @childArguments
    if ($LASTEXITCODE -ne 0) { throw "Protected bundle $($pins.mode) exited $LASTEXITCODE" }
    if ($Verify) { Write-Output 'Protected bundle bytes, ACLs and receipt verified at Medium' }
} else {
    $launch = @{
        FilePath = $PowerShellExe
        ArgumentList = $childArguments
        WorkingDirectory = [Environment]::SystemDirectory
        Verb = 'RunAs'
        PassThru = $true
        Wait = $true
    }
    $child = Start-Process @launch
    if ($child.ExitCode -ne 0) { throw "Protected bundle staging exited $($child.ExitCode). Inspect the local session." }
    Write-Output 'Protected bundle staged. Run the same command with -Verify at Medium.'
}
