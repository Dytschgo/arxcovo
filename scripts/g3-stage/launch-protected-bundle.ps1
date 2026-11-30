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

function Assert-BundleLaunchAcl([Security.AccessControl.RawSecurityDescriptor]$Descriptor, [switch]$VolumeRoot) {
    # SYSTEM, Administrators and Windows servicing (TrustedInstaller).
    $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    if ($Descriptor.Owner.Value -notin $trusted -or $null -eq $Descriptor.DiscretionaryAcl) {
        throw 'ERR_BUNDLE_PWSH_ACL'
    }
    # On the volume root, creating an unrelated sibling does not let a
    # trustee replace the secured installation's ancestor.
    $allowed = if ($VolumeRoot) { 0x1200AF } else { 0x1200A9 }
    foreach ($ace in $Descriptor.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback -or
            $ace.AceType -notin @('AccessAllowed', 'AccessDenied')) { throw 'ERR_BUNDLE_PWSH_ACL' }
        if ($ace.AceType -eq 'AccessAllowed' -and -not ($ace.AceFlags -band 'InheritOnly') -and
            $ace.SecurityIdentifier.Value -notin $trusted -and ($ace.AccessMask -band (-bnot $allowed))) {
            throw 'ERR_BUNDLE_PWSH_ACL'
        }
    }
}

function Assert-BundleLaunchNode([IO.FileSystemInfo]$Item, [switch]$VolumeRoot) {
    if (-not $Item.Exists -or ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'ERR_BUNDLE_PWSH_PATH'
    }
    $acl = [IO.FileSystemAclExtensions]::GetAccessControl($Item)
    $sd = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    Assert-BundleLaunchAcl $sd -VolumeRoot:$VolumeRoot
}

function Assert-BundlePowerShellInstall([string]$Install) {
    $drive = [IO.Path]::GetPathRoot($Install)
    $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    if ($drive -cnotmatch '\A[A-Z]:\\\z' -or $Install -cne [IO.Path]::GetFullPath($Install) -or
        [IO.DriveInfo]::new($drive).DriveType -ne 'Fixed' -or
        -not $programFiles -or -not $Install.StartsWith($programFiles + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'ERR_BUNDLE_PWSH_PATH'
    }
    $cursor = $drive
    Assert-BundleLaunchNode ([IO.DirectoryInfo]::new($cursor)) -VolumeRoot
    foreach ($part in $Install.Substring(3).Split('\')) {
        $cursor = [IO.Path]::Combine($cursor, $part)
        Assert-BundleLaunchNode ([IO.DirectoryInfo]::new($cursor))
    }
    # Check dependencies as well as the executable and its directory. A
    # non-admin-writable directory may still hold a writable assembly.
    $queue = [Collections.Generic.List[IO.FileSystemInfo]]::new()
    $queue.Add([IO.DirectoryInfo]::new($Install))
    for ($i = 0; $i -lt $queue.Count; $i++) {
        $node = $queue[$i]
        Assert-BundleLaunchNode $node
        if ($node -is [IO.DirectoryInfo]) {
            foreach ($child in $node.EnumerateFileSystemInfos()) {
                if ($queue.Count -ge 4096) { throw 'ERR_BUNDLE_PWSH_LIMIT' }
                $queue.Add($child)
            }
        }
    }
    if (-not [IO.File]::Exists([IO.Path]::Combine($Install, 'pwsh.exe'))) { throw 'ERR_BUNDLE_PWSH_PATH' }
}

function Assert-BundleStartupVariables($Environment, [switch]$Persisted) {
    foreach ($key in $Environment.Keys) {
        # These runtime knobs can affect code loading before the bootstrap.
        if ($Environment[$key] -and ($key -match '\A(?:(?:DOTNET|CORECLR|COR|COMPLUS)_|DEVPATH\z|APPDOMAIN_MANAGER_)' -or
            ($Persisted -and $key -eq '__COMPAT_LAYER'))) {
            throw 'ERR_BUNDLE_STARTUP_ENV'
        }
    }
}

function New-BundleChildArguments([scriptblock]$Bootstrap, [hashtable]$Pins) {
    $json = [Text.Json.JsonSerializer]::SerializeToUtf8Bytes($Pins, [hashtable], [Text.Json.JsonSerializerOptions]$null)
    $data = [Convert]::ToBase64String($json)
    $command = "& {$Bootstrap} '$data'"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Restricted', '-EncodedCommand', $encoded)
}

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
Assert-BundlePowerShellInstall $PSHOME
foreach ($scope in @('Process', 'User', 'Machine')) {
    Assert-BundleStartupVariables ([Environment]::GetEnvironmentVariables($scope)) -Persisted:($scope -ne 'Process')
}

# This code is carried into the child inline. No script from the checkout runs
# in the child until its size, ordinary path and exact held bytes are checked.
$bootstrap = {
    param([string]$Data)
    $ErrorActionPreference = 'Stop'
    # No command discovery through user paths, including during JSON decode.
    $global:PSModuleAutoLoadingPreference = 'None'
    $env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
    $env:PSModuleAnalysisCachePath = 'NUL'
    $env:Path = $PSHOME + ';' + [Environment]::SystemDirectory
    [IO.Directory]::SetCurrentDirectory($PSHOME)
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
    try {
        Import-Module -Name ([IO.Path]::Combine($PSHOME, 'Microsoft.PowerShell.Commands.Utility.dll'))
        Import-Module -Name ([IO.Path]::Combine($PSHOME, 'Microsoft.PowerShell.Commands.Management.dll'))
        Set-Location -LiteralPath $PSHOME
        $pins = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Data)) | ConvertFrom-Json -AsHashtable
        & (Read-BundleScript $pins.entry $pins.entryHash) $pins
    }
    catch {
        # The private paths and command line stay on the host.
        $message = $_.Exception.Message
        if ($message -cnotmatch '\AERR_BUNDLE_[A-Z_]+\z') { $message = 'ERR_BUNDLE_OPERATION' }
        [Console]::Error.WriteLine($message)
        exit 1
    }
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
        Verb = 'RunAs'
        PassThru = $true
        Wait = $true
    }
    $management = Microsoft.PowerShell.Core\Import-Module -PassThru -Name (
        [IO.Path]::Combine($PSHOME, 'Microsoft.PowerShell.Commands.Management.dll'))
    $child = & ($management.ExportedCmdlets['Start-Process']) @launch
    if ($child.ExitCode -ne 0) { throw "Protected bundle staging exited $($child.ExitCode). Inspect the local session." }
    'Protected bundle staged. Run the same command with -Verify at Medium.'
}
