#Requires -Version 7.4
# Shared, in-memory bootstrap for reviewed G3 elevation launchers.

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

function Assert-G3ElevationTree([string]$Directory) {
    # Check dependencies as well as the executable and its directory. A
    # non-admin-writable directory may still hold a writable assembly.
    $queue = [Collections.Generic.List[IO.FileSystemInfo]]::new()
    $queue.Add([IO.DirectoryInfo]::new($Directory))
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
    Assert-G3ElevationTree $Install
    if (-not [IO.File]::Exists([IO.Path]::Combine($Install, 'pwsh.exe'))) { throw 'ERR_BUNDLE_PWSH_PATH' }
}

function Assert-BundleStartupVariables($Environment, [switch]$Persisted) {
    foreach ($key in $Environment.Keys) {
        # These runtime knobs can affect code loading before the bootstrap.
        if ($Environment[$key] -and ($key -match '\A(?:(?:DOTNET|COREHOST|CORECLR|COR|COMPLUS)_|DEVPATH\z|APPDOMAIN_MANAGER_)' -or
            ($Persisted -and $key -eq '__COMPAT_LAYER'))) {
            throw 'ERR_BUNDLE_STARTUP_ENV'
        }
    }
}

function Assert-G3ElevationHost([string]$Executable) {
    if ($Executable -cne [IO.Path]::Combine($PSHOME, 'pwsh.exe')) { throw 'ERR_BUNDLE_PWSH_PATH' }
    Assert-BundlePowerShellInstall $PSHOME
    foreach ($scope in @('Process', 'User', 'Machine')) {
        Assert-BundleStartupVariables ([Environment]::GetEnvironmentVariables($scope)) -Persisted:($scope -ne 'Process')
    }
}

# Only Core commands run before the two absolute-path imports. Both launchers
# execute pinned script bytes in memory, after the search paths are reset.
$G3ElevationBootstrap = @'
    $ErrorActionPreference = 'Stop'
    # No command discovery through user paths, including during JSON decode.
    $global:PSModuleAutoLoadingPreference = 'None'
    $env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
    $env:PSModuleAnalysisCachePath = 'NUL'
    $g3SystemDirectory = [Environment]::SystemDirectory
    $env:Path = $PSHOME + ';' + $g3SystemDirectory
    $env:windir = $env:SystemRoot = [IO.Path]::GetDirectoryName($g3SystemDirectory)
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
        & {
@PAYLOAD@
        } $pins
    } catch {
        # The private paths and command line stay on the host.
        $message = $_.Exception.Message
        if ($message -cnotmatch '\AERR_(?:BUNDLE|G3)_[A-Z0-9_]+\z') { $message = 'ERR_BUNDLE_OPERATION' }
        [Console]::Error.WriteLine($message)
        exit 1
    }
'@

function New-BundleChildArguments([scriptblock]$Bootstrap, [hashtable]$Pins,
    [ValidateSet('Restricted','RemoteSigned')][string]$Policy = 'Restricted') {
    $json = [Text.Json.JsonSerializer]::SerializeToUtf8Bytes($Pins, [hashtable], [Text.Json.JsonSerializerOptions]$null)
    $data = [Convert]::ToBase64String($json)
    $body = $G3ElevationBootstrap.Replace('@PAYLOAD@', [string]$Bootstrap)
    $command = "& { param([string]`$Data)`n$body`n} '$data'"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', $Policy, '-EncodedCommand', $encoded)
}

function Start-G3RunAs([string]$FilePath, [string[]]$ArgumentList, [string]$WorkingDirectory, [switch]$Wait) {
    $management = Microsoft.PowerShell.Core\Import-Module -PassThru -Name (
        [IO.Path]::Combine($PSHOME, 'Microsoft.PowerShell.Commands.Management.dll'))
    & ($management.ExportedCmdlets['Start-Process']) -FilePath $FilePath -ArgumentList $ArgumentList `
        -Verb RunAs -WorkingDirectory $WorkingDirectory -PassThru -Wait:$Wait
}
