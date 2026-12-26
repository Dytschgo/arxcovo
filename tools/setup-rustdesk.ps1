#Requires -Version 5.1
# Install or refresh the official portable Windows client in a private folder.
# Also called on a managed desktop shortcut click. No service, elevation,
# scheduled task, target, credential, or interpreter supplied by the caller.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$DevicesFile,
    [switch]$CheckOnly
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version Latest

function Assert-PrivatePath([string]$Path, [bool]$Directory) {
    $item = Get-Item -Force -LiteralPath $Path
    if ($item.FullName -ne $Path -or $item.PSIsContainer -ne $Directory -or
        ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'path' }
    $acl = Get-Acl -LiteralPath $Path
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid) { throw 'owner' }
    $trusted = @($sid, 'S-1-5-18', 'S-1-5-32-544', 'S-1-3-0')
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted) {
            throw 'permissions'
        }
    }
}

function Get-InstallDirectory([string]$File) {
    if ($File -notmatch '^[a-z]:\\[^\\:][^:]*$' -or [IO.Path]::GetFullPath($File) -ne $File -or
        [IO.DriveInfo]::new($File.Substring(0, 3)).DriveType -ne 'Fixed') { throw 'local path' }
    $parent = [IO.Directory]::GetParent($File)
    for ($p = $parent; $null -ne $p; $p = $p.Parent) {
        if ($p.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'linked ancestor' }
    }
    Assert-PrivatePath $parent.FullName $true
    Assert-PrivatePath $File $false
    return [IO.Path]::Combine($parent.FullName, 'Arxcovo-RustDesk')
}

function Get-VerifiedClient([string]$Path) {
    Assert-PrivatePath $Path $false
    $item = Get-Item -LiteralPath $Path
    if ($item.Length -le 0 -or $item.Length -gt 128MB) { throw 'client size' }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or
        $signature.SignerCertificate.GetNameInfo('SimpleName', $false) -cne 'Purslane' -or
        $signature.SignerCertificate.Subject -notmatch '(?:^|, )SERIALNUMBER=53481265A(?:,|$)') {
        throw 'client signature'
    }
    $info = $item.VersionInfo
    if ($info.ProductName -cne 'RustDesk' -or $info.ProductVersion -notmatch '^\d+\.\d+\.\d+$' -or
        [version]$info.ProductVersion -lt [version]'1.5.5') { throw 'client identity' }
    return [version]$info.ProductVersion
}

# Only the fixed release API, the exact release asset, and GitHub's download
# hosts. Never forward credentials, trust a URL from the devices file, or
# buffer an unbounded response.
function Copy-ReleaseData([uri]$Source, [IO.Stream]$Output, [long]$Limit) {
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $handler.UseCookies = $false
    $http = [Net.Http.HttpClient]::new($handler)
    $http.DefaultRequestHeaders.UserAgent.ParseAdd('Arxcovo-RustDesk-Setup/1')
    $deadline = [Threading.CancellationTokenSource]::new(45000)
    try {
        for ($i = 0; $i -lt 4; $i++) {
            if (!$Source.IsAbsoluteUri -or $Source.Scheme -ne 'https' -or !$Source.IsDefaultPort -or
                $Source.UserInfo -or $Source.Host -notin @('api.github.com', 'github.com',
                    'release-assets.githubusercontent.com', 'objects.githubusercontent.com')) {
                throw 'release location'
            }
            $response = $http.GetAsync($Source, [Net.Http.HttpCompletionOption]::ResponseHeadersRead,
                $deadline.Token).GetAwaiter().GetResult()
            try {
                if ([int]$response.StatusCode -in @(301, 302, 303, 307, 308)) {
                    $Source = $response.Headers.Location
                    continue
                }
                if ([int]$response.StatusCode -ne 200 -or $response.Content.Headers.ContentLength -gt $Limit) {
                    throw 'release response'
                }
                $inputStream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                $buffer = [byte[]]::new(65536)
                while (($count = $inputStream.ReadAsync($buffer, 0, $buffer.Length, $deadline.Token).GetAwaiter().GetResult()) -gt 0) {
                    if ($Output.Length + $count -gt $Limit) { throw 'release size' }
                    $Output.Write($buffer, 0, $count)
                }
                return
            } finally { $response.Dispose() }
        }
        throw 'redirect limit'
    } finally {
        $deadline.Dispose()
        $http.Dispose()
    }
}

function Get-ReleaseAsset($Release) {
    $tag = $Release.tag_name
    if ($Release.draft -ne $false -or $Release.prerelease -ne $false -or
        $tag -isnot [string] -or $tag -cnotmatch '^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}\z' -or
        [version]$tag -lt [version]'1.5.5') { throw 'release tag' }
    $name = "rustdesk-$tag-x86_64.exe"
    $url = "https://github.com/rustdesk/rustdesk/releases/download/$tag/$name"
    $assets = @($Release.assets | Where-Object { $_.name -ceq $name })
    if ($assets.Count -ne 1 -or $assets[0].browser_download_url -cne $url -or
        $assets[0].size -le 0 -or $assets[0].size -gt 128MB -or
        $assets[0].digest -cnotmatch '^sha256:[0-9a-f]{64}\z') { throw 'release asset' }
    return @{ Url = $url; Version = [version]$tag; Size = [long]$assets[0].size; Hash = $assets[0].digest.Substring(7) }
}

function Get-CurrentRelease {
    Add-Type -AssemblyName System.Net.Http
    $data = [IO.MemoryStream]::new()
    try {
        Copy-ReleaseData 'https://api.github.com/repos/rustdesk/rustdesk/releases/latest' $data 2MB
        $release = [Text.Encoding]::UTF8.GetString($data.ToArray()) | ConvertFrom-Json
        return Get-ReleaseAsset $release
    } finally { $data.Dispose() }
}

function Install-Release($Asset, [string]$Client, $Current) {
    $stage = [IO.Path]::Combine([IO.Path]::GetDirectoryName($Client), ([guid]::NewGuid().ToString('N') + '.exe'))
    $file = [IO.File]::Open($stage, 'CreateNew', 'Write', 'None')
    try {
        try { Copy-ReleaseData $Asset.Url $file $Asset.Size } finally { $file.Dispose() }
        if ((Get-Item -LiteralPath $stage).Length -ne $Asset.Size -or
            (Get-FileHash -LiteralPath $stage -Algorithm SHA256).Hash -ne $Asset.Hash -or
            (Get-VerifiedClient $stage) -ne $Asset.Version) { throw 'release mismatch' }
        if ($null -eq $Current) {
            [IO.File]::Move($stage, $Client)
        } else {
            if ((Get-VerifiedClient $Client) -ne $Current) { throw 'client changed' }
            [IO.File]::Replace($stage, $Client, [NullString]::Value)
        }
    } finally {
        # Only our create-new file, if it was never installed.
        if (Test-Path -LiteralPath $stage) {
            Assert-PrivatePath $stage $false
            [IO.File]::Delete($stage)
        }
    }
}

function Sync-RustDesk([string]$Devices, [bool]$VerifyOnly) {
    $dir = Get-InstallDirectory $Devices
    if (!$VerifyOnly) { [void][IO.Directory]::CreateDirectory($dir) }
    Assert-PrivatePath $dir $true
    $client = [IO.Path]::Combine($dir, 'RustDesk.exe')
    if ($VerifyOnly) {
        [void](Get-VerifiedClient $client)
        return 'verified'
    }
    # The marker is an exclusive lock and records the last successful check.
    $marker = [IO.Path]::Combine($dir, 'release-check')
    if (Test-Path -LiteralPath $marker) { Assert-PrivatePath $marker $false }
    $lock = [IO.File]::Open($marker, 'OpenOrCreate', 'ReadWrite', 'None')
    try {
        $current = $null
        if (Test-Path -LiteralPath $client) {
            $current = Get-VerifiedClient $client
            $age = [DateTime]::UtcNow - [IO.File]::GetLastWriteTimeUtc($marker)
            if ($lock.Length -eq 1 -and $lock.ReadByte() -eq 1 -and
                $age -ge [TimeSpan]::Zero -and $age.TotalHours -lt 24) { return 'verified' }
        }
        try {
            $asset = Get-CurrentRelease
            if ($null -eq $current -or $asset.Version -gt $current) {
                Install-Release $asset $client $current
            } elseif ($asset.Version -lt $current) { throw 'downgrade' }
            $lock.SetLength(0)
            $lock.Position = 0
            $lock.WriteByte(1)
        } catch {
            if ($null -eq $current) { throw }
            [void](Get-VerifiedClient $client)
            return 'offline'
        }
        [void](Get-VerifiedClient $client)
        return 'ready'
    } finally { $lock.Dispose() }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        if ([Environment]::OSVersion.Platform -ne 'Win32NT' -or ![Environment]::Is64BitProcess -or
            [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
                [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'ordinary login required' }
        Sync-RustDesk $DevicesFile $CheckOnly.IsPresent
    } catch {
        [Console]::Error.WriteLine('Arxcovo could not verify RustDesk. Check the private folder, signing publisher and network, then try again as your ordinary login.')
        exit 1
    }
}
