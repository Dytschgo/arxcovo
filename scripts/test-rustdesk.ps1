# Offline fixtures. No release fetches, client launches or writes to an install.
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::Combine([IO.Path]::GetTempPath(), 'arx-rd-' + [guid]::NewGuid().ToString('N'))
$devices = [IO.Path]::Combine($root, 'devices.json')
. (Join-Path $PSScriptRoot '..\tools\setup-rustdesk.ps1') -DevicesFile $devices

function Assert-True([bool]$Condition) {
    if (!$Condition) { throw 'test failed' }
}
function Assert-Refuses([scriptblock]$Action) {
    try { & $Action } catch { return }
    throw 'expected refusal'
}

function New-Release {
    return @{
        tag_name = '1.5.5'; draft = $false; prerelease = $false
        assets = @(@{
            name = 'rustdesk-1.5.5-x86_64.exe'
            browser_download_url = 'https://github.com/rustdesk/rustdesk/releases/download/1.5.5/rustdesk-1.5.5-x86_64.exe'
            digest = 'sha256:' + ('a' * 64)
            size = 7
        })
    }
}

$release = New-Release
$asset = Get-ReleaseAsset $release
Assert-True ($asset.Hash -ceq ('a' * 64) -and $asset.Version -eq [version]'1.5.5')
foreach ($bad in @('nightly', 'v1.5.5', '../1.5.5', '1.4.2', "1.5.5`n")) {
    $badRelease = New-Release
    $badRelease.tag_name = $bad
    Assert-Refuses { Get-ReleaseAsset $badRelease }
}
$badRelease = New-Release
$badRelease.assets += $badRelease.assets[0]
Assert-Refuses { Get-ReleaseAsset $badRelease }
foreach ($field in 'draft','prerelease') {
    $badRelease = New-Release
    $badRelease[$field] = $true
    Assert-Refuses { Get-ReleaseAsset $badRelease }
}
foreach ($bad in @(@{size=129MB}, @{size=0}, @{digest='none'}, @{name='different.exe'},
                  @{browser_download_url='https://example.invalid/client.exe'})) {
    $badRelease = New-Release
    $key = @($bad.Keys)[0]
    $badRelease.assets[0][$key] = $bad[$key]
    Assert-Refuses { Get-ReleaseAsset $badRelease }
}

# The following doubles isolate file replacement, fallback and cache behavior.
# No test override is exposed by the shipped command line.
function Get-InstallDirectory([string]$File) { return $root }
function Assert-PrivatePath([string]$Path, [bool]$Directory) {
    Assert-True ([IO.Path]::GetFullPath($Path) -eq $Path -and
        ($Path -eq $root -or [IO.Path]::GetDirectoryName($Path) -eq $root))
}
function Get-VerifiedClient([string]$Path) {
    $version = [IO.File]::ReadAllText($Path)
    if ($version -notin @('1.5.5','1.5.6')) { throw 'bad signature' }
    return [version]$version
}
function Get-CurrentRelease {
    $script:requests++
    if ($script:offline) { throw 'unavailable' }
    return $script:offer
}
function Copy-ReleaseData([uri]$Source, [IO.Stream]$Output, [long]$Limit) {
    $Output.Write($script:payload, 0, $script:payload.Length)
}
function Set-Offer([string]$Version) {
    $script:payload = [Text.Encoding]::UTF8.GetBytes($Version)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = [BitConverter]::ToString($sha.ComputeHash($script:payload)).Replace('-', '') }
    finally { $sha.Dispose() }
    $script:offer = @{ Url='https://example.invalid/'; Size=$script:payload.Length; Hash=$hash; Version=[version]$Version }
}
$script:requests = 0
$script:offline = $true
$client = [IO.Path]::Combine($root, 'RustDesk.exe')
$marker = [IO.Path]::Combine($root, 'release-check')
try {
    Assert-Refuses { Sync-RustDesk $devices $true }
    Assert-True (!(Test-Path -LiteralPath $root))
    Assert-Refuses { Sync-RustDesk $devices $false }
    Assert-True (!(Test-Path -LiteralPath $client))
    $script:offline = $false
    Set-Offer '1.5.5'
    Assert-True ((Sync-RustDesk $devices $false) -eq 'ready')
    Assert-True ((Sync-RustDesk $devices $false) -eq 'verified')
    Assert-True ($script:requests -eq 2)
    [IO.File]::SetLastWriteTimeUtc($marker, [datetime]::UtcNow.AddHours(-25))
    Set-Offer '1.5.6'
    $script:offer.Hash = '0' * 64
    Assert-True ((Sync-RustDesk $devices $false) -eq 'offline')
    Assert-True ([IO.File]::ReadAllText($client) -eq '1.5.5')
    Set-Offer '1.5.6'
    Assert-True ((Sync-RustDesk $devices $false) -eq 'ready')
    Assert-True ([IO.File]::ReadAllText($client) -eq '1.5.6')
    Assert-True (@(Get-ChildItem -LiteralPath $root).Count -eq 2)
    [IO.File]::SetLastWriteTimeUtc($marker, [datetime]::UtcNow.AddDays(-2))
    Set-Offer '1.5.5'
    Assert-True ((Sync-RustDesk $devices $false) -eq 'offline')
    Assert-True ([IO.File]::ReadAllText($client) -eq '1.5.6')
    $script:offline = $true
    Assert-True ((Sync-RustDesk $devices $false) -eq 'offline')
    [IO.File]::WriteAllText($client, 'bad')
    Assert-Refuses { Sync-RustDesk $devices $false }
    Assert-Refuses { Sync-RustDesk $devices $true }
    'portable dependency cases passed'
} finally {
    foreach ($file in $client,$marker) {
        if (Test-Path -LiteralPath $file) { [IO.File]::Delete($file) }
    }
    if (Test-Path -LiteralPath $root) { [IO.Directory]::Delete($root, $false) }
}
