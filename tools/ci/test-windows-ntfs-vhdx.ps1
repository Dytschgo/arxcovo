$ErrorActionPreference = 'Stop'
$helper = Join-Path $PSScriptRoot 'windows-ntfs-test-temp.ps1'
$probe = Join-Path $PSScriptRoot 'test-ntfs-scratch.ps1'
$root = Join-Path $env:TMP "arx-test-vhdx-$([guid]::NewGuid())"
$target = Join-Path $root 'target'
$junction = Join-Path $root 'redirect'
$journal = Join-Path $root 'github-env'
$saved = @{}
foreach ($name in 'TMP', 'RUNNER_TEMP', 'GITHUB_ACTIONS', 'RUNNER_ENVIRONMENT', 'GITHUB_ENV', 'ARX_CI_NTFS_VHDX_ID') {
    $saved[$name] = [Environment]::GetEnvironmentVariable($name)
}

function Assert-Failure([scriptblock]$Command, [string]$Message) {
    try {
        & $Command
    } catch {
        if ($_.Exception.Message -like $Message) { return }
        throw
    }
    throw "Expected failure: $Message"
}

$state = @{}
$scratchGuid = [guid]::NewGuid()
$imageGuid = [guid]::NewGuid()
$mockProbe = {
    param($directory)
    if ($directory -eq $env:TMP) {
        return [pscustomobject]@{ FileSystem = $state.Scratch; VolumeGuid = $scratchGuid }
    }
    if ($directory -ne $state.Mount) { throw "Unexpected probe directory: $directory" }
    $state.Probed = $true
    [pscustomobject]@{ FileSystem = $state.Format; VolumeGuid = $state.Guid }
}
$mockDiskPart = {
    param($scriptPath)
    if ((Get-Content -LiteralPath $env:GITHUB_ENV -Raw).Trim() -notmatch '^ARX_CI_NTFS_VHDX_ID=([0-9a-f]{32})$') {
        throw 'DiskPart ran before the cleanup ID was published'
    }
    $state.Id = $Matches[1]
    $state.Work = Join-Path $root "arx-ntfs-$($state.Id)"
    $state.Image = Join-Path $state.Work 'tests.vhdx'
    $commands = @(Get-Content -LiteralPath $scriptPath)
    if ($scriptPath -ne (Join-Path $state.Work 'create.txt') -or $commands[4] -notmatch '^assign letter=([E-Z])$') {
        throw 'Unexpected DiskPart script path or drive assignment'
    }
    $letter = $Matches[1]
    $expected = @(
        "create vdisk file=`"$($state.Image)`" maximum=8192 type=expandable"
        'attach vdisk'
        'create partition primary'
        'format quick fs=ntfs label=ArxcovoTests'
        "assign letter=$letter"
        'exit'
    )
    if (($commands -join '|') -cne ($expected -join '|')) { throw 'Unexpected DiskPart commands' }
    $state.Mount = "${letter}:\"
    # An empty placeholder lets the cleanup path run against mocked storage cmdlets.
    [IO.File]::WriteAllText($state.Image, '')
    $state.Attached = $true
    if ($state.Fail) { throw 'Simulated DiskPart failure after attach' }
}

function Get-DiskImage($ImagePath, $StorageType) {
    if ($ImagePath -ne $state.Image -or $StorageType -ne 'VHDX') { throw 'Unexpected VHDX lookup' }
    [pscustomobject]@{ Attached = $state.Attached }
}

function Dismount-DiskImage($ImagePath, $StorageType) {
    if ($ImagePath -ne $state.Image -or $StorageType -ne 'VHDX' -or -not $state.Attached) {
        throw 'Unexpected VHDX detach'
    }
    $state.Attached = $false
}

function Test-Setup([string]$Format, [guid]$Guid, [bool]$Fail, [string]$ExpectedError) {
    $state.Clear()
    $state.Scratch = 'ReFS'
    $state.Format = $Format
    $state.Guid = $Guid
    $state.Fail = $Fail
    try {
        if ($ExpectedError) {
            Assert-Failure { & $helper -ReadVolume $mockProbe -InvokeDiskPart $mockDiskPart } $ExpectedError
        } else {
            $output = @(& $helper -ReadVolume $mockProbe -InvokeDiskPart $mockDiskPart 6>&1)
            $messages = $output -join "`n"
            $paths = @($output | Where-Object { $_ -is [string] })
            if ($paths.Count -ne 1 -or $paths[0] -ne $state.Mount -or -not $state.Probed -or
                $messages -notlike "*Windows runner scratch filesystem: ReFS*" -or
                $messages -notlike "*Windows NTFS VHDX probe: $($state.Mount) filesystem NTFS (volume $imageGuid)*" -or
                $messages -notmatch 'Windows NTFS VHDX setup elapsed: [0-9]+ ms') {
                throw 'Expected verified NTFS mount and setup diagnostics'
            }
        }
        $env:ARX_CI_NTFS_VHDX_ID = $state.Id
        if (-not $state.Attached) { throw 'Expected an attached test image before cleanup' }
        & $helper -Cleanup
        if ($state.Attached) { throw 'Cleanup did not detach the image' }
        & $helper -Cleanup
    } finally {
        $env:ARX_CI_NTFS_VHDX_ID = $null
        if ($state.Work) {
            [IO.File]::Delete($state.Image)
            [IO.File]::Delete((Join-Path $state.Work 'create.txt'))
            [IO.Directory]::Delete($state.Work)
        }
        [IO.File]::Delete($journal)
    }
}

try {
    New-Item -ItemType Directory -Path $target -Force | Out-Null
    $env:TMP = $target
    $env:RUNNER_TEMP = $root
    $env:GITHUB_ENV = $journal
    $env:ARX_CI_NTFS_VHDX_ID = $null

    # Exercise the handle/GUID probe through a parent junction with a mocked format.
    New-Item -ItemType Junction -Path $junction -Target $root | Out-Null
    $suffix = '\' + (Split-Path $root -Leaf) + '\target'
    $resolved = & $probe -Directory (Join-Path $junction 'target') -ReadFileSystem {
        param($handle, $finalPath)
        if (-not $finalPath.EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'The filesystem query did not receive the resolved junction target'
        }
        'ReFS'
    }
    if ($resolved.FileSystem -ne 'ReFS' -or $resolved.VolumeGuid -eq [guid]::Empty) {
        throw 'Expected a probe result with the volume GUID and filesystem'
    }
    Assert-Failure { & $probe -Directory (Join-Path $root 'missing') } 'Windows scratch directory does not exist:*'
    Assert-Failure { & $probe -Directory $target -ReadFileSystem { throw 'Volume query failed' } } 'Volume query failed'

    $state.Scratch = 'NTFS'
    if ((& $helper -ReadVolume $mockProbe -InvokeDiskPart { throw 'Unexpected DiskPart call' }) -ne $target) {
        throw 'Expected native NTFS scratch to be reused'
    }
    $state.Scratch = 'exFAT'
    Assert-Failure { & $helper -ReadVolume $mockProbe -InvokeDiskPart { throw 'Unexpected DiskPart call' } } 'Unsupported Windows runner scratch filesystem*'

    $env:GITHUB_ACTIONS = 'true'
    $env:RUNNER_ENVIRONMENT = 'self-hosted'
    $state.Scratch = 'ReFS'
    Assert-Failure { & $helper -ReadVolume $mockProbe -InvokeDiskPart { throw 'Unexpected DiskPart call' } } '*require a GitHub-hosted Windows runner'

    $env:RUNNER_ENVIRONMENT = 'github-hosted'
    $env:RUNNER_TEMP = $junction
    Assert-Failure { & $helper -ReadVolume $mockProbe -InvokeDiskPart { throw 'Unexpected DiskPart call' } } '*without reparse points'
    $env:RUNNER_TEMP = $root
    & $helper -Cleanup
    Test-Setup NTFS $imageGuid $false
    Test-Setup NTFS $imageGuid $true '*Simulated DiskPart failure after attach'
    Test-Setup ReFS $imageGuid $false '*must resolve to a distinct NTFS volume'
    Test-Setup NTFS $scratchGuid $false '*must resolve to a distinct NTFS volume'
} finally {
    foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
    foreach ($path in $junction, $target, $root) {
        if ([IO.Directory]::Exists($path)) { [IO.Directory]::Delete($path) }
    }
}
Write-Host 'Windows NTFS VHDX setup, probe and cleanup regressions passed'
