param(
    [switch]$Cleanup,
    [scriptblock]$ReadVolume = {
        param($directory)
        & (Join-Path $PSScriptRoot 'test-ntfs-scratch.ps1') -Directory $directory
    },
    [scriptblock]$InvokeDiskPart = {
        param($scriptPath)
        $PSNativeCommandUseErrorActionPreference = $false
        & "$env:SystemRoot\System32\diskpart.exe" /s $scriptPath | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "DiskPart exited with code $LASTEXITCODE" }
    }
)

$ErrorActionPreference = 'Stop'

function Get-VhdxScratchRoot {
    if (-not $IsWindows -or $env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted') {
        throw 'NTFS VHDX operations require a GitHub-hosted Windows runner'
    }
    if ($env:RUNNER_TEMP -notmatch '^D:[\\/]') { throw 'NTFS VHDX requires RUNNER_TEMP on D:' }
    $root = [IO.DirectoryInfo]::new($env:RUNNER_TEMP)
    # Restrict interpolated DiskPart paths to ASCII and refuse redirected parents.
    if ($root.FullName -notmatch '^D:\\[a-z0-9_ .\\-]+$') { throw 'Invalid NTFS VHDX scratch path' }
    for ($part = $root; $part; $part = $part.Parent) {
        if (-not $part.Exists -or ($part.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'NTFS VHDX scratch path must be an existing directory without reparse points'
        }
    }
    return $root.FullName
}

if ($Cleanup) {
    $id = $env:ARX_CI_NTFS_VHDX_ID
    if (-not $id) { return }
    if ($id -cnotmatch '^[0-9a-f]{32}$') { throw 'Invalid NTFS VHDX cleanup ID' }
    $work = Join-Path (Get-VhdxScratchRoot) "arx-ntfs-$id"
    $image = Join-Path $work 'tests.vhdx'
    foreach ($path in $work, $image) {
        $item = try {
            Get-Item -LiteralPath $path -Force
        } catch [System.Management.Automation.ItemNotFoundException] {
            return
        }
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Refusing to clean up an NTFS VHDX through a reparse point'
        }
    }
    if ((Get-DiskImage -ImagePath $image -StorageType VHDX).Attached) {
        Dismount-DiskImage -ImagePath $image -StorageType VHDX | Out-Null
        Write-Host 'Detached Windows NTFS test VHDX'
    }
    return
}

$scratch = & $ReadVolume $env:TMP
Write-Host "Windows runner scratch filesystem: $($scratch.FileSystem) (volume $($scratch.VolumeGuid))"
if ($scratch.FileSystem -eq 'NTFS') { return $env:TMP }
if ($scratch.FileSystem -ne 'ReFS') { throw "Unsupported Windows runner scratch filesystem '$($scratch.FileSystem)'" }

$timer = [Diagnostics.Stopwatch]::StartNew()
try {
    $root = Get-VhdxScratchRoot
    $occupied = [IO.DriveInfo]::GetDrives().Name
    $letter = 90..69 | ForEach-Object { [char]$_ } |
        Where-Object { "$($_):\" -notin $occupied } | Select-Object -First 1
    if (-not $letter) { throw 'No free drive letter for Windows NTFS test VHDX' }

    $id = [guid]::NewGuid().ToString('N')
    $work = Join-Path $root "arx-ntfs-$id"
    New-Item -ItemType Directory -Path $work | Out-Null
    # Publish before DiskPart, so always() can detach even after partial setup.
    Add-Content -LiteralPath $env:GITHUB_ENV -Value "ARX_CI_NTFS_VHDX_ID=$id"
    $image = Join-Path $work 'tests.vhdx'
    $scriptPath = Join-Path $work 'create.txt'
    # 8 GiB leaves room for dozens of 256 MiB fixture files plus NTFS overhead.
    # The dynamic image grows with actual fixture writes. Build output stays on scratch.
    @(
        "create vdisk file=`"$image`" maximum=8192 type=expandable"
        'attach vdisk'
        'create partition primary'
        'format quick fs=ntfs label=ArxcovoTests'
        "assign letter=$letter"
        'exit'
    ) | Set-Content -LiteralPath $scriptPath -Encoding ascii
    & $InvokeDiskPart $scriptPath

    $mount = "$($letter):\"
    $volume = & $ReadVolume $mount
    Write-Host "Windows NTFS VHDX probe: $mount filesystem $($volume.FileSystem) (volume $($volume.VolumeGuid))"
    if ($volume.FileSystem -ne 'NTFS' -or $volume.VolumeGuid -eq $scratch.VolumeGuid) {
        throw 'Windows test VHDX probe must resolve to a distinct NTFS volume'
    }
    return $mount
} catch {
    throw "Windows NTFS test VHDX setup failed: $($_.Exception.Message)"
} finally {
    Write-Host "Windows NTFS VHDX setup elapsed: $($timer.ElapsedMilliseconds) ms"
}
