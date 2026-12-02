param(
    [Parameter(Mandatory)] [string]$Directory,
    [scriptblock]$ReadFileSystem = {
        param($handle)
        [WindowsScratchVolume]::FileSystem($handle)
    }
)

$ErrorActionPreference = 'Stop'
$scratch = [IO.DirectoryInfo]::new($Directory)
if (-not $scratch.Exists) { throw "Windows scratch directory does not exist: $Directory" }
if (-not ('WindowsScratchVolume' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'WindowsScratchVolume.cs')
}
$handle = [WindowsScratchVolume]::OpenDirectory($scratch.FullName)
try {
    $finalPath = [WindowsScratchVolume]::FinalPath($handle)
    if ($finalPath -notmatch '^\\\\\?\\Volume\{([0-9a-f-]{36})\}\\') {
        throw "Windows scratch directory did not resolve to a volume GUID: $Directory"
    }
    $volumeGuid = [guid]$Matches[1]
    [pscustomobject]@{
        FileSystem = & $ReadFileSystem $handle $finalPath
        VolumeGuid = $volumeGuid
    }
} finally {
    $handle.Dispose()
}
