param(
    [Parameter(Mandatory)] [string[]]$TestIdentities,
    [scriptblock]$ReadFileSystem = {
        param($handle)
        [WindowsScratchVolume]::FileSystem($handle)
    }
)

$ErrorActionPreference = 'Stop'
$directory = Get-Item -LiteralPath $env:TMP -Force -ErrorAction Stop
if ($directory -isnot [IO.DirectoryInfo]) { throw 'Windows runner scratch must be a directory' }
if (-not ('WindowsScratchVolume' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'WindowsScratchVolume.cs')
}
$handle = [WindowsScratchVolume]::OpenDirectory($directory.FullName)
try {
    $finalPath = [WindowsScratchVolume]::FinalPath($handle)
    $format = & $ReadFileSystem $handle $finalPath
} finally {
    $handle.Dispose()
}
Write-Host "Windows runner scratch filesystem: $format"
if ($format -eq 'NTFS') { return $true }
if ($format -ne 'ReFS') { throw "Unsupported Windows runner scratch filesystem '$format'" }

$message = "Intentionally skipping $($TestIdentities.Count) NTFS-dependent Windows tests on ReFS runner scratch. See https://github.com/Dytschgo/arxcovo/issues/533"
Write-Host "::warning::$message"
@(
    $message
    ''
    $TestIdentities | Sort-Object -CaseSensitive | ForEach-Object { "    $_" }
) | Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY
return $false
