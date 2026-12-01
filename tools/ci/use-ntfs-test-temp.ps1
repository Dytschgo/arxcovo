param(
    [Parameter(Mandatory)] [string]$Fallback,
    [scriptblock]$ReadFileSystem = {
        param([string]$Path)
        $drive = [IO.Path]::GetPathRoot($Path)
        ([IO.DriveInfo]::new($drive)).DriveFormat
    }
)

$ErrorActionPreference = 'Stop'
$runnerFormat = & $ReadFileSystem $env:TMP
$testTemp = $env:TMP
if ($runnerFormat -ne 'NTFS') {
    if ((& $ReadFileSystem $Fallback) -ne 'NTFS') {
        throw 'Windows filesystem custody tests require an NTFS fixture directory'
    }
    $testTemp = $Fallback
}

New-Item -ItemType Directory -Force -Path $testTemp | Out-Null
$env:TMP = $testTemp
$env:TEMP = $testTemp
Write-Host "Windows test fixture filesystem: NTFS (runner scratch: $runnerFormat)"
