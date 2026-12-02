param(
    [Parameter(Mandatory)] [string[]]$TestIdentities,
    [scriptblock]$ReadFileSystem = {
        param([string]$Path)
        ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($Path))).DriveFormat
    }
)

$ErrorActionPreference = 'Stop'
$format = & $ReadFileSystem $env:TMP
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
