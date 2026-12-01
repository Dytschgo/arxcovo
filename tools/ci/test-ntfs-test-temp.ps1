$ErrorActionPreference = 'Stop'
$configure = Join-Path $PSScriptRoot 'use-ntfs-test-temp.ps1'
$savedTmp = $env:TMP
$savedTemp = $env:TEMP
$root = Join-Path $savedTmp "arx-test-ntfs-$([guid]::NewGuid().ToString('N'))"
$primary = Join-Path $root 'primary'
$fallback = Join-Path $root 'fallback'

try {
    $env:TMP = $primary
    & $configure -Fallback $fallback -ReadFileSystem { 'NTFS' } 6>$null
    if ($env:TMP -ne $primary -or $env:TEMP -ne $primary -or
        -not (Test-Path -LiteralPath $primary -PathType Container) -or
        (Test-Path -LiteralPath $fallback)) {
        throw 'NTFS runner scratch should be used for test fixtures'
    }

    & $configure -Fallback $fallback -ReadFileSystem {
        param([string]$Path)
        if ($Path -eq $primary) { 'ReFS' } else { 'NTFS' }
    } 6>$null
    if ($env:TMP -ne $fallback -or $env:TEMP -ne $fallback -or
        -not (Test-Path -LiteralPath $fallback -PathType Container)) {
        throw 'ReFS runner scratch should route test fixtures to the NTFS fallback'
    }

    $env:TMP = $primary
    $env:TEMP = $primary
    $failure = try {
        & $configure -Fallback $fallback -ReadFileSystem { 'ReFS' } 6>$null
    } catch {
        $_.Exception.Message
    }
    if ($failure -ne 'Windows filesystem custody tests require an NTFS fixture directory' -or
        $env:TMP -ne $primary -or $env:TEMP -ne $primary) {
        throw 'Fixture setup should refuse if neither filesystem is NTFS'
    }
} finally {
    $env:TMP = $savedTmp
    $env:TEMP = $savedTemp
    foreach ($dir in @($fallback, $primary, $root)) {
        if (Test-Path -LiteralPath $dir -PathType Container) { [IO.Directory]::Delete($dir) }
    }
}
Write-Host 'NTFS fixture routing regression passed'
