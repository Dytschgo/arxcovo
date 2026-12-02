#Requires -Version 7.4
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][ValidateSet('Capture', 'Record', 'ReadOwnerBatch', 'Seal')][string]$Action,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{12}\z')][string]$RunId,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{40}\z')][string]$SourceCommit,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$BinarySha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{64}\z')][string]$UiManifestSha256,
    [ValidatePattern('\A[0-9a-f]{64}\z')][string]$BatchSha256,
    [ValidateSet('Install', 'Rotate')][string]$OwnerAction,
    [ValidateRange(1024, 65535)][int]$Port = 47613,
    [string]$Phase,
    [string]$Check,
    [ValidateSet('Pass', 'Fail', 'Unverified')][string]$Result
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/evidence.ps1"

. "$PSScriptRoot/collect-medium.ps1"

function Get-G2HttpStatus($Client, [string]$Url) {
    try {
        $response = $Client.GetAsync($Url, [Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        try { [int]$response.StatusCode } finally { $response.Dispose() }
    } catch { 0 }
}

function Get-G2Snapshot([string]$BinaryPath, $Previous) {
    $service = Get-CimInstance Win32_Service -Filter "Name = 'arxd'" -OperationTimeoutSec 5
    # Never ask for or persist the worker command line, which contains rendezvous data.
    $processes = @(Get-CimInstance Win32_Process -Filter "Name = 'arxd.exe'" -OperationTimeoutSec 5 `
        -Property ProcessId, ParentProcessId, SessionId, CreationDate)
    $listeners = @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection `
        -Filter "LocalAddress = '127.0.0.1' AND LocalPort = $Port AND State = 2" `
        -Property OwningProcess -OperationTimeoutSec 5)
    $os = Get-CimInstance Win32_OperatingSystem -Property LastBootUpTime -OperationTimeoutSec 5
    $homeStatus = $sessionStatus = 0
    if ($service -and $service.State -eq 'Running' -and $listeners.Count -eq 1 -and
        $listeners[0].OwningProcess -eq $service.ProcessId) {
        $handler = [Net.Http.HttpClientHandler]::new()
        $handler.UseProxy = $handler.AllowAutoRedirect = $handler.UseCookies = $false
        $client = [Net.Http.HttpClient]::new($handler)
        try {
            $client.Timeout = [TimeSpan]::FromSeconds(3)
            $homeStatus = Get-G2HttpStatus $client "http://127.0.0.1:$Port/"
            $sessionStatus = Get-G2HttpStatus $client "http://127.0.0.1:${Port}/api/v1/session"
        } finally { $client.Dispose() }
    }
    ConvertTo-G2Observation $service $processes $listeners ([Diagnostics.Process]::GetCurrentProcess().SessionId) `
        $homeStatus $sessionStatus $os.LastBootUpTime $BinaryPath $Previous
}

function Read-G2OwnerResult([string]$Batch) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $batchDirectory = Join-Path 'C:\Program Files' "Arxcovo-g2-$RunId"
        Read-G2BatchLog $batchDirectory $RunId $Batch $BatchSha256 $BinarySha256 $UiManifestSha256 $identity.User.Value
    } finally { $identity.Dispose() }
}

try {
    Assert-G2Medium
    if (($Action -eq 'ReadOwnerBatch') -ne [bool]$OwnerAction -or
        ($Action -in 'ReadOwnerBatch', 'Seal' -and -not $BatchSha256)) { throw 'G2_OWNER_LOG_ARGUMENTS' }
    $root = 'D:\Temp\arx-g2-pr7\observer'
    # The runbook makes this an owner-private, ordinary directory before capture.
    Assert-G2OrdinaryPath $root
    $directory = Join-Path $root $RunId
    if ($Action -eq 'Capture' -and $Phase -ceq 'Preflight') {
        New-Item -ItemType Directory -Path $directory | Out-Null
    }
    Assert-G2OrdinaryPath $directory
    $pin = [ordered]@{ source = $SourceCommit; binary = $BinarySha256; ui_manifest = $UiManifestSha256; port = $Port }
    $record = [ordered]@{ utc = [datetime]::UtcNow.ToString('o'); os = [Environment]::OSVersion.Version.ToString(); pin = $pin }
    switch ($Action) {
        'Capture' {
            if ($Phase -cnotin $G2Phases -or $Check -or $Result) { throw 'G2_PHASE' }
            $binary = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Arxcovo\arxd.exe'
            if ($Phase -cne 'Preflight') {
                Assert-G2OrdinaryPath $binary
                if ((Get-Item -LiteralPath $binary).Length -gt 134217728 -or
                    (Get-FileHash -LiteralPath $binary).Hash.ToLowerInvariant() -cne $BinarySha256) {
                    throw 'G2_BINARY_PIN'
                }
            }
            $predecessor = @{ SignedIn = 'Boot'; Restarted = 'SignedIn'; Stopped = 'Restarted' }[$Phase]
            $previous = if ($predecessor) {
                try {
                    $inputBytes = Read-G2Record (Join-Path $directory "$predecessor.json")
                    (ConvertFrom-G2Record $inputBytes $SourceCommit $BinarySha256 $UiManifestSha256 $Port).observation
                } catch [IO.FileNotFoundException] { throw 'G2_PREDECESSOR_REQUIRED' }
            }
            $record.observation = Get-G2Snapshot $binary $previous
            if ($Phase -ceq 'Preflight' -and ($record.observation.state -ne 'Absent' -or
                $record.observation.listener_present -or (Test-Path -LiteralPath (Split-Path $binary)) -or
                (Test-Path -LiteralPath (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Arxcovo')))) {
                throw 'G2_EXISTING_INSTALL_OR_LISTENER'
            }
            $path = Join-Path $directory "$Phase.json"
        }
        'Record' {
            if ($Check -cnotin $G2Checks -or -not $Result -or $Phase) { throw 'G2_CHECK' }
            $record.result = $Result
            $path = Join-Path $directory "$Check.json"
        }
        'ReadOwnerBatch' {
            if ($Phase -or $Check -or $Result) { throw 'G2_OWNER_LOG_ARGUMENTS' }
            $batch = $OwnerAction.ToLowerInvariant()
            $outcome = Read-G2OwnerResult $batch
            $outcome.markers
            "G2_OWNER_BATCH_READ $batch exit=$($outcome.exit_code) $($outcome.error)"
            if ($outcome.exit_code -ne 0) { throw 'G2_OWNER_BATCH_FAILED' }
            return
        }
        'Seal' {
            if ($Phase -or $Check -or $Result) { throw 'G2_SEAL_ARGUMENTS' }
            $record = New-G2Bundle $directory $SourceCommit $BinarySha256 $UiManifestSha256 $Port
            $record.batch_sha256 = $BatchSha256
            $record.owner_batches = [ordered]@{}
            foreach ($batch in 'install', 'rotate') {
                $outcome = Read-G2OwnerResult $batch
                if ($outcome.exit_code -ne 0) { throw 'G2_OWNER_BATCH_FAILED' }
                $record.owner_batches[$batch] = $outcome
            }
            $path = Join-Path $directory 'g2-evidence.json'
        }
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes(($record | ConvertTo-Json -Depth 12))
    Write-G2NewFile $path $bytes
    if ($Action -eq 'Seal') { "G2_SEALED sha256=$(Get-G2Sha256 $bytes)" }
    elseif ($Action -eq 'Capture') {
        $observation = $record.observation
        "G2_CAPTURED $Phase scm=$($observation.state) listener_attributed=$($observation.listener_is_scm_process) workers=$($observation.worker_count)"
    }
    else { "G2_RECORDED $Check $Result" }
} catch {
    $code = $_.Exception.Message
    if ($code -cnotmatch '\AG2_[A-Z_]+\z') { $code = 'G2_COLLECTION_FAILED' }
    throw $code
}
