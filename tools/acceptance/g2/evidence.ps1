# Pure G2 evidence rules. Service observations enter as narrow fixtures.
$G2Phases = @('Preflight', 'Started', 'Boot', 'SignedIn', 'Restarted', 'Stopped', 'Restored')
$G2Checks = @(
    'configure-token', 'installed-acls', 'medium-credential-denial', 'attributed-process',
    'second-account-bind', 'mcp-refusals', 'dashboard-session', 'dashboard-refusal',
    'rotation', 'recovery-policy', 'endpoint-recovery', 'ready-before-running',
    'stop-audit', 'native-ipc', 'fixture-ipc', 'windows-logoff', 'logged-off-operations',
    'cross-session-refusals', 'static-vm-logoff', 'dashboard-isolation', 'vm-config-no-open', 'vm-dpapi'
)

function Get-G2Sha256([byte[]]$Bytes) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}

function Get-G2ProcessFingerprint($Process) {
    if ($null -ne $Process) {
        Get-G2Sha256 ([Text.Encoding]::UTF8.GetBytes(
            ('{0}/{1}' -f $Process.ProcessId, $Process.CreationDate.ToUniversalTime().Ticks)))
    }
}

function ConvertTo-G2Observation($Service, $Processes, $Listeners, [int]$Session, [int]$HomeStatus,
    [int]$SessionStatus, [datetime]$BootTime, [string]$BinaryPath, $Previous) {
    $serviceProcess = $null
    $workers = @()
    $state = 'Absent'
    if ($null -ne $Service) {
        $state = switch ($Service.State) {
            'Running' { 'Running' }
            'Stopped' { 'Stopped' }
            'Start Pending' { 'StartPending' }
            'Stop Pending' { 'StopPending' }
            default { 'Unexpected' }
        }
        if ($Service.ProcessId -gt 0) {
            $serviceProcess = $Processes | Where-Object ProcessId -eq $Service.ProcessId | Select-Object -First 1
            if ($serviceProcess -and $serviceProcess.SessionId -eq 0) {
                $workers = @($Processes | Where-Object {
                    $_.ParentProcessId -eq $Service.ProcessId -and $_.SessionId -ne 0 -and
                    $_.CreationDate -ge $serviceProcess.CreationDate
                })
            }
        }
    }
    $worker = if ($workers.Count -eq 1) { $workers[0] }
    $listener = @($Listeners | Where-Object { $null -ne $_ })
    $live = if ($Previous) { @($Processes | ForEach-Object { Get-G2ProcessFingerprint $_ }) }
    [ordered]@{
        boot_utc = $BootTime.ToUniversalTime().ToString('o')
        state = $state
        exit_code = if ($Service) { [uint32]$Service.ExitCode }
        service_exit_code = if ($Service) { [uint32]$Service.ServiceSpecificExitCode }
        registered_image_matches = [bool]($Service -and $Service.PathName -ieq ('"{0}" service run' -f $BinaryPath))
        registered_system = [bool]($Service -and $Service.StartName -in 'LocalSystem', 'NT AUTHORITY\SYSTEM')
        service_session_zero = [bool]($serviceProcess -and $serviceProcess.SessionId -eq 0)
        service_instance = Get-G2ProcessFingerprint $serviceProcess
        worker_count = $workers.Count
        worker_in_observer_session = [bool]($worker -and $worker.SessionId -eq $Session)
        worker_instance = Get-G2ProcessFingerprint $worker
        previous_service_alive = [bool]($Previous -and $Previous.service_instance -and $Previous.service_instance -in $live)
        previous_worker_alive = [bool]($Previous -and $Previous.worker_instance -and $Previous.worker_instance -in $live)
        listener_present = $listener.Count -gt 0
        listener_is_scm_process = [bool]($serviceProcess -and $listener.Count -eq 1 -and
            $listener[0].OwningProcess -eq $serviceProcess.ProcessId)
        home_status = $HomeStatus
        anonymous_session_status = $SessionStatus
    }
}

function Test-G2Serving($Observation) {
    $null -ne $Observation -and $Observation.state -eq 'Running' -and
        $Observation.registered_image_matches -and $Observation.registered_system -and
        $Observation.service_session_zero -and $Observation.service_instance -and
        $Observation.listener_is_scm_process -and $Observation.home_status -eq 200 -and
        $Observation.anonymous_session_status -eq 401 -and $Observation.worker_count -eq 1 -and
        $Observation.worker_in_observer_session -and [bool]$Observation.worker_instance
}

function Get-G2Lifecycle($Phases) {
    $started = $Phases['Started']
    $boot = $Phases['Boot']
    $signedIn = $Phases['SignedIn']
    $restarted = $Phases['Restarted']
    $stopped = $Phases['Stopped']
    $restored = $Phases['Restored']
    [ordered]@{
        started = Test-G2Serving $started
        reboot = [bool]((Test-G2Serving $started) -and (Test-G2Serving $boot) -and
            $boot.boot_utc -gt $started.boot_utc)
        new_worker_same_service = [bool]((Test-G2Serving $boot) -and (Test-G2Serving $signedIn) -and
            $boot.boot_utc -eq $signedIn.boot_utc -and $boot.service_instance -eq $signedIn.service_instance -and
            $boot.worker_instance -ne $signedIn.worker_instance -and -not $signedIn.previous_worker_alive)
        restarted = [bool]((Test-G2Serving $signedIn) -and (Test-G2Serving $restarted) -and
            $signedIn.boot_utc -eq $restarted.boot_utc -and $signedIn.service_instance -ne $restarted.service_instance -and
            $signedIn.worker_instance -ne $restarted.worker_instance -and -not $restarted.previous_worker_alive -and
            -not $restarted.previous_service_alive)
        stopped = [bool]($restarted -and $stopped -and $restarted.boot_utc -eq $stopped.boot_utc -and
            $stopped.state -eq 'Stopped' -and $stopped.exit_code -eq 0 -and $stopped.service_exit_code -eq 0 -and
            -not $stopped.service_instance -and -not $stopped.listener_present -and -not $stopped.previous_worker_alive -and
            -not $stopped.previous_service_alive)
        restored = [bool]($stopped -and (Test-G2Serving $restored) -and $stopped.boot_utc -eq $restored.boot_utc)
    }
}

function ConvertFrom-G2Record([byte[]]$Bytes, [string]$Source, [string]$Binary, [string]$UiManifest, [int]$Port) {
    $value = [Text.Encoding]::UTF8.GetString($Bytes) | ConvertFrom-Json -AsHashtable
    if ($value.pin.source -cne $Source -or $value.pin.binary -cne $Binary -or
        $value.pin.ui_manifest -cne $UiManifest -or $value.pin.port -ne $Port) { throw 'G2_PIN_MISMATCH' }
    $value
}

function Assert-G2OrdinaryPath([string]$Path) {
    $cursor = [IO.Path]::GetFullPath($Path)
    while ($cursor) {
        if ([IO.File]::GetAttributes($cursor) -band [IO.FileAttributes]::ReparsePoint) {
            throw 'G2_REPARSE_POINT'
        }
        $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
}

function Write-G2NewFile([string]$Path, [byte[]]$Bytes) {
    Assert-G2OrdinaryPath ([IO.Path]::GetDirectoryName($Path))
    $file = [IO.File]::Open($Path, 'CreateNew', 'Write', 'None')
    try { $file.Write($Bytes) } finally { $file.Dispose() }
}

function Read-G2Record([string]$Path) {
    Assert-G2OrdinaryPath $Path
    $file = [IO.File]::Open($Path, 'Open', 'Read', 'Read')
    try {
        if ($file.Length -lt 2 -or $file.Length -gt 8192) { throw 'G2_RECORD_SIZE' }
        $bytes = [byte[]]::new($file.Length)
        $file.ReadExactly($bytes)
        ,$bytes
    } finally { $file.Dispose() }
}

function New-G2Bundle([string]$Directory, [string]$Source, [string]$Binary, [string]$UiManifest, [int]$Port) {
    $phases = @{}
    $missing = [Collections.Generic.List[string]]::new()
    $recorded = [ordered]@{}
    $files = foreach ($name in ($G2Phases + $G2Checks)) {
        $path = Join-Path $Directory "$name.json"
        try { $bytes = Read-G2Record $path } catch [IO.FileNotFoundException] {
            $missing.Add($name)
            continue
        }
        $value = ConvertFrom-G2Record $bytes $Source $Binary $UiManifest $Port
        if ($name -in $G2Phases) { $phases[$name] = $value.observation }
        else { $recorded[$name] = $value.result }
        [ordered]@{
            name = "$name.json"
            sha256 = Get-G2Sha256 $bytes
            bytes_base64 = [Convert]::ToBase64String($bytes)
        }
    }
    [ordered]@{
        schema = 'arxcovo-g2-evidence/1'
        source = $Source
        arxd_sha256 = $Binary
        ui_manifest_sha256 = $UiManifest
        port = $Port
        lifecycle = Get-G2Lifecycle $phases
        recorded = $recorded
        missing = $missing.ToArray()
        files = @($files | Where-Object { $null -ne $_ })
    }
}
