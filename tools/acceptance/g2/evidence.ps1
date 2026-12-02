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

function Assert-G2BatchLogAcl([byte[]]$Descriptor, [string]$OwnerSid) {
    $sd = [Security.AccessControl.RawSecurityDescriptor]::new($Descriptor, 0)
    # Exact file grants, matching the G3 launch-marker convention.
    $expected = @{ 'S-1-5-18' = 0x1F01FF; 'S-1-5-32-544' = 0x1F01FF; $OwnerSid = 0x120089 }
    if ($sd.Owner.Value -cne 'S-1-5-32-544' -or $null -eq $sd.DiscretionaryAcl -or
        -not ($sd.ControlFlags -band 'DiscretionaryAclProtected') -or $sd.DiscretionaryAcl.Count -ne $expected.Count) {
        throw 'G2_OWNER_LOG_ACL'
    }
    foreach ($ace in $sd.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.AceType -ne 'AccessAllowed' -or
            $ace.AceFlags -ne 'None' -or $expected[$ace.SecurityIdentifier.Value] -ne $ace.AccessMask) {
            throw 'G2_OWNER_LOG_ACL'
        }
        $expected.Remove($ace.SecurityIdentifier.Value)
    }
}

function Get-G2BatchSuccessPatterns([string]$Batch, [string]$Mode) {
    if ($Batch -ceq 'install') {
        if ($Mode -cne 'fixture=none') { 'G2_VM_FIXTURE_VERIFIED' }
        'G2_NATIVE_EXIT icacls-install-dacl 0'
        'G2_NATIVE_EXIT icacls-install-owner 0'
        'G2_NATIVE_EXIT icacls-dashboard-dacl 0'
        'G2_NATIVE_EXIT icacls-dashboard-owner 0'
        'G2_NATIVE_EXIT arxd-install 0'
        'G2_NATIVE_EXIT arxd-configure 0'
        'G2_NATIVE_EXIT arxd-configure-refusal 3'
        'G2_CONFIGURE_TOKEN_REFUSED'
        'G2_NATIVE_EXIT sc-qc 0'
        'G2_NATIVE_EXIT arxd-dashboard-password 0'
        'G2_PROVISIONING_VERIFIED'
        'G2_WAIT initial-denial'
        'G2_NATIVE_EXIT arxd-start 0'
        'G2_SUPERVISOR_ATTRIBUTED'
        'G2_WAIT initial-complete'
    } else {
        'G2_SUPERVISOR_ATTRIBUTED'
        'G2_NATIVE_EXIT sc-qfailure 0'
        'G2_NATIVE_EXIT sc-qfailureflag 0'
        'G2_WAIT pre-rotation-session'
        'G2_NATIVE_EXIT arxd-stop 0'
        'G2_NATIVE_EXIT arxd-dashboard-password 0'
        'G2_PROVISIONING_VERIFIED'
        'G2_WAIT rotation-denial'
        'G2_NATIVE_EXIT arxd-start 0'
        'G2_SUPERVISOR_ATTRIBUTED'
        'G2_ROTATE_RESTORE_VERIFIED'
        'G2_WAIT rotation-complete'
        'G2_NATIVE_EXIT arxd-stop 0'
        'G2_WAIT clean-stop'
        if ($Mode -ceq 'recovery=1') {
            'G2_NATIVE_EXIT arxd-collision-start 1'
            foreach ($sample in 1..24) { "G2_RECOVERY_SAMPLE $sample win32=[0-9]{1,10} service=[0-9]{1,10}" }
            'G2_NATIVE_EXIT arxd-stop 0'
        }
        'G2_NATIVE_EXIT arxd-start 0'
        'G2_SUPERVISOR_ATTRIBUTED'
        'G2_ROTATE_RESTORE_VERIFIED'
        'G2_WAIT restored'
    }
    'G2_OWNER_BATCH_COMPLETE'
}

function ConvertFrom-G2BatchLog([string]$Text, [string]$Run, [string]$Batch, [string]$BatchPin,
    [string]$Binary, [string]$Manifest) {
    $lines = $Text.Split("`n")
    $header = "G2_OWNER_BATCH_START 2 $Run $Batch $BatchPin $Binary $Manifest "
    if ($lines.Count -lt 4 -or $lines[-1] -cne '' -or -not $lines[0].StartsWith($header, [StringComparison]::Ordinal)) {
        throw 'G2_OWNER_LOG_FORMAT'
    }
    $mode = $lines[0].Substring($header.Length)
    if (($Batch -ceq 'install' -and $mode -cnotmatch '\Afixture=(?:none|[0-9a-f]{64})\z') -or
        ($Batch -ceq 'rotate' -and $mode -cnotmatch '\Arecovery=[01]\z') -or $Batch -cnotin 'install', 'rotate') {
        throw 'G2_OWNER_LOG_FORMAT'
    }
    $markers = @($lines[1..($lines.Count - 3)])
    if ($markers[-1] -cmatch '\AG2_OWNER_BATCH_FAILED (ERR_BUNDLE_[A-Z0-9_]+)\z') {
        # Preserve bounded diagnostics for ReadOwnerBatch. This outcome always fails collection.
        $errorCode = $Matches[1]
        $diagnostic = '\AG2_(?:WAIT (?:initial-denial|initial-complete|pre-rotation-session|rotation-denial|rotation-complete|clean-stop|restored)|' +
            'CONFIGURE_TOKEN_REFUSED|PROVISIONING_VERIFIED|SUPERVISOR_ATTRIBUTED|VM_FIXTURE_VERIFIED|ROTATE_RESTORE_VERIFIED|' +
            'RECOVERY_SAMPLE (?:[1-9]|1[0-9]|2[0-4]) win32=[0-9]{1,10} service=[0-9]{1,10}|' +
            'ROTATE_(?:INTERRUPTED|RESTORE_FAILED) ERR_BUNDLE_[A-Z0-9_]+|' +
            'NATIVE_EXIT (?:arxd-(?:install|configure|configure-refusal|dashboard-password|start|stop|collision-start)|' +
            'sc-(?:qc|qfailure|qfailureflag)|icacls-(?:install|dashboard)-(?:dacl|owner)|fsutil-hardlink) -?[0-9]{1,10})\z'
        if ($lines[-2] -cne "G2_OWNER_BATCH_EXIT 1 $errorCode") { throw 'G2_OWNER_LOG_FORMAT' }
        for ($i = 0; $i -lt $markers.Count - 1; $i++) {
            if ($markers[$i] -cnotmatch $diagnostic) { throw 'G2_OWNER_LOG_FORMAT' }
        }
        return [ordered]@{ exit_code = 1; error = $errorCode; mode = $mode; markers = $markers }
    }
    $expected = @(Get-G2BatchSuccessPatterns $Batch $mode)
    if ($markers.Count -ne $expected.Count) { throw 'G2_OWNER_LOG_FORMAT' }
    for ($i = 0; $i -lt $expected.Count; $i++) {
        if ($markers[$i] -cnotmatch ('\A' + $expected[$i] + '\z')) { throw 'G2_OWNER_LOG_FORMAT' }
    }
    if ($lines[-2] -cne 'G2_OWNER_BATCH_EXIT 0 OK') { throw 'G2_OWNER_LOG_FORMAT' }
    [ordered]@{ exit_code = 0; error = 'OK'; mode = $mode; markers = $markers }
}

function Read-G2BatchLog([string]$Directory, [string]$Run, [string]$Batch, [string]$BatchPin,
    [string]$Binary, [string]$Manifest, [string]$OwnerSid) {
    $path = Join-Path $Directory "owner-$Batch.log"
    try {
        Assert-G2OrdinaryPath $path
        $file = [IO.File]::Open($path, 'Open', 'Read', 'Read')
    } catch [IO.FileNotFoundException] { throw 'G2_OWNER_LOG_MISSING' }
    try {
        # Use the same handle to validate custody and read the bounded contents.
        Assert-G2OrdinaryPath $path
        Assert-G2BatchLogAcl ([IO.FileSystemAclExtensions]::GetAccessControl($file).GetSecurityDescriptorBinaryForm()) $OwnerSid
        if ($file.Length -lt 2 -or $file.Length -gt 8192) { throw 'G2_OWNER_LOG_FORMAT' }
        $bytes = [byte[]]::new($file.Length)
        $file.ReadExactly($bytes)
        $logText = [Text.UTF8Encoding]::new($false, $true).GetString($bytes)
        ConvertFrom-G2BatchLog $logText $Run $Batch $BatchPin $Binary $Manifest
    } catch [Text.DecoderFallbackException] { throw 'G2_OWNER_LOG_FORMAT' }
    finally { $file.Dispose() }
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
