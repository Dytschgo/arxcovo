#Requires -Version 7.4
# IPv4 DNS watchdog port of the reviewed M4 helper. All host pins are private G3 inputs.
[CmdletBinding(DefaultParameterSetName = 'Enter')]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{16}$')][string]$Attempt,
    [Parameter(Mandatory)][guid]$Adapter,
    [ValidatePattern('^S-1-(5-21|12-1)-[0-9-]+$')][string]$OwnerSid,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedScriptSha256,
    [Parameter(Mandatory, ParameterSetName = 'Enter')][switch]$Enter,
    [Parameter(Mandatory, ParameterSetName = 'Restore')][switch]$Restore,
    [Parameter(ParameterSetName = 'Enter')][ValidateRange(10, 180)][int]$TimeoutMinutes = 90,
    [Parameter(Mandatory)][ValidatePattern('^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$')][string]$WitnessIpv4,
    [Parameter(ParameterSetName = 'Restore')][switch]$FromWatchdog,
    [Parameter(ParameterSetName = 'Restore')][ValidatePattern('^[0-9a-fA-F]{32}$')][string]$ReceiptId,
    [Parameter(ParameterSetName = 'Restore')][ValidatePattern('^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$')][string]$ExpectedStartUtc
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# --- Pinned constants (hard-coded adapter GUID & paths, zero PII) -------------
$MinCFreeBytes = [int64]20 * 1024 * 1024 * 1024; $MaxScriptBytes = [int64]262144; $MaxBackupBytes = [int64]16384
$DataRoot = 'D:\ArxcovoData'
$QualifyRoot = "$DataRoot\g3"
$StageRoot = "$QualifyRoot\$Attempt"
$ScriptPinnedPath = "$StageRoot\dns-window.ps1"
$RuntimeRel = "ArxcovoG3Dns-$Attempt"
$RuntimeRoot = "D:\$RuntimeRel"
$RuntimeTmpDir = "$RuntimeRoot\tmp"
$RuntimeScriptPath = "$RuntimeRoot\dns-window.ps1"
$RunLockPath = "$RuntimeRoot\dns-window.lock"
$BackupPath = "$RuntimeRoot\dns-window-backup.json"
$SettledPath = "$RuntimeRoot\dns-window-settled.json"
$TaskName = "ArxcovoG3Dns-$Attempt"
$ExpectedAdapterName = 'Ethernet'
$PinnedAdapterGuid = $Adapter.ToString('B')
$MutationRightsMask = 0x520D0156; $RootRenameRightsMask = 0x120C0040
$systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$adminsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$trustedInstallerSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$adminSystemSids = @($adminsSid, $systemSid)
$systemBinTrustedSids = @($adminsSid, $systemSid, $trustedInstallerSid)

# --- Pure / testable helper functions -----------------------------------------
function Test-ValidIpv4Address([string]$Address, [switch]$RejectWitnessUnsafe) {
    if ([string]::IsNullOrWhiteSpace($Address)) { return $false }
    $parsed = $null
    if (-not [Net.IPAddress]::TryParse($Address, [ref]$parsed)) { return $false }
    if ($parsed.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $parsed.ToString() -cne $Address) { return $false }
    $b = $parsed.GetAddressBytes()
    if (($b[0] -bor $b[1] -bor $b[2] -bor $b[3]) -eq 0) { return $false }
    if ($RejectWitnessUnsafe -and ($b[0] -eq 127 -or ($b[0] -band 0xF0) -eq 0xE0 -or
        ($b[0] -eq 255 -and $b[1] -eq 255 -and $b[2] -eq 255 -and $b[3] -eq 255) -or
        ($b[0] -eq 10 -and $b[1] -eq 0 -and $b[2] -eq 2))) { return $false }
    return $true
}

function Parse-RegistryIpv4ServerList([AllowNull()][string]$RawNameServer) {
    if ([string]::IsNullOrWhiteSpace($RawNameServer)) { return [string[]]@() }
    $parts = [string[]]@($RawNameServer -split '[,\s]+' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    foreach ($p in $parts) { if (-not (Test-ValidIpv4Address -Address $p)) { throw 'Invalid IPv4 in Tcpip registry DNS value (code=ERR_REG_DNS_PARSE).' } }
    return $parts
}

function Test-StringArrayEqual([AllowEmptyCollection()][string[]]$Left, [AllowEmptyCollection()][string[]]$Right) {
    $a = @($Left); $b = @($Right)
    if ($a.Count -ne $b.Count) { return $false }
    for ($i = 0; $i -lt $a.Count; $i++) { if ($a[$i] -cne $b[$i]) { return $false } }
    return $true
}

function Get-OrdinaryItem([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Refusing reparse point: $Path (code=ERR_REPARSE_POINT)." }
    return $item
}

function Assert-PrivateSdNoUntrustedMutation([byte[]]$SdBytes, [string]$Label, [Security.Principal.SecurityIdentifier[]]$AllowedOwners, [Security.Principal.SecurityIdentifier[]]$AllowedTrustees) {
    $raw = [Security.AccessControl.RawSecurityDescriptor]::new($SdBytes, 0)
    if ($raw.Owner -notin $AllowedOwners) { throw "Unexpected owner on protected path: $Label (code=ERR_UNTRUSTED_OWNER)." }
    if (-not ($raw.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)) { throw "DACL inheritance must be disabled on protected path: $Label (code=ERR_DACL_NOT_PROTECTED)." }
    if ($null -eq $raw.DiscretionaryAcl -or $raw.DiscretionaryAcl.Count -eq 0) { throw "DACL missing or empty on protected path: $Label (code=ERR_DACL_EMPTY)." }
    foreach ($ace in $raw.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.KnownAce]) { throw "Unexpected ACE kind on protected path: $Label (code=ERR_ACE_KIND)." }
        if ($ace.AceType -eq [Security.AccessControl.AceType]::AccessAllowed) {
            if ($ace.SecurityIdentifier -notin $AllowedTrustees) { throw "Disallowed trustee on protected path: $Label (code=ERR_UNTRUSTED_ACE)." }
        } elseif ($ace.AceType -ne [Security.AccessControl.AceType]::AccessDenied) { throw "Unexpected ACE type on protected path: $Label (code=ERR_ACE_TYPE)." }
    }
}

function Assert-SystemProtectedSdNoUntrustedMutation([byte[]]$SdBytes, [string]$Label, [Security.Principal.SecurityIdentifier[]]$AllowedOwners, [Security.Principal.SecurityIdentifier[]]$AllowedMutators) {
    $raw = [Security.AccessControl.RawSecurityDescriptor]::new($SdBytes, 0)
    if ($raw.Owner -notin $AllowedOwners) { throw "Untrusted owner on system path: $Label (code=ERR_SYS_OWNER)." }
    if ($null -eq $raw.DiscretionaryAcl -or $raw.DiscretionaryAcl.Count -eq 0) { throw "Missing DACL on system path: $Label (code=ERR_SYS_NULL_DACL)." }
    foreach ($ace in $raw.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.KnownAce]) { throw "Unexpected ACE kind on system path: $Label (code=ERR_SYS_ACE_KIND)." }
        if ($ace.AceType -eq [Security.AccessControl.AceType]::AccessAllowed) {
            $inhOnly = ($ace.AceFlags -band [Security.AccessControl.AceFlags]::InheritOnly) -ne 0
            if (-not $inhOnly -and $ace.SecurityIdentifier -notin $AllowedMutators -and ($ace.AccessMask -band $MutationRightsMask) -ne 0) {
                throw "Non-admin trustee holds mutation rights on system path: $Label (code=ERR_SYS_UNTRUSTED_MUTATION)."
            }
        } elseif ($ace.AceType -ne [Security.AccessControl.AceType]::AccessDenied) { throw "Unexpected ACE type on system path: $Label (code=ERR_SYS_ACE_TYPE)." }
    }
}

function Assert-RootSdNoUntrustedRename([byte[]]$SdBytes, [string]$Label, [Security.Principal.SecurityIdentifier[]]$AllowedTrustees) {
    $raw = [Security.AccessControl.RawSecurityDescriptor]::new($SdBytes, 0)
    if ($raw.Owner -notin $AllowedTrustees) { throw "Untrusted owner on volume root: $Label (code=ERR_ROOT_OWNER)." }
    if ($null -eq $raw.DiscretionaryAcl) { throw "Volume root has a NULL DACL: $Label (code=ERR_ROOT_NULL_DACL)." }
    foreach ($ace in $raw.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.KnownAce]) { throw "Unexpected ACE kind on volume root: $Label (code=ERR_ROOT_ACE_KIND)." }
        if ($ace.AceType -eq [Security.AccessControl.AceType]::AccessAllowed) {
            $inhOnly = ($ace.AceFlags -band [Security.AccessControl.AceFlags]::InheritOnly) -ne 0
            if (-not $inhOnly -and $ace.SecurityIdentifier -notin $AllowedTrustees -and ($ace.AccessMask -band $RootRenameRightsMask) -ne 0) {
                throw "Untrusted trustee can rename/delete children of volume root: $Label (code=ERR_ROOT_UNTRUSTED_ACE)."
            }
        } elseif ($ace.AceType -ne [Security.AccessControl.AceType]::AccessDenied) { throw "Unexpected ACE type on volume root: $Label (code=ERR_ROOT_ACE_TYPE)." }
    }
}

function New-PrivateAcl([Security.Principal.SecurityIdentifier]$OwnerSid, [Security.Principal.SecurityIdentifier[]]$TrusteeSids, [switch]$Directory) {
    $acl = if ($Directory) { [Security.AccessControl.DirectorySecurity]::new() } else { [Security.AccessControl.FileSecurity]::new() }
    $acl.SetOwner($OwnerSid); $acl.SetAccessRuleProtection($true, $false)
    $inh = if ($Directory) { [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit } else { [Security.AccessControl.InheritanceFlags]::None }
    foreach ($sid in ($TrusteeSids | Select-Object -Unique)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, [Security.AccessControl.FileSystemRights]::FullControl, $inh, [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow))
    }
    return $acl
}

function New-PinnedLauncherScript([string]$TargetScriptPath, [string]$ExpectedSha256, [string]$InvokeArgs) {
    if ($TargetScriptPath -notin @($ScriptPinnedPath, $RuntimeScriptPath)) { throw 'Launcher target path not pinned (code=ERR_LAUNCHER_PATH).' }
    $shaLower = $ExpectedSha256.ToLowerInvariant()
    return "& { `$ErrorActionPreference='Stop'; `$p='$TargetScriptPath'; `$h='$shaLower'; if (([IO.File]::GetAttributes(`$p) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'ERR_LAUNCHER_REPARSE' }; `$fs=[IO.FileStream]::new(`$p,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read); try { if (`$fs.Length -le 0 -or `$fs.Length -gt 262144) { throw 'ERR_LAUNCHER_SIZE' }; `$b=[byte[]]::new(`$fs.Length); `$fs.ReadExactly(`$b); if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData(`$b)).ToLowerInvariant() -cne `$h) { throw 'ERR_LAUNCHER_HASH_MISMATCH' }; & ([scriptblock]::Create([Text.UTF8Encoding]::new(`$false,`$true).GetString(`$b))) $InvokeArgs } finally { `$fs.Dispose() } }"
}

function Find-WatchdogScheduledTask([scriptblock]$QueryTask) {
    try {
        $found = @(& $QueryTask | Where-Object { $null -ne $_ })
    } catch {
        # Absence is confirmed ONLY by the exact task-name no-match result of Get-ScheduledTask -TaskName;
        # any other id or category (including other ObjectNotFound / CmdletizationQuery_NotFound_* variants) fails closed.
        $fqid = [string]$_.FullyQualifiedErrorId
        $isNotFoundCat = ($null -ne $_.CategoryInfo -and $_.CategoryInfo.Category -eq [Management.Automation.ErrorCategory]::ObjectNotFound)
        if ($isNotFoundCat -and $fqid -ceq 'CmdletizationQuery_NotFound_TaskName,Get-ScheduledTask') { return $null }
        throw ("Task Scheduler lookup failed: {0} (code=ERR_TASK_LOOKUP_FAILED)." -f $_.Exception.Message)
    }
    # The real cmdlet throws the exact not-found error when the task is missing; a silent zero-row result is not proof of absence.
    if ($found.Count -eq 0) { throw 'Task Scheduler lookup failed: empty result without the TaskName not-found error (code=ERR_TASK_LOOKUP_FAILED).' }
    if ($found.Count -gt 1) { throw 'Task Scheduler lookup failed: multiple scheduled tasks matched watchdog name (code=ERR_TASK_AMBIGUOUS) (code=ERR_TASK_LOOKUP_FAILED).' }
    return $found[0]
}

function Get-WatchdogTaskSpec([string]$PwshExePath, [string]$ExpectedSha256, [string]$TaskReceiptId, [string]$WitnessIp, [string]$StartBoundaryUtc) {
    $shaLower = $ExpectedSha256.ToLowerInvariant()
    $invokeArgs = "-Restore -FromWatchdog -ExpectedScriptSha256 $shaLower -ReceiptId $TaskReceiptId -ExpectedStartUtc $StartBoundaryUtc"
    $invokeArgs += " -Attempt $Attempt -Adapter $Adapter -WitnessIpv4 $WitnessIp"
    $launcher = New-PinnedLauncherScript -TargetScriptPath $RuntimeScriptPath -ExpectedSha256 $shaLower -InvokeArgs $invokeArgs
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($launcher))
    return [ordered]@{
        Execute          = $PwshExePath
        Arguments        = "-NoProfile -NonInteractive -EncodedCommand $encoded"
        Description      = "$TaskName receipt_id=$TaskReceiptId start=$StartBoundaryUtc sha256=$shaLower"
        StartBoundaryUtc = $StartBoundaryUtc
        Launcher         = $launcher
    }
}

function Get-OptionalTaskProp($Obj, [string]$Name) {
    if ($null -eq $Obj -or $null -eq $Obj.PSObject.Properties[$Name]) { return $null }
    return $Obj.$Name
}

function Test-WatchdogTaskMatches($TaskObj, [hashtable]$ExpectedSpec) {
    if ($null -eq $TaskObj) { return $false }
    if ([string]$TaskObj.TaskName -cne $TaskName -or [string]$TaskObj.TaskPath -cne '\') { return $false }
    if ([string]$TaskObj.Description -cne $ExpectedSpec.Description) { return $false }
    if ($null -ne $TaskObj.PSObject.Properties['State'] -and -not [string]::IsNullOrEmpty([string]$TaskObj.State)) {
        if (([string]$TaskObj.State) -in @('Disabled', '1')) { return $false }
    }
    if ($null -eq $TaskObj.Settings -or ($TaskObj.Settings.Enabled -ne $true) -or ($TaskObj.Settings.StartWhenAvailable -ne $true) -or
        ([string]$TaskObj.Settings.ExecutionTimeLimit -cne 'PT5M') -or ([int]$TaskObj.Settings.RestartCount -ne 3) -or
        ([string]$TaskObj.Settings.RestartInterval -cne 'PT1M')) { return $false }
    # Power and idle run conditions must never block or stop recovery (fail closed on missing fields).
    $set = $TaskObj.Settings
    if ((Get-OptionalTaskProp $set 'DisallowStartIfOnBatteries') -ne $false -or (Get-OptionalTaskProp $set 'StopIfGoingOnBatteries') -ne $false -or
        (Get-OptionalTaskProp $set 'RunOnlyIfIdle') -ne $false -or (Get-OptionalTaskProp $set 'RunOnlyIfNetworkAvailable') -ne $false) { return $false }
    $idle = Get-OptionalTaskProp $set 'IdleSettings'
    if ($null -eq $idle -or (Get-OptionalTaskProp $idle 'StopOnIdleEnd') -ne $false) { return $false }
    $actions = @($TaskObj.Actions)
    if ($actions.Count -ne 1) { return $false }
    $act = $actions[0]
    if ($null -ne $act.PSObject.Properties['CimClass'] -and $null -ne $act.CimClass -and [string]$act.CimClass.CimClassName -cne 'MSFT_TaskExecAction') { return $false }
    if ([string]::IsNullOrEmpty([string]$act.Execute) -or -not ([string]$act.Execute).Equals($ExpectedSpec.Execute, [StringComparison]::OrdinalIgnoreCase)) { return $false }
    if ([string]$act.Arguments -cne $ExpectedSpec.Arguments) { return $false }
    $wd = if ($null -ne $act.PSObject.Properties['WorkingDirectory']) { [string]$act.WorkingDirectory } else { '' }
    if (-not [string]::IsNullOrEmpty($wd)) { return $false }
    if ($null -eq $TaskObj.Principal) { return $false }
    if (([string]$TaskObj.Principal.UserId) -notin @('SYSTEM', 'NT AUTHORITY\SYSTEM', 'S-1-5-18')) { return $false }
    if (([string]$TaskObj.Principal.LogonType) -notin @('ServiceAccount', '5')) { return $false }
    if (([string]$TaskObj.Principal.RunLevel) -notin @('Highest', '1')) { return $false }

    $triggers = @($TaskObj.Triggers)
    if ($triggers.Count -ne 2) { return $false }
    $expectedDt = [DateTimeOffset]::Parse($ExpectedSpec.StartBoundaryUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind).UtcDateTime
    $timeCount = 0; $bootCount = 0
    foreach ($tr in $triggers) {
        if ($tr.Enabled -ne $true) { return $false }
        $cls = if ($null -ne $tr.PSObject.Properties['CimClass'] -and $null -ne $tr.CimClass) { [string]$tr.CimClass.CimClassName } elseif ($null -ne $tr.PSObject.Properties['TriggerKind']) { [string]$tr.TriggerKind } else { '' }
        if ($cls -ceq 'MSFT_TaskBootTrigger') {
            $bStart = if ($null -ne $tr.PSObject.Properties['StartBoundary']) { [string]$tr.StartBoundary } else { '' }
            $bEnd = if ($null -ne $tr.PSObject.Properties['EndBoundary']) { [string]$tr.EndBoundary } else { '' }
            $bDelay = if ($null -ne $tr.PSObject.Properties['Delay']) { [string]$tr.Delay } else { '' }
            if (-not [string]::IsNullOrEmpty($bStart) -or -not [string]::IsNullOrEmpty($bEnd) -or -not [string]::IsNullOrEmpty($bDelay)) { return $false }
            $bRep = Get-OptionalTaskProp $tr 'Repetition'
            if ($null -ne $bRep -and (-not [string]::IsNullOrEmpty([string](Get-OptionalTaskProp $bRep 'Interval')) -or
                -not [string]::IsNullOrEmpty([string](Get-OptionalTaskProp $bRep 'Duration')) -or (Get-OptionalTaskProp $bRep 'StopAtDurationEnd') -eq $true)) { return $false }
            $bootCount++
        } elseif ($cls -ceq 'MSFT_TaskTimeTrigger') {
            $sb = [string]$tr.StartBoundary
            # Explicit zone required: a floating local boundary follows host time-zone/DST settings.
            if ($sb -cnotmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$') { return $false }
            $parsedSb = [DateTimeOffset]::MinValue
            if (-not [DateTimeOffset]::TryParse($sb, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsedSb)) { return $false }
            if ($parsedSb.UtcDateTime -ne $expectedDt) { return $false }
            $tEnd = if ($null -ne $tr.PSObject.Properties['EndBoundary']) { [string]$tr.EndBoundary } else { '' }
            $tRand = if ($null -ne $tr.PSObject.Properties['RandomDelay']) { [string]$tr.RandomDelay } else { '' }
            if (-not [string]::IsNullOrEmpty($tEnd) -or -not [string]::IsNullOrEmpty($tRand)) { return $false }
            if ($null -eq $tr.Repetition -or ([string]$tr.Repetition.Interval -cne 'PT5M') -or -not [string]::IsNullOrEmpty([string]$tr.Repetition.Duration)) { return $false }
            $timeCount++
        } else {
            return $false
        }
    }
    return ($timeCount -eq 1 -and $bootCount -eq 1)
}

function Assert-HeldOrdinaryHandle($Handle, [bool]$ExpectDir, [string]$ExpectedGuidPath, [string]$Label, [Security.Principal.SecurityIdentifier[]]$AllowedOwners, [Security.Principal.SecurityIdentifier[]]$AllowedTrustees, [string]$ErrCode) {
    $f = [ArxG3DnsWindowNative]::QueryHandleFacts($Handle)
    if (($f.IsDirectory -ne $ExpectDir) -or (($f.FileAttributes -band 0x00000400u) -ne 0u)) { throw "Held handle type/reparse verification failed: $Label (code=$ErrCode)." }
    if (-not $ExpectDir -and $f.NumberOfLinks -ne 1u) { throw "Held file must not have multiple hard links: $Label (code=$ErrCode)." }
    if (-not [string]::IsNullOrEmpty($ExpectedGuidPath) -and -not $f.FinalGuidPath.Equals($ExpectedGuidPath, [StringComparison]::OrdinalIgnoreCase)) { throw "Held handle GUID path mismatch: $Label (code=$ErrCode)." }
    Assert-PrivateSdNoUntrustedMutation -SdBytes ([ArxG3DnsWindowNative]::GetHandleSecurityDescriptor($Handle)) -Label $Label -AllowedOwners $AllowedOwners -AllowedTrustees $AllowedTrustees
    return $f
}

function Assert-TrustedPwshChain([string]$PwshPath, [Collections.Generic.List[IDisposable]]$HoldList) {
    $full = if ([string]::IsNullOrWhiteSpace($PwshPath)) { '' } else { [IO.Path]::GetFullPath($PwshPath) }
    if (-not $full.StartsWith('C:\Program Files\PowerShell\', [StringComparison]::OrdinalIgnoreCase) -or -not $full.EndsWith('\pwsh.exe', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'pwsh.exe path outside C:\Program Files\PowerShell\ (code=ERR_PWSH_PATH).'
    }
    $cGuard = [ArxG3DnsWindowNative]::OpenHeldDirGuard('C:\'); $HoldList.Add($cGuard)
    $cFacts = [ArxG3DnsWindowNative]::QueryHandleFacts($cGuard)
    if (-not $cFacts.IsDirectory -or (($cFacts.FileAttributes -band 0x00000400u) -ne 0u)) { throw 'C:\ must be an ordinary directory (code=ERR_PWSH_ROOT).' }
    Assert-RootSdNoUntrustedRename -SdBytes ([ArxG3DnsWindowNative]::GetHandleSecurityDescriptor($cGuard)) -Label 'C:\' -AllowedTrustees $systemBinTrustedSids
    $cGuid = $cFacts.FinalGuidPath.TrimEnd('\') + '\'
    $relParts = $full.Substring(3).Split('\')
    $curPath = 'C:\'; $curRel = ''
    for ($i = 0; $i -lt $relParts.Count; $i++) {
        $isLast = ($i -eq $relParts.Count - 1)
        $curPath = Join-Path $curPath $relParts[$i]
        $curRel = if ([string]::IsNullOrEmpty($curRel)) { $relParts[$i] } else { "$curRel\$($relParts[$i])" }
        $h = if ($isLast) { [ArxG3DnsWindowNative]::OpenHeldReadFile($curPath) } else { [ArxG3DnsWindowNative]::OpenHeldDirGuard($curPath) }
        $HoldList.Add($h)
        $f = [ArxG3DnsWindowNative]::QueryHandleFacts($h)
        if (($f.IsDirectory -ne (-not $isLast)) -or (($f.FileAttributes -band 0x00000400u) -ne 0u) -or (-not $f.IsDirectory -and $f.NumberOfLinks -ne 1u) -or
            -not $f.FinalGuidPath.Equals(($cGuid + $curRel), [StringComparison]::OrdinalIgnoreCase)) {
            throw "Trusted pwsh.exe ancestor chain verification failed at $curPath (code=ERR_PWSH_CHAIN)."
        }
        Assert-SystemProtectedSdNoUntrustedMutation -SdBytes ([ArxG3DnsWindowNative]::GetHandleSecurityDescriptor($h)) -Label $curPath -AllowedOwners $systemBinTrustedSids -AllowedMutators $systemBinTrustedSids
    }
    return $full
}

function Acquire-ExclusiveRunLock([string]$LockPath, [string]$ExpectedGuidPath, [Security.Principal.SecurityIdentifier]$OwnerSid, [Security.Principal.SecurityIdentifier[]]$AllowedOwners, [Security.Principal.SecurityIdentifier[]]$AllowedTrustees, [scriptblock]$SleepMs = { param($ms) Start-Sleep -Milliseconds $ms }, [int]$MaxAttempts = 30) {
    $lockRights = [Security.AccessControl.FileSystemRights]::Read -bor [Security.AccessControl.FileSystemRights]::Write
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        $handleObj = $null; $rawHandle = $null
        try {
            if ([ArxG3DnsWindowNative]::IsConfirmedAbsentLeaf($LockPath)) {
                $handleObj = [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($LockPath), [IO.FileMode]::CreateNew, $lockRights, [IO.FileShare]::None, 4096, [IO.FileOptions]::None, (New-PrivateAcl -OwnerSid $OwnerSid -TrusteeSids $AllowedTrustees))
                $rawHandle = $handleObj.SafeFileHandle
            } else {
                $handleObj = [ArxG3DnsWindowNative]::OpenExistingExclusiveNoFollow($LockPath)
                $rawHandle = $handleObj
            }
            $null = Assert-HeldOrdinaryHandle -Handle $rawHandle -ExpectDir $false -ExpectedGuidPath $ExpectedGuidPath -Label $LockPath -AllowedOwners $AllowedOwners -AllowedTrustees $AllowedTrustees -ErrCode 'ERR_LOCK_CUSTODY'
            return $handleObj
        } catch {
            if ($null -ne $handleObj) { $handleObj.Dispose() }
            $ex = $_.Exception; $winErr = -1
            while ($null -ne $ex) {
                if ($ex -is [ComponentModel.Win32Exception]) { $winErr = $ex.NativeErrorCode; break }
                if ($ex -is [IO.IOException]) { $winErr = ($ex.HResult -band 0xFFFF) }
                $ex = $ex.InnerException
            }
            if (($winErr -in @(32, 33, 80, 183)) -and $attempt -lt $MaxAttempts) { & $SleepMs 500; continue }
            throw
        }
    }
    throw 'Exclusive run lock timed out under contention (code=ERR_LOCK_TIMEOUT).'
}

function Remove-VerifiedFileByIdentity([string]$Path, [string]$ExpectedGuidPath, [hashtable]$ExpectedIdentity, [Security.Principal.SecurityIdentifier[]]$AllowedOwners, [Security.Principal.SecurityIdentifier[]]$AllowedTrustees) {
    $h = [ArxG3DnsWindowNative]::OpenExistingExclusiveNoFollow($Path)
    try {
        $f = Assert-HeldOrdinaryHandle -Handle $h -ExpectDir $false -ExpectedGuidPath $ExpectedGuidPath -Label $Path -AllowedOwners $AllowedOwners -AllowedTrustees $AllowedTrustees -ErrCode 'ERR_DELETE_CUSTODY'
        if ($f.VolumeSerial -ne [uint32]$ExpectedIdentity.VolumeSerial -or $f.FileIndexHigh -ne [uint32]$ExpectedIdentity.FileIndexHigh -or $f.FileIndexLow -ne [uint32]$ExpectedIdentity.FileIndexLow) {
            throw 'File identity mismatch during verified deletion (code=ERR_DELETE_IDENTITY_MISMATCH).'
        }
        [ArxG3DnsWindowNative]::MarkHandleDeleteOnClose($h)
    } finally { $h.Dispose() }
    if (-not [ArxG3DnsWindowNative]::IsConfirmedAbsentLeaf($Path)) { throw 'File still present after verified handle deletion (code=ERR_DELETE_RESIDUE).' }
}

function ConvertFrom-ValidatedBackupJson([string]$JsonText, [string]$ExpectedWitnessIpv4) {
    try { $doc = $JsonText | ConvertFrom-Json -AsHashtable -ErrorAction Stop } catch { throw 'Backup receipt is not valid JSON (code=ERR_BACKUP_JSON).' }
    if ($doc -isnot [hashtable]) { throw 'Backup receipt root must be a JSON object (code=ERR_BACKUP_SCHEMA).' }
    foreach ($k in @('schema_version','receipt_id','created_utc','expires_utc','watchdog_start_boundary_utc','timeout_minutes','adapter_name','adapter_guid','interface_index','witness_ipv4','was_dhcp','baseline_had_dns','previous_static_ipv4_servers','previous_dns_client_ipv4_servers','previous_dhcp_name_server','previous_get_network_params_ipv4','task_name','script_sha256')) {
        if (-not $doc.ContainsKey($k)) { throw "Backup receipt missing '$k' (code=ERR_BACKUP_SCHEMA)." }
    }
    if ([int]$doc['schema_version'] -ne 2 -or $doc['was_dhcp'] -isnot [bool] -or $doc['baseline_had_dns'] -isnot [bool] -or
        [int]$doc['interface_index'] -le 0 -or [int]$doc['timeout_minutes'] -lt 10 -or [int]$doc['timeout_minutes'] -gt 180) { throw 'Backup receipt metadata invalid (code=ERR_BACKUP_SCHEMA).' }
    if (([string]$doc['receipt_id']) -notmatch '^[0-9a-fA-F]{32}$') { throw 'Backup receipt receipt_id invalid (code=ERR_BACKUP_SCHEMA).' }
    $rawStart = $doc['watchdog_start_boundary_utc']
    $normStart = if ($rawStart -is [DateTime]) {
        if ($rawStart.Kind -eq [DateTimeKind]::Unspecified) { throw 'Backup receipt watchdog_start_boundary_utc missing timezone (code=ERR_BACKUP_SCHEMA).' }
        $rawStart.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    } elseif ($rawStart -is [DateTimeOffset]) {
        $rawStart.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ')
    } else { [string]$rawStart }
    if ($normStart -notmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$') { throw 'Backup receipt watchdog_start_boundary_utc invalid (code=ERR_BACKUP_SCHEMA).' }
    $doc['watchdog_start_boundary_utc'] = $normStart
    if ([string]$doc['adapter_name'] -cne $ExpectedAdapterName) { throw 'Backup receipt adapter_name mismatch (code=ERR_BACKUP_ADAPTER).' }
    if (-not ([string]$doc['adapter_guid']).Equals($PinnedAdapterGuid, [StringComparison]::OrdinalIgnoreCase)) { throw 'Backup receipt adapter_guid mismatch (code=ERR_BACKUP_GUID_MISMATCH).' }
    if ([string]$doc['witness_ipv4'] -cne $ExpectedWitnessIpv4 -or -not (Test-ValidIpv4Address -Address ([string]$doc['witness_ipv4']) -RejectWitnessUnsafe)) { throw 'Backup receipt witness_ipv4 invalid (code=ERR_BACKUP_WITNESS).' }
    if ([string]$doc['task_name'] -cne $TaskName -or ([string]$doc['script_sha256']) -notmatch '^[0-9a-fA-F]{64}$') { throw 'Backup receipt task/hash invalid (code=ERR_BACKUP_TASK).' }
    if ($null -eq $doc['previous_static_ipv4_servers'] -or $doc['previous_static_ipv4_servers'] -isnot [Collections.IList] -or
        $null -eq $doc['previous_dns_client_ipv4_servers'] -or $doc['previous_dns_client_ipv4_servers'] -isnot [Collections.IList] -or
        $null -eq $doc['previous_get_network_params_ipv4'] -or $doc['previous_get_network_params_ipv4'] -isnot [Collections.IList]) {
        throw 'Backup receipt server list field invalid (code=ERR_BACKUP_SCHEMA).'
    }
    $staticList = [string[]]@($doc['previous_static_ipv4_servers'] | ForEach-Object { [string]$_ })
    if ([bool]$doc['was_dhcp']) {
        if ($staticList.Count -ne 0) { throw 'Backup receipt with was_dhcp=true must not list static servers (code=ERR_BACKUP_SCHEMA).' }
    } else {
        if ($staticList.Count -eq 0) { throw 'Backup receipt with was_dhcp=false must list static servers (code=ERR_BACKUP_SCHEMA).' }
        foreach ($ip in $staticList) { if (-not (Test-ValidIpv4Address -Address $ip) -or $ip -ceq $ExpectedWitnessIpv4) { throw 'Backup receipt contains invalid static IP (code=ERR_BACKUP_STATIC_IP).' } }
    }
    $doc['previous_static_ipv4_servers'] = $staticList
    return $doc
}

function Read-VerifiedBackupReceipt([string]$Path, [string]$ExpectedFinalGuidPath, [Security.Principal.SecurityIdentifier[]]$AllowedOwners, [Security.Principal.SecurityIdentifier[]]$AllowedTrustees, [string]$ExpectedWitnessIpv4) {
    $handle = [ArxG3DnsWindowNative]::OpenHeldReadFile($Path)
    try {
        $f = Assert-HeldOrdinaryHandle -Handle $handle -ExpectDir $false -ExpectedGuidPath $ExpectedFinalGuidPath -Label $Path -AllowedOwners $AllowedOwners -AllowedTrustees $AllowedTrustees -ErrCode 'ERR_BACKUP_CUSTODY'
        if ($f.EndOfFile -le 0L -or $f.EndOfFile -gt $MaxBackupBytes) { throw 'Backup receipt size out of bounds (code=ERR_BACKUP_SIZE).' }
        $bytes = [ArxG3DnsWindowNative]::ReadExactFromStart($handle, [int]$f.EndOfFile)
        $parsed = ConvertFrom-ValidatedBackupJson -JsonText ([Text.UTF8Encoding]::new($false, $true).GetString($bytes)) -ExpectedWitnessIpv4 $ExpectedWitnessIpv4
        return [ordered]@{ Handle = $handle; Data = $parsed; Bytes = $bytes; Identity = @{ VolumeSerial = $f.VolumeSerial; FileIndexHigh = $f.FileIndexHigh; FileIndexLow = $f.FileIndexLow } }
    } catch { $handle.Dispose(); throw }
}

function Write-VerifiedBackupReceipt([hashtable]$ReceiptObject, [string]$StageTmpDir, [string]$DestinationPath, [string]$ExpectedTmpDirGuidPrefix, [string]$ExpectedDestGuidPath, [Security.Principal.SecurityIdentifier]$FileOwnerSid, [Security.Principal.SecurityIdentifier[]]$AllowedOwners, [Security.Principal.SecurityIdentifier[]]$AllowedTrustees, [scriptblock]$OnPublished = $null, [scriptblock]$PostMoveReadHook = $null) {
    $json = ($ReceiptObject | ConvertTo-Json -Depth 6) -replace "`r`n", "`n"
    if (-not $json.EndsWith("`n")) { $json += "`n" }
    $bytes = [Text.UTF8Encoding]::new($false, $true).GetBytes($json)
    if ($bytes.Length -le 0 -or $bytes.Length -gt $MaxBackupBytes) { throw 'Serialized backup receipt size out of bounds (code=ERR_BACKUP_SIZE).' }
    $tmpName = '.dns-window-backup.' + [Guid]::NewGuid().ToString('N') + '.tmp'
    $tmpPath = Join-Path $StageTmpDir $tmpName
    $expectedTmpGuid = if ([string]::IsNullOrEmpty($ExpectedTmpDirGuidPrefix)) { '' } else { $ExpectedTmpDirGuidPrefix + '\' + $tmpName }
    $moved = $false; $stagedId = $null
    try {
        $stream = [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($tmpPath), [IO.FileMode]::CreateNew,
            ([Security.AccessControl.FileSystemRights]::Read -bor [Security.AccessControl.FileSystemRights]::Write), [IO.FileShare]::None, 4096, [IO.FileOptions]::None,
            (New-PrivateAcl -OwnerSid $FileOwnerSid -TrusteeSids $AllowedTrustees))
        try {
            $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true)
            $f = Assert-HeldOrdinaryHandle -Handle $stream.SafeFileHandle -ExpectDir $false -ExpectedGuidPath $expectedTmpGuid -Label $tmpPath -AllowedOwners $AllowedOwners -AllowedTrustees $AllowedTrustees -ErrCode 'ERR_BACKUP_STAGE_CUSTODY'
            if ($f.EndOfFile -ne [int64]$bytes.Length -or -not [Linq.Enumerable]::SequenceEqual($bytes, [ArxG3DnsWindowNative]::ReadExactFromStart($stream.SafeFileHandle, $bytes.Length))) {
                throw 'Staged backup receipt byte readback mismatch (code=ERR_BACKUP_STAGE_BYTES).'
            }
            $stagedId = @{ VolumeSerial = $f.VolumeSerial; FileIndexHigh = $f.FileIndexHigh; FileIndexLow = $f.FileIndexLow }
        } finally { $stream.Dispose() }
        [ArxG3DnsWindowNative]::AtomicMoveNoReplace($tmpPath, $DestinationPath)
        $moved = $true
        if ($null -ne $OnPublished) { & $OnPublished $stagedId }
        if ($null -ne $PostMoveReadHook) { & $PostMoveReadHook }
        $ver = Read-VerifiedBackupReceipt -Path $DestinationPath -ExpectedFinalGuidPath $ExpectedDestGuidPath -AllowedOwners $AllowedOwners -AllowedTrustees $AllowedTrustees -ExpectedWitnessIpv4 ([string]$ReceiptObject['witness_ipv4'])
        try {
            if (-not [Linq.Enumerable]::SequenceEqual($bytes, $ver.Bytes) -or $ver.Identity.VolumeSerial -ne $stagedId.VolumeSerial -or $ver.Identity.FileIndexHigh -ne $stagedId.FileIndexHigh -or $ver.Identity.FileIndexLow -ne $stagedId.FileIndexLow) {
                throw 'Published backup receipt byte or identity mismatch (code=ERR_BACKUP_PUBLISH_BYTES).'
            }
        } finally { $ver.Handle.Dispose() }
        return $stagedId
    } finally {
        if (-not $moved -and (Test-Path -LiteralPath $tmpPath)) { try { Remove-Item -LiteralPath $tmpPath -Force -ErrorAction Stop } catch { } }
    }
}

function Wait-DnsRestored([hashtable]$Ops, [string]$WitnessIpv4, [bool]$WasDhcp, [bool]$BaselineHadDns, [string[]]$SavedStatic) {
    $obsNet = @(); $obsDns = @()
    for ($i = 0; $i -lt 20; $i++) {
        $obsNet = @(& $Ops.GetNetworkParamsIpv4); $obsDns = @(& $Ops.GetTargetIpv4Dns)
        $reg = & $Ops.GetRegistryDnsState
        $ok = ($WitnessIpv4 -notin $obsNet) -and ($WitnessIpv4 -notin $obsDns)
        if ($WasDhcp) {
            $ok = $ok -and [string]::IsNullOrWhiteSpace($reg.NameServer)
            $liveDhcp = @(Parse-RegistryIpv4ServerList -RawNameServer $reg.DhcpNameServer)
            if ($liveDhcp.Count -gt 0) {
                $ok = $ok -and ($WitnessIpv4 -notin $liveDhcp) -and (Test-StringArrayEqual -Left $obsDns -Right $liveDhcp) -and (Test-StringArrayEqual -Left $obsNet -Right $liveDhcp)
            } elseif ($BaselineHadDns) {
                $ok = $false
            } else {
                $ok = $ok -and ($obsDns.Count -eq 0) -and ($obsNet.Count -eq 0)
            }
        } else {
            $ok = $ok -and (Test-StringArrayEqual -Left $obsNet -Right $SavedStatic) -and (Test-StringArrayEqual -Left $obsDns -Right $SavedStatic) `
                      -and (Test-StringArrayEqual -Left @(Parse-RegistryIpv4ServerList -RawNameServer $reg.NameServer) -Right $SavedStatic)
        }
        if ($ok) { return [ordered]@{ Verified = $true; Net = $obsNet; Dns = $obsDns } }
        & $Ops.SleepMs 250
    }
    return [ordered]@{ Verified = $false; Net = $obsNet; Dns = $obsDns }
}

function Invoke-DnsWindowEnter([hashtable]$Ctx, [hashtable]$Ops) {
    if (-not (& $Ops.IsBackupAbsent)) { throw 'Backup receipt already exists; run -Restore before calling -Enter again (code=ERR_BACKUP_EXISTS).' }
    if (& $Ops.TestAnyTaskExists) { throw 'The G3 watchdog task already exists; refusing to overwrite (code=ERR_TASK_EXISTS).' }
    $adapter = & $Ops.GetTargetAdapter $true
    $ifIndex = [uint32]$adapter.InterfaceIndex
    if ($Ctx.WitnessIpv4 -notin @(& $Ops.GetAdapterIpv4Addresses $ifIndex)) { throw "Witness IPv4 $($Ctx.WitnessIpv4) is not assigned to Ethernet (code=ERR_WITNESS_IP_NOT_ASSIGNED)." }
    if (@(& $Ops.GetOtherAdaptersIpv4Dns $ifIndex).Count -gt 0) { throw 'Another adapter has non-empty IPv4 DNS configured; refusing (code=ERR_OTHER_ADAPTER_DNS).' }
    $currentDnsClient = @(& $Ops.GetTargetIpv4Dns)
    $regState = & $Ops.GetRegistryDnsState
    $staticServers = @(Parse-RegistryIpv4ServerList -RawNameServer $regState.NameServer)
    $dhcpServers = @(Parse-RegistryIpv4ServerList -RawNameServer $regState.DhcpNameServer)
    $wasDhcp = ($staticServers.Count -eq 0)
    $currentNetParams = @(& $Ops.GetNetworkParamsIpv4)
    $baselineHadDns = ($currentDnsClient.Count -gt 0) -or ($currentNetParams.Count -gt 0) -or ($dhcpServers.Count -gt 0)
    if (($Ctx.WitnessIpv4 -in $currentNetParams) -or ($Ctx.WitnessIpv4 -in $currentDnsClient) -or
        ($Ctx.WitnessIpv4 -in $staticServers) -or ($Ctx.WitnessIpv4 -in $dhcpServers)) {
        throw 'Baseline IPv4 DNS already includes WitnessIpv4; refusing to save baseline containing witness (code=ERR_ALREADY_IN_WINDOW).'
    }

    $receiptId = [Guid]::NewGuid().ToString('N')
    $nowUtc = [DateTimeOffset]::UtcNow
    $expRaw = $nowUtc.AddMinutes($Ctx.TimeoutMinutes)
    $triggerAtUtc = [DateTime]::new($expRaw.Year, $expRaw.Month, $expRaw.Day, $expRaw.Hour, $expRaw.Minute, $expRaw.Second, [DateTimeKind]::Utc)
    $startBoundaryUtc = $triggerAtUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $receipt = [ordered]@{
        schema_version = 2; receipt_id = $receiptId; created_utc = $nowUtc.ToString('o'); expires_utc = $startBoundaryUtc
        watchdog_start_boundary_utc = $startBoundaryUtc; timeout_minutes = [int]$Ctx.TimeoutMinutes
        adapter_name = $ExpectedAdapterName; adapter_guid = $PinnedAdapterGuid; interface_index = [int]$ifIndex
        witness_ipv4 = [string]$Ctx.WitnessIpv4; was_dhcp = [bool]$wasDhcp; baseline_had_dns = [bool]$baselineHadDns
        previous_static_ipv4_servers = @($staticServers); previous_dns_client_ipv4_servers = @($currentDnsClient)
        previous_dhcp_name_server = [string]$regState.DhcpNameServer; previous_get_network_params_ipv4 = @($currentNetParams)
        task_name = $TaskName; script_sha256 = [string]$Ctx.VerifiedScriptSha256
    }

    $pubState = @{ Published = $false; Identity = $null }
    $taskAttempted = $false; $dnsAttempted = $false
    try {
        $null = & $Ops.WriteBackup $receipt ({ param($id) $pubState.Published = $true; $pubState.Identity = $id }.GetNewClosure())
        $taskAttempted = $true
        & $Ops.RegisterWatchdogTask $triggerAtUtc $startBoundaryUtc $Ctx.VerifiedScriptSha256 $receiptId $Ctx.WitnessIpv4
        if (-not (& $Ops.VerifyWatchdogTask $receiptId $Ctx.VerifiedScriptSha256 $Ctx.WitnessIpv4 $startBoundaryUtc)) {
            throw 'Auto-restore scheduled task verification failed after registration (code=ERR_TASK_VERIFY).'
        }
        $dnsAttempted = $true
        & $Ops.SetTargetIpv4Dns @($Ctx.WitnessIpv4) $true
        $converged = $false; $observed = @()
        for ($i = 0; $i -lt 15; $i++) {
            $observed = @(& $Ops.GetNetworkParamsIpv4)
            if (Test-StringArrayEqual -Left $observed -Right @($Ctx.WitnessIpv4)) { $converged = $true; break }
            & $Ops.SleepMs 200
        }
        if (-not $converged) { throw 'ERR_POSTCHECK_MISMATCH' }
        return [ordered]@{ Action = 'Enter'; ReceiptId = $receiptId; AdapterGuid = $PinnedAdapterGuid; InterfaceIndex = [int]$ifIndex; WitnessIpv4 = [string]$Ctx.WitnessIpv4; WasDhcp = [bool]$wasDhcp; ExpiresUtc = $startBoundaryUtc; GetNetworkParamsIpv4 = @($observed) }
    } catch {
        $origErr = $_.Exception.Message
        if ($dnsAttempted) {
            $rbOk = $true
            try {
                if ($wasDhcp) { & $Ops.ResetTargetIpv4Dns } else { & $Ops.SetTargetIpv4Dns @($staticServers) $false }
                if (-not (Wait-DnsRestored -Ops $Ops -WitnessIpv4 $Ctx.WitnessIpv4 -WasDhcp $wasDhcp -BaselineHadDns $baselineHadDns -SavedStatic @($staticServers)).Verified) { $rbOk = $false }
            } catch { $rbOk = $false }
            if (-not $rbOk) {
                throw "Enter failed AND automatic rollback could not be verified; watchdog task and backup receipt preserved for recovery. Cause: $origErr (code=ERR_ROLLBACK_INCOMPLETE)"
            }
            if ($taskAttempted) { try { & $Ops.UnregisterMatchingTask $receiptId $Ctx.VerifiedScriptSha256 $Ctx.WitnessIpv4 $startBoundaryUtc } catch { $rbOk = $false } }
            if ($rbOk -and $pubState.Published) {
                try { & $Ops.RemoveBackupByIdentity $pubState.Identity; if (-not (& $Ops.IsBackupAbsent)) { $rbOk = $false } } catch { $rbOk = $false }
            }
            if ($rbOk) { throw "Enter failed and rolled back cleanly: $origErr" }
            throw "Enter failed; DNS rolled back but recovery artifact cleanup was incomplete; inspect before retrying. Cause: $origErr (code=ERR_ROLLBACK_INCOMPLETE)"
        }
        $cleanOk = $true; $taskCleanErr = $null
        if ($taskAttempted) { try { & $Ops.UnregisterMatchingTask $receiptId $Ctx.VerifiedScriptSha256 $Ctx.WitnessIpv4 $startBoundaryUtc } catch { $cleanOk = $false; $taskCleanErr = $_.Exception.Message } }
        if ($null -ne $taskCleanErr) {
            # Task absence/removal unverified: keep the receipt so -Restore (or the watchdog) can finish cleanup by identity.
            throw "Enter failed before DNS change AND watchdog task cleanup could not be verified ($taskCleanErr); backup receipt preserved for -Restore. Cause: $origErr (code=ERR_RECEIPT_BLOCKED)"
        }
        if ($pubState.Published) {
            try { & $Ops.RemoveBackupByIdentity $pubState.Identity; if (-not (& $Ops.IsBackupAbsent)) { $cleanOk = $false } } catch { $cleanOk = $false }
        }
        if ($cleanOk) { throw "Enter failed before DNS change and cleaned up cleanly: $origErr" }
        throw "Enter failed before DNS change AND could not clean up published backup receipt; file preserved as recovery blocker. Cause: $origErr (code=ERR_RECEIPT_BLOCKED)"
    }
}

function Invoke-DnsWindowRestore([hashtable]$Ctx, [hashtable]$Ops) {
    if (& $Ops.IsBackupAbsent) {
        if ($Ctx.FromWatchdog) {
            if (-not [string]::IsNullOrEmpty($Ctx.ReceiptId) -and -not [string]::IsNullOrEmpty($Ctx.ExpectedStartUtc)) {
                & $Ops.UnregisterMatchingTask $Ctx.ReceiptId $Ctx.VerifiedScriptSha256 $Ctx.WitnessIpv4 $Ctx.ExpectedStartUtc
            }
            return [ordered]@{ Action = 'Restore'; Status = 'IdempotentNoBackup'; Watchdog = $true; GetNetworkParamsIpv4 = @() }
        }
        if (& $Ops.TestAnyTaskExists) { throw 'ERR_G3_WATCHDOG_UNSETTLED' }
        $settled = & $Ops.ReadSettled $Ctx.WitnessIpv4
        try {
            $data = $settled.Data
            if ($data['script_sha256'] -cne $Ctx.VerifiedScriptSha256) { throw 'ERR_G3_DNS_SETTLED_PIN' }
            $verified = Wait-DnsRestored -Ops $Ops -WitnessIpv4 $Ctx.WitnessIpv4 -WasDhcp $data['was_dhcp'] -BaselineHadDns $data['baseline_had_dns'] -SavedStatic @($data['previous_static_ipv4_servers'])
            if (-not $verified.Verified) { throw 'ERR_RESTORE_VERIFY' }
            return @{ Action = 'Restore'; Status = 'AlreadyRestored' }
        } finally { $settled.Handle.Dispose() }
    }
    $loaded = & $Ops.ReadBackup $Ctx.WitnessIpv4
    $handle = $loaded.Handle; $data = $loaded.Data; $fileId = $loaded.Identity; $restored = $false; $waitRes = $null
    try {
        if ($data['script_sha256'] -cne $Ctx.VerifiedScriptSha256) { throw 'ERR_G3_DNS_ACTIVE_PIN' }
        if ($Ctx.FromWatchdog -and -not [string]::IsNullOrEmpty($Ctx.ReceiptId) -and $Ctx.ReceiptId -cne [string]$data['receipt_id']) {
            throw 'Watchdog receipt_id does not match active backup receipt (code=ERR_RECEIPT_ID_MISMATCH).'
        }
        if ($Ctx.FromWatchdog -and -not [string]::IsNullOrEmpty($Ctx.ExpectedStartUtc) -and $Ctx.ExpectedStartUtc -cne [string]$data['watchdog_start_boundary_utc']) {
            throw 'Watchdog expected start boundary does not match active backup receipt (code=ERR_RECEIPT_START_MISMATCH).'
        }
        $wasDhcp = [bool]$data['was_dhcp']; $baselineHadDns = [bool]$data['baseline_had_dns']
        $savedStatic = @($data['previous_static_ipv4_servers'])
        $lastErr = ''
        for ($tryIdx = 1; $tryIdx -le 3; $tryIdx++) {
            try {
                if ($wasDhcp) { & $Ops.ResetTargetIpv4Dns } else { & $Ops.SetTargetIpv4Dns $savedStatic $false }
                $waitRes = Wait-DnsRestored -Ops $Ops -WitnessIpv4 $Ctx.WitnessIpv4 -WasDhcp $wasDhcp -BaselineHadDns $baselineHadDns -SavedStatic $savedStatic
                if ($waitRes.Verified) { $restored = $true; break }
                $lastErr = 'resolver mismatch'
            } catch { $lastErr = 'resolver operation refused' }
            if ($tryIdx -lt 3) { & $Ops.SleepMs 1000 }
        }
        if (-not $restored) { throw "Restore post-check failed ($lastErr); receipt and watchdog task preserved (code=ERR_RESTORE_VERIFY)." }
        & $Ops.PublishSettled $data
        & $Ops.UnregisterMatchingTask ([string]$data['receipt_id']) ([string]$data['script_sha256']) ([string]$data['witness_ipv4']) ([string]$data['watchdog_start_boundary_utc'])
    } finally { if ($null -ne $handle) { $handle.Dispose() } }
    & $Ops.RemoveBackupByIdentity $fileId
    return [ordered]@{ Action = 'Restore'; Status = 'Restored'; ReceiptId = [string]$data['receipt_id']; WasDhcp = [bool]$data['was_dhcp']; GetNetworkParamsIpv4 = @($waitRes.Net) }
}

function Invoke-DnsWindowEntrypoint([hashtable]$EntryCtx, [hashtable]$HostOps) {
    $isEnter = [bool]$EntryCtx.Enter
    $isRestore = [bool]$EntryCtx.Restore
    if ($isRestore -and (& $HostOps.IsRuntimeRootAbsent)) {
        if ($EntryCtx.FromWatchdog) {
            if (-not [string]::IsNullOrEmpty($EntryCtx.ReceiptId) -and -not [string]::IsNullOrEmpty($EntryCtx.ExpectedStartUtc)) {
                & $HostOps.UnregisterMatchingTask $EntryCtx.ReceiptId $EntryCtx.VerifiedScriptSha256 $EntryCtx.WitnessIpv4 $EntryCtx.ExpectedStartUtc
            }
            return [ordered]@{ Action = 'Restore'; Status = 'IdempotentNoBackup'; Watchdog = $true; GetNetworkParamsIpv4 = @() }
        }
        throw 'Runtime backup directory absent; refusing -Restore without saved baseline (code=ERR_BACKUP_MISSING).'
    }
    $dirsToCheck = if ($isEnter) {
        @(
            @{ Path = $RuntimeRoot;   Rel = "$RuntimeRel" },
            @{ Path = $RuntimeTmpDir; Rel = "$RuntimeRel\tmp" }
        )
    } else {
        @(
            @{ Path = $RuntimeRoot; Rel = $RuntimeRel },
            @{ Path = $RuntimeTmpDir; Rel = "$RuntimeRel\tmp" }
        )
    }
    if ($isEnter -and (& $HostOps.TestAnyTaskExists)) { throw 'ERR_G3_DNS_TASK_COLLISION' }
    if ($isEnter -and -not (& $HostOps.IsRuntimeRootAbsent)) { throw 'ERR_G3_DNS_ROOT_COLLISION' }
    foreach ($rdir in $dirsToCheck) {
        & $HostOps.EnsureAndGuardRuntimeDir $rdir.Path $rdir.Rel $isEnter
    }
    & $HostOps.SetRuntimeTempEnv

    $lockHandle = & $HostOps.AcquireRunLock
    try {
        if ($isEnter) {
            # Check active window collisions BEFORE touching D:\$RuntimeRel\dns-window.ps1
            if (-not (& $HostOps.IsBackupAbsent)) { throw 'Backup receipt already exists; run -Restore before calling -Enter again (code=ERR_BACKUP_EXISTS).' }
            if (& $HostOps.TestAnyTaskExists) { throw 'The G3 watchdog task already exists; refusing to overwrite (code=ERR_TASK_EXISTS).' }
            & $HostOps.PublishRuntimeScript
            return (Invoke-DnsWindowEnter -Ctx $EntryCtx -Ops $HostOps)
        }
        return (Invoke-DnsWindowRestore -Ctx $EntryCtx -Ops $HostOps)
    } finally {
        if ($null -ne $lockHandle) { $lockHandle.Dispose() }
    }
}

# --- Phase 1: Pre-flight read-only gates (zero writes before custody) ---------
if (-not (Test-ValidIpv4Address -Address $WitnessIpv4 -RejectWitnessUnsafe)) { throw 'Invalid WitnessIpv4 address (code=ERR_WITNESS_IPV4).' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isSystem = ($identity.User -eq $systemSid)
$expectedScriptPath = if ($isSystem) { $RuntimeScriptPath } else { $ScriptPinnedPath }
if (-not [string]::IsNullOrWhiteSpace($PSCommandPath)) {
    $invokedFull = [IO.Path]::GetFullPath($PSCommandPath)
    if (-not $invokedFull.Equals($expectedScriptPath, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing launch from unpinned script path (expected $expectedScriptPath) (code=ERR_SCRIPT_UNPINNED_PATH)."
    }
}
$execSb = if ($MyInvocation.MyCommand -is [scriptblock]) { $MyInvocation.MyCommand } else { $MyInvocation.MyCommand.ScriptBlock }
$astBytes = [Text.UTF8Encoding]::new($false, $true).GetBytes($execSb.Ast.Extent.Text)
$astSha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($astBytes)).ToLowerInvariant()
if ($astSha -cne $ExpectedScriptSha256.ToLowerInvariant()) { throw 'Executing script SHA-256 does not match -ExpectedScriptSha256 (code=ERR_SCRIPT_HASH_MISMATCH).' }

$heldHandles = [Collections.Generic.List[IDisposable]]::new()
try {
    $scriptGuard = [IO.FileStream]::new($expectedScriptPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read, 4096, [IO.FileOptions]::None)
    $heldHandles.Add($scriptGuard)
    $scriptLen = [int64]$scriptGuard.Length
    if ($scriptLen -le 0L -or $scriptLen -gt $MaxScriptBytes) { throw 'Pinned script size out of bounds (code=ERR_SCRIPT_SIZE).' }
    $scriptBytes = [byte[]]::new($scriptLen); $scriptGuard.ReadExactly($scriptBytes)
    if ($scriptGuard.ReadByte() -ne -1) { throw 'Pinned script grew during read (code=ERR_SCRIPT_GREW).' }
    $verifiedSha = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($scriptBytes)).ToLowerInvariant()
    if ($verifiedSha -cne $ExpectedScriptSha256.ToLowerInvariant()) { throw 'Pinned script SHA-256 mismatch (code=ERR_SCRIPT_HASH_MISMATCH).' }
    if (-not [Linq.Enumerable]::SequenceEqual($scriptBytes, $astBytes)) { throw 'Executing AST text differs from held hash-verified bytes (code=ERR_SCRIPT_CONTENT_BINDING).' }

    if ($isSystem) {
        if (-not ($Restore -and $FromWatchdog -and $ReceiptId -and $ExpectedStartUtc)) { throw 'ERR_SYSTEM_NOT_ALLOWED' }
    } elseif (-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Elevation required: run from elevated PowerShell 7 (code=ERR_ELEVATION_REQUIRED).'
    }
    if ($Enter -and [int64]([IO.DriveInfo]::new('C:\').AvailableFreeSpace) -le $MinCFreeBytes) { throw 'C: free space must exceed 20 GiB for -Enter (code=ERR_LOW_C_SPACE).' }

    if (-not $isSystem) {
        if ($identity.User.Value -cne $OwnerSid) { throw 'ERR_G3_OWNER_TOKEN' }
        if ($identity.User.Value -notmatch '^S-1-(5-21|12-1)(-[0-9]+){3,}$') { throw 'Caller SID is not a specific user SID (code=ERR_CALLER_SID_INVALID).' }
        $ownerOnly = @($identity.User); $stageTrusted = @($identity.User, $adminsSid, $systemSid)
        if ((Get-OrdinaryItem 'D:\') -isnot [IO.DirectoryInfo]) { throw 'Expected ordinary directory: D:\' }
        Assert-RootSdNoUntrustedRename -SdBytes ((Get-Acl -LiteralPath 'D:\' -ErrorAction Stop).GetSecurityDescriptorBinaryForm()) -Label 'D:\' -AllowedTrustees $stageTrusted
        foreach ($chk in @(
            @{ Path = $DataRoot; IsDir = $true }, @{ Path = $QualifyRoot; IsDir = $true },
            @{ Path = $StageRoot; IsDir = $true }, @{ Path = $ScriptPinnedPath; IsDir = $false }
        )) {
            $it = Get-OrdinaryItem $chk.Path
            if (($it -is [IO.DirectoryInfo]) -ne $chk.IsDir) { throw "Unexpected item type: $($chk.Path)" }
            $sd = (Get-Acl -LiteralPath $chk.Path -ErrorAction Stop).GetSecurityDescriptorBinaryForm()
            if ($chk.Path -in @($DataRoot, $QualifyRoot)) {
                Assert-RootSdNoUntrustedRename -SdBytes $sd -Label 'G3 parent' -AllowedTrustees $stageTrusted
            } else {
                Assert-PrivateSdNoUntrustedMutation -SdBytes $sd -Label 'G3 stage' -AllowedOwners $ownerOnly -AllowedTrustees $stageTrusted
            }
        }
    }

    # --- Phase 2: Native Win32 helpers (GetNetworkParams + held-handle custody)
    if (-not ('ArxG3DnsWindowNative' -as [type])) { Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.ComponentModel; using System.Net; using System.Net.Sockets; using System.Runtime.InteropServices; using System.Text; using Microsoft.Win32.SafeHandles;
public sealed class ArxG3DnsFileFacts { public long EndOfFile; public uint NumberOfLinks, FileAttributes, VolumeSerial, FileIndexHigh, FileIndexLow; public bool IsDirectory; public string FinalGuidPath; }
public static class ArxG3DnsWindowNative {
    private const uint LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x800u, ERROR_SUCCESS = 0u, ERROR_FILE_NOT_FOUND = 2u, ERROR_BUFFER_OVERFLOW = 111u, ERROR_INSUFFICIENT_BUFFER = 122u, INVALID_FILE_ATTRIBUTES = 0xFFFFFFFFu;
    private const uint FILE_ATTRIBUTE_DIRECTORY = 0x10u, FILE_SHARE_READ = 1u, FILE_SHARE_WRITE = 2u, OPEN_EXISTING = 3u, DIR_GUARD_ACCESS = 0x001200A1u, FILE_GUARD_ACCESS = 0x00120081u, LOCK_OPEN_ACCESS = 0x0013019Fu;
    private const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000u, FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000u, VOLUME_NAME_GUID = 1u, MOVEFILE_REPLACE_EXISTING = 1u, MOVEFILE_WRITE_THROUGH = 8u, SD_OWNER_GROUP_DACL = 7u;
    [StructLayout(LayoutKind.Sequential)] private struct BY_HANDLE_FILE_INFORMATION { public uint FileAttributes, cL, cH, aL, aH, wL, wH, VolSer, SizeH, SizeL, NumberOfLinks, IdH, IdL; }
    [StructLayout(LayoutKind.Sequential)] private struct FILE_DISPOSITION_INFO { public byte DeleteFile; }
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate uint GetNetworkParamsDelegate(IntPtr pFixedInfo, ref uint pOutBufLen);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)] private static extern IntPtr LoadLibraryExW(string n, IntPtr h, uint f);
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true, ExactSpelling = true)] private static extern IntPtr GetProcAddress(IntPtr m, string p);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool FreeLibrary(IntPtr m);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)] private static extern uint GetFileAttributesW(string p);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)] private static extern SafeFileHandle CreateFileW(string p, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetFileInformationByHandle(SafeFileHandle h, out BY_HANDLE_FILE_INFORMATION i);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetFileInformationByHandle(SafeFileHandle h, int cls, ref FILE_DISPOSITION_INFO info, uint sz);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)] private static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder sb, uint c, uint f);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool GetKernelObjectSecurity(SafeFileHandle h, uint i, byte[] sd, uint l, out uint n);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool SetFilePointerEx(SafeFileHandle h, long d, out long p, uint m);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool ReadFile(SafeFileHandle h, byte[] b, uint c, out uint g, IntPtr o);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)] private static extern bool MoveFileExW(string s, string d, uint f);

    public static string[] GetNetworkParamsIpv4() {
        IntPtr lib = LoadLibraryExW("iphlpapi.dll", IntPtr.Zero, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (lib == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "LoadLibraryExW(iphlpapi.dll) failed");
        try {
            IntPtr proc = GetProcAddress(lib, "GetNetworkParams");
            if (proc == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "GetNetworkParams unavailable");
            var fn = Marshal.GetDelegateForFunctionPointer<GetNetworkParamsDelegate>(proc);
            int ptrSize = IntPtr.Size, nodeSize = ((ptrSize + 36 + ptrSize - 1) / ptrSize) * ptrSize, listOffset = 264 + ptrSize, minHeader = listOffset + nodeSize;
            uint bufCap = (uint)minHeader, size = bufCap;
            IntPtr buf = Marshal.AllocHGlobal((int)bufCap);
            try {
                uint st = fn(buf, ref size);
                if (st == ERROR_BUFFER_OVERFLOW) {
                    if (size < (uint)minHeader || size > 65536u) throw new InvalidOperationException("GetNetworkParams buffer out of bounds.");
                    IntPtr nextBuf = Marshal.AllocHGlobal((int)size);
                    Marshal.FreeHGlobal(buf); buf = nextBuf; bufCap = size;
                    st = fn(buf, ref size);
                }
                if (st != ERROR_SUCCESS || bufCap < (uint)minHeader) throw new Win32Exception((int)st, "GetNetworkParams failed");
                ulong start = (ulong)buf.ToInt64(), end = start + bufCap;
                var list = new List<string>(); IntPtr cur = IntPtr.Add(buf, listOffset); byte[] raw = new byte[16];
                bool completed = false;
                for (int i = 0; i < 32; i++) {
                    if (cur == IntPtr.Zero) { completed = true; break; }
                    ulong addr = (ulong)cur.ToInt64();
                    if (addr < start || addr + (ulong)nodeSize > end || (addr % (ulong)ptrSize) != 0ul) throw new InvalidOperationException("DNS node out of bounds.");
                    Marshal.Copy(IntPtr.Add(cur, ptrSize), raw, 0, 16);
                    int len = Array.IndexOf(raw, (byte)0);
                    string text = Encoding.ASCII.GetString(raw, 0, len < 0 ? 16 : len).Trim();
                    IPAddress ip;
                    if (IPAddress.TryParse(text, out ip) && ip.AddressFamily == AddressFamily.InterNetwork && text == ip.ToString() && !ip.Equals(IPAddress.Any)) list.Add(ip.ToString());
                    cur = Marshal.ReadIntPtr(cur);
                }
                if (!completed && cur != IntPtr.Zero) throw new InvalidOperationException("GetNetworkParams DNS list exceeded 32-node bound.");
                return list.ToArray();
            } finally { if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf); }
        } finally { FreeLibrary(lib); }
    }
    public static bool IsConfirmedAbsentLeaf(string path) { if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) return false; int e = Marshal.GetLastWin32Error(); if (e == (int)ERROR_FILE_NOT_FOUND) return true; throw new Win32Exception(e, "GetFileAttributesW failed"); }
    private static SafeFileHandle OpenChecked(string p, uint acc, uint share, uint flags, string op) { var h = CreateFileW(p, acc, share, IntPtr.Zero, OPEN_EXISTING, flags, IntPtr.Zero); if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), op + " failed"); return h; }
    public static SafeFileHandle OpenHeldDirGuard(string p) { return OpenChecked(p, DIR_GUARD_ACCESS, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, "OpenHeldDirGuard"); }
    public static SafeFileHandle OpenHeldReadFile(string p) { return OpenChecked(p, FILE_GUARD_ACCESS, FILE_SHARE_READ, FILE_FLAG_OPEN_REPARSE_POINT, "OpenHeldReadFile"); }
    public static SafeFileHandle OpenExistingExclusiveNoFollow(string p) { return OpenChecked(p, LOCK_OPEN_ACCESS, 0u, FILE_FLAG_OPEN_REPARSE_POINT, "OpenExistingExclusiveNoFollow"); }
    public static void MarkHandleDeleteOnClose(SafeFileHandle h) { var d = new FILE_DISPOSITION_INFO { DeleteFile = 1 }; if (!SetFileInformationByHandle(h, 4, ref d, (uint)Marshal.SizeOf<FILE_DISPOSITION_INFO>())) throw new Win32Exception(Marshal.GetLastWin32Error(), "SetFileInformationByHandle(FileDispositionInfo) failed"); }
    public static ArxG3DnsFileFacts QueryHandleFacts(SafeFileHandle h) {
        BY_HANDLE_FILE_INFORMATION info; if (!GetFileInformationByHandle(h, out info)) throw new Win32Exception(Marshal.GetLastWin32Error(), "GetFileInformationByHandle failed");
        var sb = new StringBuilder(512); uint n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, VOLUME_NAME_GUID);
        if (n == 0u) throw new Win32Exception(Marshal.GetLastWin32Error(), "GetFinalPathNameByHandleW failed");
        if (n >= sb.Capacity) { sb = new StringBuilder((int)n + 2); n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, VOLUME_NAME_GUID); if (n == 0u || n >= sb.Capacity) throw new Win32Exception(Marshal.GetLastWin32Error(), "GetFinalPathNameByHandleW retry failed"); }
        return new ArxG3DnsFileFacts { EndOfFile = ((long)info.SizeH << 32) | (uint)info.SizeL, NumberOfLinks = info.NumberOfLinks, FileAttributes = info.FileAttributes, VolumeSerial = info.VolSer, FileIndexHigh = info.IdH, FileIndexLow = info.IdL, IsDirectory = (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0u, FinalGuidPath = sb.ToString() };
    }
    public static byte[] GetHandleSecurityDescriptor(SafeFileHandle h) {
        uint need = 0u; GetKernelObjectSecurity(h, SD_OWNER_GROUP_DACL, null, 0u, out need); int e = Marshal.GetLastWin32Error();
        if (need == 0u || e != (int)ERROR_INSUFFICIENT_BUFFER) throw new Win32Exception(e, "GetKernelObjectSecurity size failed");
        byte[] sd = new byte[need]; if (!GetKernelObjectSecurity(h, SD_OWNER_GROUP_DACL, sd, need, out need)) throw new Win32Exception(Marshal.GetLastWin32Error(), "GetKernelObjectSecurity read failed"); return sd;
    }
    public static byte[] ReadExactFromStart(SafeFileHandle h, int length) {
        long pos; if (!SetFilePointerEx(h, 0L, out pos, 0u)) throw new Win32Exception(Marshal.GetLastWin32Error(), "SetFilePointerEx failed");
        byte[] buf = new byte[length]; int off = 0;
        while (off < length) { byte[] chunk = new byte[Math.Min(4096, length - off)]; uint got; if (!ReadFile(h, chunk, (uint)chunk.Length, out got, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error(), "ReadFile failed"); if (got == 0u) throw new InvalidOperationException("Unexpected EOF."); Buffer.BlockCopy(chunk, 0, buf, off, (int)got); off += (int)got; }
        return buf;
    }
    public static void AtomicMoveNoReplace(string src, string dst) { if (!MoveFileExW(src, dst, MOVEFILE_WRITE_THROUGH)) throw new Win32Exception(Marshal.GetLastWin32Error(), "MoveFileExW failed"); }
    public static void AtomicMoveReplace(string src, string dst) { if (!MoveFileExW(src, dst, MOVEFILE_WRITE_THROUGH | MOVEFILE_REPLACE_EXISTING)) throw new Win32Exception(Marshal.GetLastWin32Error(), "MoveFileExW(replace) failed"); }
}
'@
    }

    # --- Phase 3: Launch/pwsh chain guards + host operation bindings ----------
    $runtimeOwnerSid = if ($isSystem) { $systemSid } else { $adminsSid }
    $dGuard = [ArxG3DnsWindowNative]::OpenHeldDirGuard('D:\'); $heldHandles.Add($dGuard)
    $dFacts = [ArxG3DnsWindowNative]::QueryHandleFacts($dGuard)
    if (-not $dFacts.IsDirectory -or (($dFacts.FileAttributes -band 0x00000400u) -ne 0u)) { throw 'Volume root D:\ must be an ordinary directory (code=ERR_ROOT_TYPE).' }
    Assert-RootSdNoUntrustedRename -SdBytes ([ArxG3DnsWindowNative]::GetHandleSecurityDescriptor($dGuard)) -Label 'D:\' -AllowedTrustees $adminSystemSids
    $dGuidRoot = $dFacts.FinalGuidPath.TrimEnd('\') + '\'

    if (-not $isSystem) {
        $ownerOnly = @($identity.User); $stageTrusted = @($identity.User, $adminsSid, $systemSid)
        foreach ($e in @(
            @{ Path = $DataRoot;    Rel = 'ArxcovoData' },
            @{ Path = $QualifyRoot; Rel = 'ArxcovoData\g3' },
            @{ Path = $StageRoot;   Rel = "ArxcovoData\g3\$Attempt" }
        )) {
            $g = [ArxG3DnsWindowNative]::OpenHeldDirGuard($e.Path); $heldHandles.Add($g)
            if ($e.Path -in @($DataRoot, $QualifyRoot)) {
                $facts = [ArxG3DnsWindowNative]::QueryHandleFacts($g)
                if (-not $facts.IsDirectory -or ($facts.FileAttributes -band 0x400) -or $facts.FinalGuidPath -ine ($dGuidRoot + $e.Rel)) { throw 'ERR_G3_DNS_PARENT' }
                Assert-RootSdNoUntrustedRename -SdBytes ([ArxG3DnsWindowNative]::GetHandleSecurityDescriptor($g)) -Label 'G3 parent' -AllowedTrustees $stageTrusted
            } else {
                $null = Assert-HeldOrdinaryHandle -Handle $g -ExpectDir $true -ExpectedGuidPath ($dGuidRoot + $e.Rel) -Label $e.Path -AllowedOwners $ownerOnly -AllowedTrustees $stageTrusted -ErrCode 'ERR_STAGE_CUSTODY'
            }
        }
        $null = Assert-HeldOrdinaryHandle -Handle $scriptGuard.SafeFileHandle -ExpectDir $false -ExpectedGuidPath ($dGuidRoot + "ArxcovoData\g3\$Attempt\dns-window.ps1") -Label $ScriptPinnedPath -AllowedOwners $ownerOnly -AllowedTrustees $stageTrusted -ErrCode 'ERR_SCRIPT_CUSTODY'
    } else {
        $null = Assert-HeldOrdinaryHandle -Handle $scriptGuard.SafeFileHandle -ExpectDir $false -ExpectedGuidPath ($dGuidRoot + "$RuntimeRel\dns-window.ps1") -Label $RuntimeScriptPath -AllowedOwners $adminSystemSids -AllowedTrustees $adminSystemSids -ErrCode 'ERR_RUNTIME_SCRIPT_CUSTODY'
    }

    $pwshExe = Assert-TrustedPwshChain -PwshPath ([Environment]::ProcessPath) -HoldList $heldHandles
    $expectedBackupGuid = $dGuidRoot + "$RuntimeRel\dns-window-backup.json"
    $expectedSettledGuid = $dGuidRoot + "$RuntimeRel\dns-window-settled.json"
    $expectedTmpPrefix = $dGuidRoot + "$RuntimeRel\tmp"

    function Get-LivePinnedAdapter([bool]$RequireUp) {
        $m = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.InterfaceGuid.Equals($PinnedAdapterGuid, [StringComparison]::OrdinalIgnoreCase) -and $_.Name -ceq $ExpectedAdapterName })
        if ($m.Count -ne 1) { throw 'ERR_ADAPTER_NOT_FOUND' }
        if ($RequireUp -and $m[0].Status -ne 'Up') { throw "Target Ethernet adapter status is '$($m[0].Status)', expected Up (code=ERR_ADAPTER_DOWN)." }
        return $m[0]
    }
    function Get-LiveTargetIpv4DnsCim([bool]$RequireUp) {
        $ad = Get-LivePinnedAdapter -RequireUp $RequireUp
        $liveIdx = [uint32]$ad.InterfaceIndex
        $entry = @(Get-DnsClientServerAddress -InterfaceIndex $liveIdx -AddressFamily IPv4 -ErrorAction Stop)
        if ($entry.Count -ne 1 -or [int]$entry[0].AddressFamily -ne 2 -or [uint32]$entry[0].InterfaceIndex -ne $liveIdx -or $entry[0].InterfaceAlias -cne $ExpectedAdapterName) {
            throw 'IPv4 DnsClientServerAddress CIM instance failed live GUID/name verification (code=ERR_IPV4_DNS_INSTANCE).'
        }
        return $entry[0]
    }

    $queryLiveTask = { Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop }

    $ops = @{
        IsRuntimeRootAbsent = { [ArxG3DnsWindowNative]::IsConfirmedAbsentLeaf($RuntimeRoot) }
        EnsureAndGuardRuntimeDir = {
            param([string]$DirPath, [string]$RelPath, [bool]$AllowCreate)
            if ($AllowCreate -and [ArxG3DnsWindowNative]::IsConfirmedAbsentLeaf($DirPath)) {
                $null = [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($DirPath), (New-PrivateAcl -OwnerSid $runtimeOwnerSid -TrusteeSids $adminSystemSids -Directory))
            }
            $rg = [ArxG3DnsWindowNative]::OpenHeldDirGuard($DirPath); $heldHandles.Add($rg)
            $null = Assert-HeldOrdinaryHandle -Handle $rg -ExpectDir $true -ExpectedGuidPath ($dGuidRoot + $RelPath) -Label $DirPath -AllowedOwners $adminSystemSids -AllowedTrustees $adminSystemSids -ErrCode 'ERR_RUNTIME_CUSTODY'
        }
        SetRuntimeTempEnv = { $env:TMP = $RuntimeTmpDir; $env:TEMP = $RuntimeTmpDir }
        AcquireRunLock = { Acquire-ExclusiveRunLock -LockPath $RunLockPath -ExpectedGuidPath ($dGuidRoot + "$RuntimeRel\dns-window.lock") -OwnerSid $runtimeOwnerSid -AllowedOwners $adminSystemSids -AllowedTrustees $adminSystemSids }
        PublishRuntimeScript = {
            $needPublish = $true
            if (-not [ArxG3DnsWindowNative]::IsConfirmedAbsentLeaf($RuntimeScriptPath)) {
                $existingRt = [ArxG3DnsWindowNative]::OpenHeldReadFile($RuntimeScriptPath)
                try {
                    $ef = Assert-HeldOrdinaryHandle -Handle $existingRt -ExpectDir $false -ExpectedGuidPath ($dGuidRoot + "$RuntimeRel\dns-window.ps1") -Label $RuntimeScriptPath -AllowedOwners $adminSystemSids -AllowedTrustees $adminSystemSids -ErrCode 'ERR_RUNTIME_SCRIPT_CUSTODY'
                    if ($ef.EndOfFile -eq [int64]$scriptBytes.Length -and [Linq.Enumerable]::SequenceEqual($scriptBytes, [ArxG3DnsWindowNative]::ReadExactFromStart($existingRt, $scriptBytes.Length))) {
                        $needPublish = $false
                    }
                } finally { $existingRt.Dispose() }
            }
            if ($needPublish) {
                $rtTmp = Join-Path $RuntimeTmpDir ('.qualify-dns-window.' + [Guid]::NewGuid().ToString('N') + '.tmp')
                $rtMoved = $false
                try {
                    $st = [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($rtTmp), [IO.FileMode]::CreateNew, ([Security.AccessControl.FileSystemRights]::Read -bor [Security.AccessControl.FileSystemRights]::Write), [IO.FileShare]::None, 4096, [IO.FileOptions]::None, (New-PrivateAcl -OwnerSid $runtimeOwnerSid -TrusteeSids $adminSystemSids))
                    try {
                        $st.Write($scriptBytes, 0, $scriptBytes.Length); $st.Flush($true)
                        $null = Assert-HeldOrdinaryHandle -Handle $st.SafeFileHandle -ExpectDir $false -ExpectedGuidPath ($dGuidRoot + "$RuntimeRel\tmp\" + [IO.Path]::GetFileName($rtTmp)) -Label $rtTmp -AllowedOwners $adminSystemSids -AllowedTrustees $adminSystemSids -ErrCode 'ERR_RUNTIME_STAGE'
                    } finally { $st.Dispose() }
                    if ([ArxG3DnsWindowNative]::IsConfirmedAbsentLeaf($RuntimeScriptPath)) { [ArxG3DnsWindowNative]::AtomicMoveNoReplace($rtTmp, $RuntimeScriptPath) }
                    else { [ArxG3DnsWindowNative]::AtomicMoveReplace($rtTmp, $RuntimeScriptPath) }
                    $rtMoved = $true
                } finally { if (-not $rtMoved -and (Test-Path -LiteralPath $rtTmp)) { try { Remove-Item -LiteralPath $rtTmp -Force -ErrorAction Stop } catch { } } }
            }
            $rtGuard = [ArxG3DnsWindowNative]::OpenHeldReadFile($RuntimeScriptPath); $heldHandles.Add($rtGuard)
            $rf = Assert-HeldOrdinaryHandle -Handle $rtGuard -ExpectDir $false -ExpectedGuidPath ($dGuidRoot + "$RuntimeRel\dns-window.ps1") -Label $RuntimeScriptPath -AllowedOwners $adminSystemSids -AllowedTrustees $adminSystemSids -ErrCode 'ERR_RUNTIME_SCRIPT_CUSTODY'
            if ($rf.EndOfFile -ne [int64]$scriptBytes.Length -or -not [Linq.Enumerable]::SequenceEqual($scriptBytes, [ArxG3DnsWindowNative]::ReadExactFromStart($rtGuard, $scriptBytes.Length))) {
                throw 'Published admin/SYSTEM runtime script verification failed (code=ERR_RUNTIME_SCRIPT_VERIFY).'
            }
        }
        IsBackupAbsent = { [ArxG3DnsWindowNative]::IsConfirmedAbsentLeaf($BackupPath) }
        TestAnyTaskExists = { $null -ne (Find-WatchdogScheduledTask -QueryTask $queryLiveTask) }
        GetTargetAdapter = { param([bool]$ReqUp) Get-LivePinnedAdapter -RequireUp $ReqUp }
        GetAdapterIpv4Addresses = { param([uint32]$Idx) @(Get-NetIPAddress -InterfaceIndex $Idx -AddressFamily IPv4 -ErrorAction Stop | ForEach-Object { [string]$_.IPAddress }) }
        GetOtherAdaptersIpv4Dns = { param([uint32]$TargetIdx) @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { [uint32]$_.InterfaceIndex -ne $TargetIdx -and @($_.ServerAddresses | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }).Count -gt 0 }) }
        GetTargetIpv4Dns = { @((Get-LiveTargetIpv4DnsCim -RequireUp $false).ServerAddresses | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { [string]$_ }) }
        GetRegistryDnsState = {
            $props = Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$PinnedAdapterGuid" -ErrorAction Stop
            [pscustomobject]@{
                NameServer     = if ($props.PSObject.Properties.Name -contains 'NameServer') { [string]$props.NameServer } else { '' }
                DhcpNameServer = if ($props.PSObject.Properties.Name -contains 'DhcpNameServer') { [string]$props.DhcpNameServer } else { '' }
            }
        }
        GetNetworkParamsIpv4 = { [ArxG3DnsWindowNative]::GetNetworkParamsIpv4() }
        SetTargetIpv4Dns = { param([string[]]$Servers, [bool]$RequireUp = $false) Set-DnsClientServerAddress -InputObject (Get-LiveTargetIpv4DnsCim -RequireUp $RequireUp) -ServerAddresses $Servers -ErrorAction Stop }
        ResetTargetIpv4Dns = { Set-DnsClientServerAddress -InputObject (Get-LiveTargetIpv4DnsCim -RequireUp $false) -ResetServerAddresses -ErrorAction Stop }
        WriteBackup = { param([hashtable]$Obj, [scriptblock]$OnPub) Write-VerifiedBackupReceipt -ReceiptObject $Obj -StageTmpDir $RuntimeTmpDir -DestinationPath $BackupPath -ExpectedTmpDirGuidPrefix $expectedTmpPrefix -ExpectedDestGuidPath $expectedBackupGuid -FileOwnerSid $runtimeOwnerSid -AllowedOwners $adminSystemSids -AllowedTrustees $adminSystemSids -OnPublished $OnPub }
        ReadBackup = { param([string]$Witness) Read-VerifiedBackupReceipt -Path $BackupPath -ExpectedFinalGuidPath $expectedBackupGuid -AllowedOwners $adminSystemSids -AllowedTrustees $adminSystemSids -ExpectedWitnessIpv4 $Witness }
        ReadSettled = { param([string]$Witness) Read-VerifiedBackupReceipt -Path $SettledPath -ExpectedFinalGuidPath $expectedSettledGuid -AllowedOwners $adminSystemSids -AllowedTrustees $adminSystemSids -ExpectedWitnessIpv4 $Witness }
        PublishSettled = {
            param([hashtable]$Data)
            if ([ArxG3DnsWindowNative]::IsConfirmedAbsentLeaf($SettledPath)) {
                $null = Write-VerifiedBackupReceipt -ReceiptObject $Data -StageTmpDir $RuntimeTmpDir -DestinationPath $SettledPath -ExpectedTmpDirGuidPrefix $expectedTmpPrefix -ExpectedDestGuidPath $expectedSettledGuid -FileOwnerSid $runtimeOwnerSid -AllowedOwners $adminSystemSids -AllowedTrustees $adminSystemSids
            } else {
                $settled = & $ops.ReadSettled $Data['witness_ipv4']
                try {
                    if ($settled.Data['receipt_id'] -cne $Data['receipt_id'] -or
                        $settled.Data['script_sha256'] -cne $Data['script_sha256']) { throw 'ERR_G3_DNS_SETTLED_PIN' }
                } finally { $settled.Handle.Dispose() }
            }
        }
        RemoveBackupByIdentity = { param([hashtable]$Id) Remove-VerifiedFileByIdentity -Path $BackupPath -ExpectedGuidPath $expectedBackupGuid -ExpectedIdentity $Id -AllowedOwners $adminSystemSids -AllowedTrustees $adminSystemSids }
        RegisterWatchdogTask = {
            param([DateTime]$TriggerAtUtc, [string]$StartBoundaryUtc, [string]$Sha, [string]$Rid, [string]$Witness)
            if ($null -ne (Find-WatchdogScheduledTask -QueryTask $queryLiveTask)) { throw 'Task already exists (code=ERR_TASK_EXISTS).' }
            $spec = Get-WatchdogTaskSpec -PwshExePath $pwshExe -ExpectedSha256 $Sha -TaskReceiptId $Rid -WitnessIp $Witness -StartBoundaryUtc $StartBoundaryUtc
            $t1 = New-ScheduledTaskTrigger -Once -At $TriggerAtUtc -RepetitionInterval (New-TimeSpan -Minutes 5)
            $t1.StartBoundary = $StartBoundaryUtc
            $t2 = New-ScheduledTaskTrigger -AtStartup
            $null = Register-ScheduledTask -TaskName $TaskName -TaskPath '\' -Description $spec.Description -ErrorAction Stop `
                -Action (New-ScheduledTaskAction -Execute $spec.Execute -Argument $spec.Arguments) -Trigger @($t1, $t2) `
                -Principal (New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest) `
                -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RunOnlyIfIdle:$false -DontStopOnIdleEnd -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1))
        }
        VerifyWatchdogTask = {
            param([string]$Rid, [string]$Sha, [string]$Witness, [string]$StartBoundaryUtc)
            $t = Find-WatchdogScheduledTask -QueryTask $queryLiveTask
            $spec = Get-WatchdogTaskSpec -PwshExePath $pwshExe -ExpectedSha256 $Sha -TaskReceiptId $Rid -WitnessIp $Witness -StartBoundaryUtc $StartBoundaryUtc
            Test-WatchdogTaskMatches -TaskObj $t -ExpectedSpec $spec
        }
        UnregisterMatchingTask = {
            param([string]$Rid, [string]$Sha, [string]$Witness, [string]$StartBoundaryUtc)
            $t = Find-WatchdogScheduledTask -QueryTask $queryLiveTask
            if ($null -eq $t) { return }
            $spec = Get-WatchdogTaskSpec -PwshExePath $pwshExe -ExpectedSha256 $Sha -TaskReceiptId $Rid -WitnessIp $Witness -StartBoundaryUtc $StartBoundaryUtc
            if (-not (Test-WatchdogTaskMatches -TaskObj $t -ExpectedSpec $spec)) {
                throw 'Scheduled task identity does not match receipt; refusing to unregister (code=ERR_TASK_IDENTITY_MISMATCH).'
            }
            Unregister-ScheduledTask -TaskName $TaskName -TaskPath '\' -Confirm:$false -ErrorAction Stop
        }
        SleepMs = { param([int]$Ms) Start-Sleep -Milliseconds $Ms }
    }

    $entryCtx = @{
        Enter = [bool]$Enter; Restore = [bool]$Restore; WitnessIpv4 = $WitnessIpv4
        TimeoutMinutes = $TimeoutMinutes; FromWatchdog = [bool]$FromWatchdog
        ReceiptId = $ReceiptId; ExpectedStartUtc = $ExpectedStartUtc; VerifiedScriptSha256 = $verifiedSha
    }
    $res = Invoke-DnsWindowEntrypoint -EntryCtx $entryCtx -HostOps $ops
    if ($Enter) {
        Write-Host ("G3_DNS_ENTERED expiry={0}" -f $res.ExpiresUtc)
        return $res.ExpiresUtc
    } else {
        Write-Host ("G3_DNS_RESTORE_{0}" -f $res.Status)
    }
} catch {
    $code = [regex]::Match($_.Exception.Message,'\bERR_[A-Z0-9_]+\b')
    if ($code.Success) { throw $code.Value }
    throw 'ERR_G3_DNS_WINDOW'
} finally {
    for ($i = $heldHandles.Count - 1; $i -ge 0; $i--) { $heldHandles[$i].Dispose() }
}
