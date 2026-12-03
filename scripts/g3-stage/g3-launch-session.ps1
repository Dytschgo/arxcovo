#Requires -Version 7.4
param([hashtable]$LaunchSpec)

$G3RouteSelectionDetail = 'if=[1-9][0-9]{0,9} hop=[0-9]{1,3}(?:\.[0-9]{1,3}){3} receiver=[0-9]{1,3}(?:\.[0-9]{1,3}){3}'

function Test-G3LaunchElevated {
    [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-G3LaunchEvidenceDir([string]$Attempt) {
    if ($Attempt -cnotmatch '\A[0-9a-f]{16}\z') { throw 'ERR_G3_LAUNCH_INPUT' }
    "D:\ArxcovoG3Launch-$Attempt"
}

function Get-G3ExactProcessState([int]$ProcessId,[long]$StartTicks) {
    try { $process = [Diagnostics.Process]::GetProcessById($ProcessId) }
    catch [ArgumentException] { return 'Absent' }
    catch { return 'Inconclusive' }
    try {
        if ($process.StartTime.ToUniversalTime().Ticks -ne $StartTicks -or $process.HasExited) { 'Absent' } else { 'Running' }
    } catch { 'Inconclusive' }
    finally { $process.Dispose() }
}

function New-G3LaunchAcl([string]$OwnerSid,[string]$AuthoritySid,[switch]$Directory) {
    $acl = if ($Directory) { [Security.AccessControl.DirectorySecurity]::new() }
        else { [Security.AccessControl.FileSecurity]::new() }
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new($AuthoritySid))
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($sid in @('S-1-5-18','S-1-5-32-544',$AuthoritySid) | Select-Object -Unique) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid),'FullControl','Allow'))
    }
    if ($OwnerSid -cne $AuthoritySid) {
        $read = if ($Directory) { 'ReadAndExecute' } else { 'Read' }
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($OwnerSid),$read,'Allow'))
    }
    $acl
}

function Assert-G3LaunchAcl([byte[]]$Bytes,[string]$OwnerSid,[string]$AuthoritySid,[switch]$Directory) {
    $sd = [Security.AccessControl.RawSecurityDescriptor]::new($Bytes,0)
    $read = if ($Directory) { 0x1200A9 } else { 0x120089 }
    $expected = @{ 'S-1-5-18' = 0x1F01FF; 'S-1-5-32-544' = 0x1F01FF; $OwnerSid = $read }
    $expected[$AuthoritySid] = 0x1F01FF
    if ($sd.Owner.Value -cne $AuthoritySid -or $null -eq $sd.DiscretionaryAcl -or
        -not ($sd.ControlFlags -band 'DiscretionaryAclProtected') -or $sd.DiscretionaryAcl.Count -ne $expected.Count) {
        throw 'ERR_G3_EVIDENCE'
    }
    foreach ($ace in $sd.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.AceType -ne 'AccessAllowed' -or
            $ace.AceFlags -ne 'None' -or $expected[$ace.SecurityIdentifier.Value] -ne $ace.AccessMask) {
            throw 'ERR_G3_EVIDENCE'
        }
        $expected.Remove($ace.SecurityIdentifier.Value)
    }
}

function Assert-G3LaunchFacts($Handle,[string]$Expected,[switch]$Directory) {
    $facts = [ArxG3StorageNative]::QueryHeldFileFacts($Handle)
    if ($facts.FinalGuidPath -cne $Expected -or ($facts.FileAttributes -band [IO.FileAttributes]::ReparsePoint) -or
        $facts.IsDirectory -ne $Directory.IsPresent -or (-not $Directory -and $facts.NumberOfLinks -ne 1)) {
        throw 'ERR_G3_EVIDENCE'
    }
}

function Assert-G3LaunchDrive($Handle,[string]$Volume) {
    Assert-G3LaunchFacts $Handle $Volume -Directory
    $sd = [Security.AccessControl.RawSecurityDescriptor]::new(
        [ArxG3StorageNative]::QueryHeldSecurityDescriptor($Handle),0)
    $trusted = @('S-1-5-18','S-1-5-32-544')
    if ($sd.Owner.Value -cnotin $trusted -or $null -eq $sd.DiscretionaryAcl) { throw 'ERR_G3_EVIDENCE' }
    foreach ($ace in $sd.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback -or
            $ace.AceType -notin @('AccessAllowed','AccessDenied')) { throw 'ERR_G3_EVIDENCE' }
        # Other users may create siblings at the drive root, but may not
        # delete children or change who controls the root.
        if ($ace.AceType -eq 'AccessAllowed' -and -not ($ace.AceFlags -band 'InheritOnly') -and
            $ace.SecurityIdentifier.Value -cnotin $trusted -and ($ace.AccessMask -band 0x500C0040)) {
            throw 'ERR_G3_EVIDENCE'
        }
    }
}

function Open-G3LaunchDirectory([string]$Directory,[string]$Volume,[string]$OwnerSid,[string]$AuthoritySid,[switch]$Create) {
    if ($Create -and [ArxG3StorageNative]::IsConfirmedAbsentLeaf($Directory)) {
        $acl = New-G3LaunchAcl $OwnerSid $AuthoritySid -Directory
        try { [ArxG3StorageNative]::CreateFreshDirectory($Directory,$acl.GetSecurityDescriptorBinaryForm()) }
        catch {
            $cause = $_.Exception.GetBaseException()
            if ($cause -isnot [ComponentModel.Win32Exception] -or $cause.NativeErrorCode -ne 183) { throw }
            # A concurrent create is usable only after the same held readback.
        }
    }
    if ([ArxG3StorageNative]::IsConfirmedAbsentLeaf($Directory)) { throw 'ERR_G3_OWNER_NOT_STARTED' }
    $handle = [ArxG3StorageNative]::OpenHeldDirGuard($Directory)
    try {
        Assert-G3LaunchFacts $handle ($Volume + $Directory.Substring(3)) -Directory
        Assert-G3LaunchAcl ([ArxG3StorageNative]::QueryHeldSecurityDescriptor($handle)) $OwnerSid $AuthoritySid -Directory
        $handle
    } catch { $handle.Dispose(); throw }
}

function Read-G3LaunchText([IO.FileStream]$File,[int]$Limit) {
    if ($File.Length -gt $Limit) { throw 'ERR_G3_EVIDENCE' }
    $bytes = [byte[]]::new($File.Length)
    $File.ReadExactly($bytes)
    [Text.UTF8Encoding]::new($false,$true).GetString($bytes)
}

function Open-G3OwnerLock($Pins,[string]$Directory,[string]$Volume,[string]$AuthoritySid) {
    $path = [IO.Path]::Combine($Directory,'owner.lock')
    $owner = $Pins.action -ceq 'Owner'
    $acl = New-G3LaunchAcl $Pins.owner $AuthoritySid
    if (-not $owner -and [ArxG3StorageNative]::IsConfirmedAbsentLeaf($path)) {
        throw 'ERR_G3_OWNER_NOT_STARTED'
    }
    try {
        $file = if ($owner) {
            [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($path),'CreateNew','Read,Write','None',4096,'None',$acl)
        } else { [IO.FileStream]::new($path,'Open','Read','None') }
    } catch [IO.IOException] {
        switch ($_.Exception.HResult -band 0xffff) {
            32 { throw 'ERR_G3_LAUNCH_BUSY' }
            { $_ -in @(80,183) } { throw 'ERR_G3_OWNER_CLAIMED' }
            default { throw }
        }
    }
    try {
        Assert-G3LaunchFacts $file.SafeFileHandle ($Volume + $path.Substring(3))
        Assert-G3LaunchAcl ([ArxG3StorageNative]::QueryHeldSecurityDescriptor($file.SafeFileHandle)) $Pins.owner $AuthoritySid
        if ([Environment]::TickCount64 -ge $Pins.notAfter) { throw 'ERR_G3_LAUNCH_STALE' }
        $header = "attempt=$($Pins.attempt) layout=$($Pins.layout) "
        if ($owner) {
            $process = [Diagnostics.Process]::GetCurrentProcess()
            try { $identity = $header + "pid=$PID start=$($process.StartTime.ToUniversalTime().Ticks)" }
            finally { $process.Dispose() }
            $file.Write([Text.Encoding]::UTF8.GetBytes($identity))
            $file.Flush($true)
        } else {
            # Validate and check the original identity with the same exclusive
            # file handle that remains held through the Restore command.
            $identity = [regex]::Match((Read-G3LaunchText $file 256),
                '\A' + [regex]::Escape($header) + 'pid=([1-9][0-9]{0,9}) start=([1-9][0-9]{0,18})\z')
            if (-not $identity.Success) { throw 'ERR_G3_EVIDENCE' }
            switch (Get-G3ExactProcessState ([int]$identity.Groups[1].Value) ([long]$identity.Groups[2].Value)) {
                'Absent' { }
                'Running' { throw 'ERR_G3_LAUNCH_ACTIVE' }
                default { throw 'ERR_G3_LAUNCH_INCONCLUSIVE' }
            }
        }
        $file
    } catch { $file.Dispose(); throw }
}

function Read-G3LaunchMarkers([string]$Path,[string]$LaunchId,[string]$Attempt,[string]$LayoutHash,[string]$OwnerSid,
    [string]$AuthoritySid = 'S-1-5-32-544') {
    $rows = [Collections.Generic.List[hashtable]]::new()
    try {
        if ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) { throw 'ERR_G3_EVIDENCE' }
        $file = [IO.FileStream]::new($Path,'Open','Read','ReadWrite')
    } catch [IO.FileNotFoundException] { return ,$rows }
    catch [IO.DirectoryNotFoundException] { return ,$rows }
    try {
        Assert-G3LaunchAcl ([IO.FileSystemAclExtensions]::GetAccessControl($file).GetSecurityDescriptorBinaryForm()) $OwnerSid $AuthoritySid
        $lines = (Read-G3LaunchText $file 65536).Split("`n")
    } finally { $file.Dispose() }

    # Ignore a partial final line and authenticate the attempt, layout, action
    # and launch before accepting any of its progress rows.
    $stamp = '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z'
    if ($lines.Count -lt 2) { return ,$rows }
    $started = [regex]::Match($lines[0], "\A$stamp G3_LAUNCH_STARTED (?<detail>pid=(?<pid>[1-9][0-9]{0,9}) start=(?<start>[1-9][0-9]{0,18}) " +
        "launch=$LaunchId) attempt=$Attempt layout=$LayoutHash action=(?<action>Owner|Restore|RouteApply|RouteRecover)\z")
    if (-not $started.Success) { throw 'ERR_G3_MARKER_SCHEMA' }
    $rows.Add(@{ Token = 'G3_LAUNCH_STARTED'; Detail = $started.Groups['detail'].Value
        ProcessId = [int]$started.Groups['pid'].Value; StartTicks = [long]$started.Groups['start'].Value
        Action = $started.Groups['action'].Value })
    for ($i = 1; $i -lt $lines.Count - 1; $i++) {
        $m = [regex]::Match($lines[$i], "\A$stamp (?<token>G3_[A-Za-z0-9_]+)(?: (?<detail>expiry=$($stamp.Replace('\.[0-9]{3}', ''))|plan=[0-9a-f]{64} boot=[0-9a-f]{8} created=[0-9]{1,19} expires=[0-9]{1,19} row=[0-9a-f]{64}|$G3RouteSelectionDetail|OK|ERR_[A-Z0-9_]+))?\z")
        if (-not $m.Success -or $m.Groups['token'].Value -ceq 'G3_LAUNCH_STARTED' -or $rows[-1].Token -ceq 'G3_LAUNCH_EXIT') {
            throw 'ERR_G3_MARKER_SCHEMA'
        }
        $detail = $m.Groups['detail'].Value
        if ($detail.StartsWith('if=') -and
            ($m.Groups['token'].Value -cne 'G3_ROUTE_APPLIED' -or $rows[0].Action -cne 'RouteApply')) {
            throw 'ERR_G3_MARKER_SCHEMA'
        }
        if ($m.Groups['token'].Value -ceq 'G3_LAUNCH_EXIT' -and $detail -cnotmatch '\A(?:OK|ERR_[A-Z0-9_]+)\z') {
            throw 'ERR_G3_MARKER_SCHEMA'
        }
        $rows.Add(@{ Token = $m.Groups['token'].Value; Detail = $detail })
    }
    ,$rows
}

function Write-G3LaunchMarker([IO.FileStream]$File,[string]$Line) {
    $utc = [DateTime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'",[Globalization.CultureInfo]::InvariantCulture)
    $bytes = [Text.Encoding]::UTF8.GetBytes("$utc $Line`n")
    if ($File.Position + $bytes.Length -gt 65536) { throw 'ERR_G3_EVIDENCE' }
    $File.Write($bytes)
    $File.Flush($true)
}

function Open-G3RouteLock($Pins,[string]$Directory,[string]$Volume,[string]$AuthoritySid) {
    $path = [IO.Path]::Combine($Directory,'route.lock')
    $acl = New-G3LaunchAcl $Pins.owner $AuthoritySid
    try {
        $file = [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($path),'OpenOrCreate','Read,Write','None',4096,'None',$acl)
    } catch [IO.IOException] {
        if (($_.Exception.HResult -band 0xffff) -eq 32) { throw 'ERR_G3_LAUNCH_BUSY' }
        throw
    }
    try {
        Assert-G3LaunchFacts $file.SafeFileHandle ($Volume + $path.Substring(3))
        Assert-G3LaunchAcl ([ArxG3StorageNative]::QueryHeldSecurityDescriptor($file.SafeFileHandle)) $Pins.owner $AuthoritySid
        $file
    } catch { $file.Dispose(); throw }
}

function Invoke-G3ElevatedSession($Pins,[string]$Directory,[string]$Volume,[string]$AuthoritySid) {
    $guard = Open-G3LaunchDirectory $Directory $Volume $Pins.owner $AuthoritySid -Create:($Pins.action -cin @('Owner','RouteApply'))
    try {
        $acl = New-G3LaunchAcl $Pins.owner $AuthoritySid
        $path = [IO.Path]::Combine($Directory,"$($Pins.nonce).markers")
        $markers = [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($path),'CreateNew','Read,Write','Read',4096,'None',$acl)
        try {
            Assert-G3LaunchFacts $markers.SafeFileHandle ($Volume + $path.Substring(3))
            Assert-G3LaunchAcl ([ArxG3StorageNative]::QueryHeldSecurityDescriptor($markers.SafeFileHandle)) $Pins.owner $AuthoritySid
            $process = [Diagnostics.Process]::GetCurrentProcess()
            try { $start = $process.StartTime.ToUniversalTime().Ticks } finally { $process.Dispose() }
            Write-G3LaunchMarker $markers "G3_LAUNCH_STARTED pid=$PID start=$start launch=$($Pins.nonce) attempt=$($Pins.attempt) layout=$($Pins.layout) action=$($Pins.action)"
            $code = 'OK'
            $lock = $null
            try {
                if ($Pins.action -cin @('RouteApply','RouteRecover')) {
                    $lock = Open-G3RouteLock $Pins $Directory $Volume $AuthoritySid
                    $payload = { Invoke-G3RouteSession $Pins $Directory $Volume $AuthoritySid }
                } else {
                    if ([Environment]::TickCount64 -ge $Pins.notAfter) { throw 'ERR_G3_LAUNCH_STALE' }
                    $lock = Open-G3OwnerLock $Pins $Directory $Volume $AuthoritySid
                    $payload = [scriptblock]::Create($Pins.command)
                }
                & $payload *>&1 | ForEach-Object {
                    $line = [string]$_
                    [Console]::Out.WriteLine($line)
                    $selection = $Pins.action -ceq 'RouteApply' -and
                        $line -cmatch "\AG3_ROUTE_APPLIED $G3RouteSelectionDetail\z"
                    if ($selection -or $line -cmatch '\AG3_(?!LAUNCH_)[A-Za-z0-9_]+(?: expiry=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z| plan=[0-9a-f]{64} boot=[0-9a-f]{8} created=[0-9]{1,19} expires=[0-9]{1,19} row=[0-9a-f]{64})?\z') {
                        Write-G3LaunchMarker $markers $line
                    }
                }
            } catch {
                $match = [regex]::Match($_.Exception.Message,'\bERR_[A-Z0-9_]+\b')
                $code = if ($match.Success) { $match.Value } else { 'ERR_G3_LAUNCH_PAYLOAD' }
            } finally {
                try { Write-G3LaunchMarker $markers "G3_LAUNCH_EXIT $code" }
                finally { if ($null -ne $lock) { $lock.Dispose() } }
            }
            if ($code -cne 'OK') { throw $code }
        } finally { $markers.Dispose() }
    } finally { $guard.Dispose() }
}

if ($null -eq $LaunchSpec) { return }
if (-not (Test-G3LaunchElevated)) { throw 'ERR_G3_TOKEN_ELEVATION' }
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne $LaunchSpec.owner) { throw 'ERR_G3_OWNER_TOKEN' }
if ($LaunchSpec.action -cnotin @('Owner','Restore','RouteApply','RouteRecover') -or $LaunchSpec.nonce -cnotmatch '\A[0-9a-f]{32}\z' -or
    $LaunchSpec.layout -cnotmatch '\A[0-9a-f]{64}\z') { throw 'ERR_G3_LAUNCH_INPUT' }

$directory = Get-G3LaunchEvidenceDir $LaunchSpec.attempt
. (Read-BundleScript $LaunchSpec.native $LaunchSpec.nativeHash)
if ($LaunchSpec.action -cin @('RouteApply','RouteRecover')) {
    . (Read-BundleScript $LaunchSpec.route.script $LaunchSpec.route.scriptHash)
    Initialize-G3RouteClock
}
$volume = [ArxG3StorageNative]::ResolveFixedDriveGuid('D:\')
$drive = [ArxG3StorageNative]::OpenHeldDirGuard('D:\')
try {
    Assert-G3LaunchDrive $drive $volume
    Invoke-G3ElevatedSession $LaunchSpec $directory $volume 'S-1-5-32-544'
} finally { $drive.Dispose() }
