#Requires -Version 7.4
# Medium-integrity launcher for the G3 owner elevation steps. Each launch is one click-only
# `Start-Process -Verb RunAs` of %SystemRoot%\System32\cmd.exe /d, which clears .NET
# startup-hook, profiler and diagnostics variables before it starts the trusted pwsh with
# -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned and a small -EncodedCommand.
# That stage hash-checks one wrapper file and runs its held bytes. The wrapper pins the
# module path, PATH and working directory to administrator-only locations, takes an elevated
# per-class lock and runs either the exact generated Owner/Restore line or the hash-pinned
# g3-route-drift.ps1. It writes G3_* progress to <launch>.markers, owned by Administrators
# and writable only by SYSTEM and Administrators, which the agent authenticates at Medium.
# No elevated window reads input. Live use is unverified on real hardware.
[CmdletBinding()]
param(
    [ValidateSet('Owner','Restore','RouteApply','RouteRecover','Watch','Signal')][string]$Action,
    [ValidatePattern('^[0-9a-f]{16}$')][string]$Attempt,
    [ValidatePattern('^[0-9a-f]{64}$')][string]$LayoutSha256,
    [string]$ExpectedCommand,
    [string]$RoutePlan,
    [string]$RoutePlanSha256,
    [string]$RouteScriptSha256,
    [string]$Mailbox,
    [string]$CaptureRequestSha256,
    [string]$Launch,
    [string]$Marker,
    [ValidateRange(1,14400)][int]$TimeoutSeconds = 600,
    [ValidateSet('observed','abort')][string]$Signal
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$G3LaunchStartSeconds = 60
$G3OwnerUacMs = 600000
$G3EvidenceOwner = 'S-1-5-32-544'
$G3LaunchClasses = @{ Owner = 'owner'; Restore = 'owner'; RouteApply = 'route'; RouteRecover = 'route' }
$G3SanitizedVariables = @('DOTNET_STARTUP_HOOKS','DOTNET_ADDITIONAL_DEPS','DOTNET_SHARED_STORE','DOTNET_DiagnosticPorts',
    'DOTNET_ROOT','DOTNET_ROOT_X64','CORECLR_ENABLE_PROFILING','CORECLR_PROFILER','CORECLR_PROFILER_PATH',
    'CORECLR_PROFILER_PATH_64','CORECLR_PROFILER_PATH_32','COR_ENABLE_PROFILING','COR_PROFILER','COR_PROFILER_PATH',
    'COMPlus_DiagnosticPorts','PSModulePath')

function Get-G3LaunchSha256([byte[]]$Bytes) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}

function Assert-G3NoReparseChain([string]$Path) {
    if (-not [IO.Path]::IsPathFullyQualified($Path) -or $Path.StartsWith('\\') -or $Path -match '\\\.\.?(\\|$)') {
        throw 'ERR_G3_LAUNCH_PATH'
    }
    $p = [IO.Path]::GetFullPath($Path)
    while ($p) {
        if (([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'ERR_G3_LAUNCH_PATH' }
        $p = [IO.Path]::GetDirectoryName($p)
    }
}

function Read-G3LaunchBytes([string]$Path,[int]$Max) {
    try { Assert-G3NoReparseChain $Path } catch { throw 'ERR_G3_LAUNCH_PATH' }
    $f = [IO.FileStream]::new($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if ($f.Length -lt 2 -or $f.Length -gt $Max) { throw 'ERR_G3_FILE_BOUND' }
        $b = [byte[]]::new($f.Length)
        $f.ReadExactly($b)
        ,$b
    } finally { $f.Dispose() }
}

function Get-G3LaunchFunctions([byte[]]$Bytes,[string[]]$Names) {
    # Parses verified bytes and returns only the named function definitions.
    $tokens = $null
    $errors = $null
    $text = [Text.UTF8Encoding]::new($false,$true).GetString($Bytes)
    $ast = [Management.Automation.Language.Parser]::ParseInput($text,[ref]$tokens,[ref]$errors)
    if ($errors.Count) { throw 'ERR_G3_LAUNCH_SCRIPT_PARSE' }
    $out = foreach ($name in $Names) {
        $node = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name },$true)
        if ($null -eq $node) { throw 'ERR_G3_LAUNCH_SCRIPT_PARSE' }
        $node.Extent.Text
    }
    $out -join "`n"
}

# --- Evidence shared verbatim with g3-route-drift.ps1 (the tests compare the text). ---------
function Test-G3EvidenceSecurity([byte[]]$Sd,[string]$OwnerSid) {
    # Lifecycle evidence must be owned by the elevated writer and writable only by SYSTEM
    # and Administrators. A Medium token cannot create a file owned by Administrators.
    try { $raw = [Security.AccessControl.RawSecurityDescriptor]::new($Sd,0) } catch { return $false }
    if ($null -eq $raw.Owner -or $raw.Owner.Value -cne $OwnerSid -or $null -eq $raw.DiscretionaryAcl -or
        -not ($raw.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)) { return $false }
    foreach ($ace in $raw.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback) { return $false }
        if ($ace.AceType -eq [Security.AccessControl.AceType]::AccessAllowed -and ($ace.AccessMask -band 0x500D0156) -and
            $ace.SecurityIdentifier.Value -cnotin @('S-1-5-18','S-1-5-32-544')) { return $false }
    }
    $true
}

function ConvertFrom-G3MarkerText([string]$Text,[string]$Nonce) {
    # Only newline-terminated lines count. A partially written tail is ignored until complete.
    $grammar = '\A(?<utc>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z) (?<token>G3_[A-Za-z0-9_]+)(?: (?<detail>pid=[0-9]{1,10} start=[0-9]{1,19} launch=[0-9a-f]{32}|expiry=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z|plan=[0-9a-f]{64} boot=[0-9]{1,19} tick=[0-9]{1,19}|OK|ERR_[A-Z0-9_]+))?\z'
    $rows = [Collections.Generic.List[hashtable]]::new()
    if ([string]::IsNullOrEmpty($Text)) { return ,$rows }
    if ($Text.Length -gt 65536) { throw 'ERR_G3_MARKER_SCHEMA' }
    $lines = $Text.Split("`n")
    for ($i = 0; $i -lt $lines.Count - 1; $i++) {
        $m = [regex]::Match($lines[$i],$grammar)
        if (-not $m.Success) { throw 'ERR_G3_MARKER_SCHEMA' }
        $rows.Add(@{ Utc = $m.Groups['utc'].Value; Token = $m.Groups['token'].Value
            Detail = if ($m.Groups['detail'].Success) { $m.Groups['detail'].Value } else { '' } })
    }
    if ($rows.Count -gt 0 -and ($rows[0].Token -cne 'G3_LAUNCH_STARTED' -or $rows[0].Detail -cnotmatch "\Apid=[0-9]+ start=[0-9]+ launch=$Nonce\z")) {
        throw 'ERR_G3_MARKER_SCHEMA'
    }
    for ($i = 1; $i -lt $rows.Count; $i++) {
        if ($rows[$i].Token -ceq 'G3_LAUNCH_STARTED' -or $rows[$i - 1].Token -ceq 'G3_LAUNCH_EXIT') { throw 'ERR_G3_MARKER_SCHEMA' }
    }
    ,$rows
}

function Read-G3HeldEvidence([string]$Path,[int]$Max) {
    # Returns the text and the security descriptor of the same open handle.
    if (([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'ERR_G3_EVIDENCE' }
    $f = [IO.FileStream]::new($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
    try {
        if ($f.Length -gt $Max) { throw 'ERR_G3_EVIDENCE' }
        $sd = [IO.FileSystemAclExtensions]::GetAccessControl($f).GetSecurityDescriptorBinaryForm()
        $b = [byte[]]::new($f.Length)
        $f.ReadExactly($b)
        @{ Text = [Text.UTF8Encoding]::new($false,$true).GetString($b); Sd = $sd }
    } finally { $f.Dispose() }
}
# ---------------------------------------------------------------------------------------------

function Get-G3LaunchContext([string]$Root,[string]$Attempt,[string]$LayoutSha256) {
    $layoutBytes = Read-G3LaunchBytes "$Root\private\layout.json" 16384
    if ((Get-G3LaunchSha256 $layoutBytes) -cne $LayoutSha256) { throw 'ERR_G3_LAYOUT_HASH' }
    try {
        $layout = [Text.UTF8Encoding]::new($false,$true).GetString($layoutBytes) | ConvertFrom-Json -AsHashtable -Depth 8
        $pin = $layout.scripts['g3-stage.ps1']
        $ownerSid = $layout.owner_sid
    } catch { throw 'ERR_G3_SCHEMA' }
    if ($layout.attempt -cne $Attempt -or $pin -isnot [string] -or $pin -cnotmatch '^[0-9a-f]{64}$' -or
        $ownerSid -isnot [string] -or $ownerSid -cnotmatch '\AS-1-(5-21|12-1)(-[0-9]+){3,}\z') { throw 'ERR_G3_SCHEMA' }
    $entry = "$Root\g3-stage.ps1"
    $stageBytes = Read-G3LaunchBytes $entry 262144
    if ((Get-G3LaunchSha256 $stageBytes) -cne $pin) { throw 'ERR_G3_SCRIPT_HASH' }
    $factory = [scriptblock]::Create("param(`$Attempt,`$LayoutSha256,`$Entry,`$EntryHash,`$Mode)`n" +
        (Get-G3LaunchFunctions $stageBytes @('Get-G3BootstrapCommand')) + "`nGet-G3BootstrapCommand `$Entry `$EntryHash `$Mode")
    @{ Root = $Root; Attempt = $Attempt; LayoutSha256 = $LayoutSha256; Entry = $entry; EntryHash = $pin; Factory = $factory; OwnerSid = $ownerSid }
}

function Get-G3GeneratedCommand($Context,[string]$Mode) {
    $line = [string](& $Context.Factory $Context.Attempt $Context.LayoutSha256 $Context.Entry $Context.EntryHash $Mode)
    Assert-G3LaunchCommandText $line
    $line
}

function Assert-G3LaunchCommandText([string]$Command) {
    if ([string]::IsNullOrEmpty($Command) -or $Command.Length -gt 8192 -or $Command -cmatch '[^\x20-\x7e]') {
        throw 'ERR_G3_LAUNCH_COMMAND'
    }
}

function Resolve-G3OwnerCommand($Context,[string]$ExpectedCommand) {
    # The printed Prepare line must match the reviewed generator for this exact attempt.
    $generated = Get-G3GeneratedCommand $Context 'Owner'
    if ($ExpectedCommand -cne $generated) { throw 'ERR_G3_LAUNCH_COMMAND' }
    $generated
}

function Resolve-G3RestoreCommand($Context) {
    # Restore and the Status gate are regenerated with their pins and must equal the stored lines.
    $restore = Get-G3GeneratedCommand $Context 'Restore'
    $status = Get-G3GeneratedCommand $Context 'Status'
    $bytes = Read-G3LaunchBytes "$($Context.Root)\private\commands.json" 65536
    try { $commands = [Text.UTF8Encoding]::new($false,$true).GetString($bytes) | ConvertFrom-Json -AsHashtable -Depth 2 }
    catch { throw 'ERR_G3_SCHEMA' }
    $keys = @('Stage','Test','Status','Recover','Restore')
    if ($commands -isnot [Collections.IDictionary] -or $commands.Count -ne $keys.Count) { throw 'ERR_G3_SCHEMA' }
    foreach ($k in $keys) { if ($k -cnotin $commands.Keys -or $commands[$k] -isnot [string]) { throw 'ERR_G3_SCHEMA' } }
    if ($commands.Restore -cne $restore -or $commands.Status -cne $status) { throw 'ERR_G3_LAUNCH_COMMAND' }
    @{ Restore = $restore; Status = $status }
}

function ConvertTo-G3SingleQuoted([string]$Value) {
    if ($Value -cmatch "[^\x20-\x7e]") { throw 'ERR_G3_LAUNCH_COMMAND' }
    "'" + $Value.Replace("'","''") + "'"
}

function New-G3ElevatedWrapper([string]$LaunchDir,[string]$Nonce,[string]$Class,[string]$Command,[long]$NotAfterTick,[string]$EvidenceOwner) {
    Assert-G3LaunchCommandText $Command
    if ($Nonce -cnotmatch '\A[0-9a-f]{32}\z') { throw 'ERR_G3_LAUNCH_NONCE' }
    if ($Class -cnotin @('owner','route') -or $EvidenceOwner -cnotmatch '\AS-1-[0-9-]+\z') { throw 'ERR_G3_LAUNCH_COMMAND' }
    $template = @'
$ErrorActionPreference = 'Stop'
foreach ($g3LaunchName in @(@SANITIZED@)) {
    if ($g3LaunchName -cne 'PSModulePath' -and $null -ne [Environment]::GetEnvironmentVariable($g3LaunchName)) { exit 5 }
}
if ([Environment]::GetEnvironmentVariable('DOTNET_EnableDiagnostics') -cne '0') { exit 5 }
$g3LaunchSystem = [Environment]::SystemDirectory
$env:PSModulePath = $PSHOME + '\Modules;' + $g3LaunchSystem + '\WindowsPowerShell\v1.0\Modules'
$env:PATH = $g3LaunchSystem + ';' + $g3LaunchSystem + '\Wbem;' + $g3LaunchSystem + '\WindowsPowerShell\v1.0;' + $PSHOME
$env:PATHEXT = '.COM;.EXE'
Set-Location -LiteralPath $PSHOME
$g3LaunchDir = @DIR@
$g3LaunchWalk = $g3LaunchDir
while ($g3LaunchWalk) {
    if (([IO.File]::GetAttributes($g3LaunchWalk) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { exit 3 }
    $g3LaunchWalk = [IO.Path]::GetDirectoryName($g3LaunchWalk)
}
$g3LaunchSecurity = [Security.AccessControl.FileSecurity]::new()
$g3LaunchSecurity.SetOwner([Security.Principal.SecurityIdentifier]::new('@EVIDENCEOWNER@'))
$g3LaunchSecurity.SetAccessRuleProtection($true,$false)
foreach ($g3LaunchSid in @('S-1-5-18','S-1-5-32-544')) {
    $g3LaunchSecurity.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.SecurityIdentifier]::new($g3LaunchSid),'FullControl','Allow'))
}
$g3LaunchSecurity.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent().User,'Read','Allow'))
$g3LaunchStream = [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($g3LaunchDir + '\@NONCE@.markers'),
    [IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::Write,[IO.FileShare]::Read,4096,[IO.FileOptions]::None,$g3LaunchSecurity)
$g3LaunchWriter = [IO.StreamWriter]::new($g3LaunchStream,[Text.UTF8Encoding]::new($false))
$g3LaunchMark = {
    param([string]$Token)
    $g3LaunchWriter.Write([DateTime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'",[Globalization.CultureInfo]::InvariantCulture) + ' ' + $Token + "`n")
    $g3LaunchWriter.Flush()
    $g3LaunchStream.Flush($true)
}
$g3LaunchExit = 'ERR_G3_LAUNCH_PAYLOAD'
$g3LaunchLock = $null
try {
    & $g3LaunchMark ('G3_LAUNCH_STARTED pid=' + $PID + ' start=' + [Diagnostics.Process]::GetCurrentProcess().StartTime.ToUniversalTime().Ticks + ' launch=@NONCE@')
    try {
        $g3LaunchLock = [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($g3LaunchDir + '\g3-@CLASS@.lock'),
            [IO.FileMode]::OpenOrCreate,[Security.AccessControl.FileSystemRights]::Read,[IO.FileShare]::None,1,[IO.FileOptions]::None,$g3LaunchSecurity)
    } catch { throw 'ERR_G3_LAUNCH_BUSY' }
    if ([Environment]::TickCount64 -gt @NOTAFTER@) { throw 'ERR_G3_LAUNCH_STALE' }
    $g3LaunchCommand = @COMMAND@
    & ([scriptblock]::Create($g3LaunchCommand)) *>&1 | ForEach-Object {
        $g3LaunchLine = [string]$_
        [Console]::Out.WriteLine($g3LaunchLine)
        if ($g3LaunchLine -cmatch '\AG3_[A-Za-z0-9_]+(?: (?:expiry=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z|plan=[0-9a-f]{64} boot=[0-9]{1,19} tick=[0-9]{1,19}))?\z' -and
            $g3LaunchLine -cnotmatch '\AG3_LAUNCH_') { & $g3LaunchMark $g3LaunchLine }
    }
    $g3LaunchExit = 'OK'
} catch {
    $g3LaunchCode = [regex]::Match([string]$_.Exception.Message,'\bERR_[A-Z0-9_]+\b')
    if ($g3LaunchCode.Success) { $g3LaunchExit = $g3LaunchCode.Value }
    [Console]::Out.WriteLine($g3LaunchExit)
} finally {
    & $g3LaunchMark ('G3_LAUNCH_EXIT ' + $g3LaunchExit)
    $g3LaunchWriter.Dispose()
    if ($null -ne $g3LaunchLock) { $g3LaunchLock.Dispose() }
}
if ($g3LaunchExit -cne 'OK') { exit 1 }
exit 0
'@
    $names = ($G3SanitizedVariables | ForEach-Object { "'$_'" }) -join ','
    $template.Replace('@SANITIZED@',$names).Replace('@DIR@',(ConvertTo-G3SingleQuoted $LaunchDir)).Replace('@NONCE@',$Nonce).
        Replace('@CLASS@',$Class).Replace('@EVIDENCEOWNER@',$EvidenceOwner).Replace('@NOTAFTER@',[string]$NotAfterTick).
        Replace('@COMMAND@',(ConvertTo-G3SingleQuoted $Command))
}

function New-G3StageOne([string]$WrapperPath,[string]$WrapperSha256) {
    if ($WrapperPath -cnotmatch '\A[A-Za-z]:\\[A-Za-z0-9_.\\-]+\z' -or $WrapperSha256 -cnotmatch '\A[0-9a-f]{64}\z') { throw 'ERR_G3_LAUNCH_COMMAND' }
    # Uses no cmdlets, so nothing autoloads before the wrapper pins the module path.
    ('$ErrorActionPreference=''Stop'';$p=''{0}'';if(([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) -ne 0){{exit 4}};' +
        '$f=[IO.FileStream]::new($p,''Open'',''Read'',''Read'');try{{if($f.Length -lt 2 -or $f.Length -gt 131072){{exit 4}};' +
        '$b=[byte[]]::new($f.Length);$f.ReadExactly($b)}}finally{{$f.Dispose()}};' +
        'if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)).ToLowerInvariant() -cne ''{1}''){{exit 4}};' +
        '& ([scriptblock]::Create([Text.UTF8Encoding]::new($false,$true).GetString($b)));exit $LASTEXITCODE') -f $WrapperPath,$WrapperSha256
}

function Get-G3ElevatedLaunch([string]$Cmd,[string]$Pwsh,[string]$StageOne) {
    # cmd.exe is native, so the .NET variables are cleared before any managed code runs.
    # /d skips the per-user AutoRun command. The line holds no cmd metacharacters outside quotes.
    if ($Pwsh -cnotmatch '\A[A-Za-z]:\\[A-Za-z0-9 _.()\\-]+\z' -or $Cmd -cnotmatch '\A[A-Za-z]:\\[A-Za-z0-9 _.()\\-]+\z') {
        throw 'ERR_G3_LAUNCH_PWSH'
    }
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($StageOne))
    $clears = ($G3SanitizedVariables | ForEach-Object { "set `"$_=`"" }) -join ' & '
    $line = $clears + ' & set "DOTNET_EnableDiagnostics=0" & set "COMPlus_EnableDiagnostics=0" & "' + $Pwsh +
        '" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -EncodedCommand ' + $encoded
    $arguments = '/d /s /c "' + $line + '"'
    if ($arguments.Length -gt 8000) { throw 'ERR_G3_LAUNCH_TOO_LONG' }
    @{ FilePath = $Cmd; Arguments = $arguments }
}

function Assert-G3TrustedPwsh([string]$Path,[string]$ProgramFiles) {
    if ([string]::IsNullOrEmpty($Path) -or -not [IO.Path]::IsPathFullyQualified($Path) -or
        [IO.Path]::GetFileName($Path) -cne 'pwsh.exe' -or
        -not $Path.StartsWith("$ProgramFiles\PowerShell\",[StringComparison]::OrdinalIgnoreCase)) { throw 'ERR_G3_LAUNCH_PWSH' }
    try { Assert-G3NoReparseChain $Path } catch { throw 'ERR_G3_LAUNCH_PWSH' }
    $Path
}

function Start-G3Elevated($Ops,$Launch) {
    try { & $Ops.StartElevated $Launch.FilePath $Launch.Arguments }
    catch {
        $e = $_.Exception
        while ($null -ne $e) {
            if ($e -is [ComponentModel.Win32Exception] -and $e.NativeErrorCode -eq 1223) { throw 'ERR_G3_UAC_DENIED' }
            $e = $e.InnerException
        }
        throw 'ERR_G3_LAUNCH_FAILED'
    }
}

function Read-G3LaunchMarkers($Ops,[string]$Path,[string]$Nonce) {
    # Absent evidence reads as no rows. Present evidence must be elevated-owned and protected.
    $evidence = & $Ops.ReadEvidence $Path
    if ($null -eq $evidence) { return ,([Collections.Generic.List[hashtable]]::new()) }
    if (-not (Test-G3EvidenceSecurity $evidence.Sd $G3EvidenceOwner)) { throw 'ERR_G3_EVIDENCE' }
    ConvertFrom-G3MarkerText $evidence.Text $Nonce
}

function Get-G3LaunchIdentity($Rows) {
    if ($Rows.Count -eq 0) { return $null }
    $m = [regex]::Match($Rows[0].Detail,'\Apid=([0-9]+) start=([0-9]+) launch=')
    @{ Pid = [int]$m.Groups[1].Value; StartTicks = [long]$m.Groups[2].Value }
}

function Get-G3LaunchState($Rows,[string]$ProcessState,[string]$Target,[bool]$StartExpired) {
    # Pure decision over authenticated markers and the exact launch-process state.
    if ($Rows.Count -eq 0) {
        if ($StartExpired) { throw 'ERR_G3_LAUNCH_NO_START' }
        return @{ State = 'Waiting'; Detail = '' }
    }
    foreach ($row in $Rows) {
        if ($row.Token -ceq $Target) {
            if ($Target -ceq 'G3_LAUNCH_EXIT' -and $row.Detail -cne 'OK') { throw $row.Detail }
            return @{ State = 'Reached'; Detail = $row.Detail }
        }
    }
    $last = $Rows[$Rows.Count - 1]
    if ($last.Token -ceq 'G3_LAUNCH_EXIT') {
        if ($last.Detail -ceq 'OK') { throw 'ERR_G3_MARKER_MISSING' }
        throw $last.Detail
    }
    if ($ProcessState -ceq 'Absent') { throw 'ERR_G3_LAUNCH_LOST' }
    @{ State = 'Waiting'; Detail = $ProcessState }
}

function Get-G3LaunchProcessState($Ops,$Rows) {
    $id = Get-G3LaunchIdentity $Rows
    if ($null -eq $id) { return 'Absent' }
    try { [string](& $Ops.ProcessState $id.Pid $id.StartTicks) } catch { 'Inconclusive' }
}

function Wait-G3LaunchMarker($Ops,[string]$LaunchDir,[string]$Nonce,[string]$Target,[int]$TimeoutSeconds,[int]$StartSeconds) {
    if ($Target -cnotmatch '\AG3_[A-Za-z0-9_]+\z') { throw 'ERR_G3_MARKER_TARGET' }
    if ($Nonce -cnotmatch '\A[0-9a-f]{32}\z') { throw 'ERR_G3_LAUNCH_NONCE' }
    $path = "$LaunchDir\$Nonce.markers"
    $begin = [long](& $Ops.Tick)
    while ($true) {
        $rows = Read-G3LaunchMarkers $Ops $path $Nonce
        $process = Get-G3LaunchProcessState $Ops $rows
        if ($process -ceq 'Absent') { $rows = Read-G3LaunchMarkers $Ops $path $Nonce }
        $elapsed = ([long](& $Ops.Tick) - $begin) / 1000.0
        $state = Get-G3LaunchState $rows $process $Target ($elapsed -ge $StartSeconds)
        if ($state.State -ceq 'Reached') { return $state }
        if ($elapsed -ge $TimeoutSeconds) { throw 'ERR_G3_LAUNCH_TIMEOUT' }
        & $Ops.Sleep 2000
    }
}

function Get-G3LaunchRecords($Ops,[string]$LaunchDir) {
    # Records are Medium-written progress notes. Elevated evidence and locks are authoritative.
    foreach ($path in @(& $Ops.ListLaunchRecords $LaunchDir)) {
        $leaf = [regex]::Match([IO.Path]::GetFileName($path),'\A([0-9a-f]{32})\.launch\.json\z')
        if (-not $leaf.Success) { throw 'ERR_G3_LAUNCH_RECORD' }
        try { $record = (& $Ops.ReadRecordText $path) | ConvertFrom-Json -AsHashtable -Depth 2 } catch { throw 'ERR_G3_LAUNCH_RECORD' }
        if ($record -isnot [Collections.IDictionary] -or $record.nonce -cne $leaf.Groups[1].Value) { throw 'ERR_G3_LAUNCH_RECORD' }
        $record
    }
}

function Assert-G3NoLiveLaunch($Ops,[string]$LaunchDir,[string[]]$Actions) {
    # Each earlier launch of these actions must have an authenticated exit or be proven gone
    # by the exact PID and start time it recorded. A launch with no evidence never ran: any
    # pending launch is excluded by the launcher lock held by the caller, and a late start
    # is refused by the elevated class lock.
    foreach ($record in @(Get-G3LaunchRecords $Ops $LaunchDir)) {
        if ($record.action -cnotin $Actions) { continue }
        $rows = Read-G3LaunchMarkers $Ops "$LaunchDir\$($record.nonce).markers" $record.nonce
        if ($rows.Count -eq 0 -or $rows[$rows.Count - 1].Token -ceq 'G3_LAUNCH_EXIT') { continue }
        switch (Get-G3LaunchProcessState $Ops $rows) {
            'Absent' { }
            'Running' { throw 'ERR_G3_LAUNCH_ACTIVE' }
            default { throw 'ERR_G3_LAUNCH_INCONCLUSIVE' }
        }
    }
}

function Assert-G3RestoreReady($Ops,[string]$Root,[string]$LaunchDir,[string]$StatusCommand) {
    Assert-G3NoLiveLaunch $Ops $LaunchDir @('Owner','Restore')
    if (-not (& $Ops.LeafExists "$Root\private\test-ended.json")) { throw 'ERR_G3_RECOVER_FIRST' }
    $status = try { [string](& $Ops.RunMedium $StatusCommand) } catch { 'Inconclusive' }
    if ($status -cne 'Absent') { throw 'ERR_G3_TEST_EXIT_UNCONFIRMED' }
}

function New-G3RouteCommand([hashtable]$Spec) {
    $s = $Spec
    if ($s.ScriptPath -cnotmatch '\A[A-Za-z]:\\[A-Za-z0-9_.\\ -]+\z' -or $s.ScriptSha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
        $s.PlanSha256 -cnotmatch '\A[0-9a-f]{64}\z' -or $s.Mode -cnotin @('Apply','Recover') -or
        $s.LaunchDir -cnotmatch '\A[A-Za-z]:\\[A-Za-z0-9_.\\-]+\z' -or $s.Nonce -cnotmatch '\A[0-9a-f]{32}\z' -or
        $s.OwnerSid -cnotmatch '\AS-1-[0-9-]+\z' -or $s.Mailbox -cnotmatch '\A(?:[A-Za-z]:\\[A-Za-z0-9_.\\-]+)?\z' -or
        $s.RequestSha256 -cnotmatch '\A(?:[0-9a-f]{64})?\z' -or $s.ApplyNonce -cnotmatch '\A(?:[0-9a-f]{32})?\z') { throw 'ERR_G3_LAUNCH_COMMAND' }
    $launcher = @'
& {
    $ErrorActionPreference = 'Stop';
    $p = '@SCRIPT@';
    if (([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'ERR_G3_ROUTE_SCRIPT_REPARSE' };
    $f = [IO.FileStream]::new($p,'Open','Read','Read');
    try {
        if ($f.Length -lt 2 -or $f.Length -gt 262144) { throw 'ERR_G3_ROUTE_SCRIPT_SIZE' };
        $b = [byte[]]::new($f.Length); $f.ReadExactly($b);
        if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)).ToLowerInvariant() -cne '@SHA@') { throw 'ERR_G3_ROUTE_SCRIPT_HASH' };
        & ([scriptblock]::Create([Text.UTF8Encoding]::new($false,$true).GetString($b))) -Mode @MODE@ -PlanBase64 '@PLAN@' -PlanSha256 @PLANSHA@ -LaunchDir '@DIR@' -Nonce @NONCE@ -OwnerSid @OWNER@ -ApplyNotAfterTick @APPLY@ -Mailbox '@MAILBOX@' -RequestSha256 '@REQUEST@' -ApplyNonce '@APPLYNONCE@'
    } finally { $f.Dispose() }
}
'@
    $launcher.Replace('@SCRIPT@',$s.ScriptPath).Replace('@SHA@',$s.ScriptSha256).Replace('@MODE@',$s.Mode).
        Replace('@PLAN@',[Convert]::ToBase64String([byte[]]$s.PlanBytes)).Replace('@PLANSHA@',$s.PlanSha256).Replace('@DIR@',$s.LaunchDir).
        Replace('@NONCE@',$s.Nonce).Replace('@OWNER@',$s.OwnerSid).Replace('@APPLY@',[string][long]$s.ApplyNotAfterTick).
        Replace('@MAILBOX@',$s.Mailbox).Replace('@REQUEST@',$s.RequestSha256).Replace('@APPLYNONCE@',$s.ApplyNonce) -replace '\r?\n\s*',' '
}

function Assert-G3RouteRecoverReady($Ops,[string]$LaunchDir,[string]$ApplyNonce,[string]$PlanSha256) {
    # Advisory Medium check. The elevated recovery re-reads the same authenticated evidence.
    if ($ApplyNonce -cnotmatch '\A[0-9a-f]{32}\z') { throw 'ERR_G3_LAUNCH_NONCE' }
    $record = @(Get-G3LaunchRecords $Ops $LaunchDir | Where-Object { $_.nonce -ceq $ApplyNonce })
    if ($record.Count -ne 1 -or $record[0].action -cne 'RouteApply') { throw 'ERR_G3_ROUTE_ATTRIBUTION' }
    $rows = Read-G3LaunchMarkers $Ops "$LaunchDir\$ApplyNonce.markers" $ApplyNonce
    if ($rows.Count -eq 0) { throw 'ERR_G3_ROUTE_NOT_STARTED' }
    if (@($rows | Where-Object { $_.Token -ceq 'G3_ROUTE_RESTORED' }).Count -ne 0) { throw 'ERR_G3_ROUTE_ALREADY_RESTORED' }
    $created = @($rows | Where-Object { $_.Token -ceq 'G3_ROUTE_CREATED' })
    if ($created.Count -ne 1 -or $created[0].Detail -cnotmatch "\Aplan=$PlanSha256 ") { throw 'ERR_G3_ROUTE_ATTRIBUTION' }
    if ($rows[$rows.Count - 1].Token -cne 'G3_LAUNCH_EXIT') {
        switch (Get-G3LaunchProcessState $Ops $rows) {
            'Absent' { }
            'Running' { throw 'ERR_G3_LAUNCH_ACTIVE' }
            default { throw 'ERR_G3_LAUNCH_INCONCLUSIVE' }
        }
    }
}

function Start-G3Launch($Ops,[string]$LaunchDir,[hashtable]$Record,[string]$Nonce,[string]$Command,[long]$NotAfterTick,[string]$Class) {
    if ($Nonce -cnotmatch '\A[0-9a-f]{32}\z') { throw 'ERR_G3_LAUNCH_NONCE' }
    $wrapper = New-G3ElevatedWrapper $LaunchDir $Nonce $Class $Command $NotAfterTick $G3EvidenceOwner
    $wrapperBytes = [Text.UTF8Encoding]::new($false).GetBytes($wrapper)
    $wrapperSha = Get-G3LaunchSha256 $wrapperBytes
    $wrapperPath = "$LaunchDir\$Nonce.wrapper.ps1"
    $launch = Get-G3ElevatedLaunch (& $Ops.CmdPath) (& $Ops.PwshPath) (New-G3StageOne $wrapperPath $wrapperSha)
    $Record.version = 2
    $Record.nonce = $Nonce
    $Record.command_sha256 = Get-G3LaunchSha256 ([Text.UTF8Encoding]::new($false).GetBytes($Command))
    $Record.wrapper_sha256 = $wrapperSha
    $Record.not_after_tick = $NotAfterTick
    & $Ops.WriteNew $wrapperPath $wrapperBytes
    & $Ops.WriteNew "$LaunchDir\$Nonce.launch.json" ([Text.UTF8Encoding]::new($false).GetBytes(($Record | ConvertTo-Json -Compress -Depth 3) + "`n"))
    & $Ops.Emit "G3_LAUNCH_PENDING launch=$Nonce"
    $null = Start-G3Elevated $Ops $launch
    $state = Wait-G3LaunchMarker $Ops $LaunchDir $Nonce 'G3_LAUNCH_STARTED' $G3LaunchStartSeconds $G3LaunchStartSeconds
    @{ Nonce = $Nonce; Detail = $state.Detail }
}

function New-G3LaunchHostOps([string]$Pwsh) {
    $cmd = [IO.Path]::Combine([Environment]::SystemDirectory,'cmd.exe')
    @{
        Tick = { [Environment]::TickCount64 }
        Sleep = { param([int]$Ms) Start-Sleep -Milliseconds $Ms }
        Emit = { param([string]$Line) Write-Host $Line }
        NewNonce = { [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(16)).ToLowerInvariant() }
        CmdPath = { $cmd }.GetNewClosure()
        PwshPath = { $Pwsh }.GetNewClosure()
        StartElevated = {
            param([string]$Exe,[string]$Arguments)
            $p = Start-Process -FilePath $Exe -ArgumentList $Arguments -Verb RunAs -WindowStyle Normal -PassThru -ErrorAction Stop
            if ($null -ne $p) { $p.Dispose() }
        }
        ProcessState = {
            param([int]$Id,[long]$StartTicks)
            try { $p = [Diagnostics.Process]::GetProcessById($Id) } catch [ArgumentException] { return 'Absent' }
            try { if ($p.StartTime.ToUniversalTime().Ticks -ne $StartTicks) { 'Absent' } else { 'Running' } }
            catch { 'Inconclusive' } finally { $p.Dispose() }
        }
        ReadEvidence = {
            param([string]$Path)
            if (-not [IO.File]::Exists($Path)) { return $null }
            Assert-G3NoReparseChain $Path
            Read-G3HeldEvidence $Path 65536
        }
        ListLaunchRecords = { param([string]$Dir) @([IO.Directory]::EnumerateFiles($Dir,'*.launch.json')) }
        ReadRecordText = { param([string]$Path) [Text.UTF8Encoding]::new($false,$true).GetString((Read-G3LaunchBytes $Path 4096)) }
        WriteNew = {
            param([string]$Path,[byte[]]$Bytes)
            $f = [IO.FileStream]::new($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try { $f.Write($Bytes); $f.Flush($true) } finally { $f.Dispose() }
        }
        AcquireLauncherLock = {
            param([string]$Dir)
            try { [IO.FileStream]::new("$Dir\launcher.lock",[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None) }
            catch { throw 'ERR_G3_LAUNCH_BUSY' }
        }
        LeafExists = { param([string]$Path) [IO.File]::Exists($Path) }
        RunMedium = {
            param([string]$Command)
            $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Command))
            $out = @(& $Pwsh -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded)
            if ($LASTEXITCODE -ne 0 -or $out.Count -eq 0) { throw 'ERR_G3_STATUS' }
            [string]$out[-1]
        }.GetNewClosure()
    }
}

if (-not $Action) { return }
$launcherLock = $null
try {
    if (-not $Attempt -or -not $LayoutSha256) { throw 'ERR_G3_LAUNCH_INPUT' }
    $isAdmin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($isAdmin) { throw 'ERR_G3_TOKEN_ELEVATION' }
    $root = "D:\ArxcovoData\g3\$Attempt"
    $launchDir = "$root\scratch\launch"
    $pwsh = Assert-G3TrustedPwsh ([Environment]::ProcessPath) ([Environment]::GetFolderPath('ProgramFiles'))
    $ops = New-G3LaunchHostOps $pwsh
    Assert-G3NoReparseChain "$root\scratch"
    if ($Action -in @('Owner','Restore','RouteApply','RouteRecover') -and -not [IO.Directory]::Exists($launchDir)) {
        $null = [IO.Directory]::CreateDirectory($launchDir)
    }
    Assert-G3NoReparseChain $launchDir
    $context = Get-G3LaunchContext $root $Attempt $LayoutSha256
    $record = @{ action = $Action; attempt = $Attempt; layout_sha256 = $LayoutSha256 }
    if ($Action -in @('Owner','Restore','RouteApply','RouteRecover')) { $launcherLock = & $ops.AcquireLauncherLock $launchDir }
    switch ($Action) {
        'Owner' {
            $command = Resolve-G3OwnerCommand $context $ExpectedCommand
            Assert-G3NoLiveLaunch $ops $launchDir @('Owner','Restore')
            $started = Start-G3Launch $ops $launchDir $record (& $ops.NewNonce) $command ((& $ops.Tick) + $G3OwnerUacMs) 'owner'
            "G3_LAUNCH_STARTED launch=$($started.Nonce)"
        }
        'Restore' {
            $resolved = Resolve-G3RestoreCommand $context
            Assert-G3RestoreReady $ops $root $launchDir $resolved.Status
            $started = Start-G3Launch $ops $launchDir $record (& $ops.NewNonce) $resolved.Restore ((& $ops.Tick) + $G3OwnerUacMs) 'owner'
            "G3_LAUNCH_STARTED launch=$($started.Nonce)"
        }
        { $_ -in @('RouteApply','RouteRecover') } {
            $scriptPath = Join-Path $PSScriptRoot 'g3-route-drift.ps1'
            $scriptBytes = Read-G3LaunchBytes $scriptPath 262144
            if ($RouteScriptSha256 -cnotmatch '\A[0-9a-f]{64}\z' -or (Get-G3LaunchSha256 $scriptBytes) -cne $RouteScriptSha256) {
                throw 'ERR_G3_ROUTE_SCRIPT_HASH'
            }
            . ([scriptblock]::Create('$G3CaptureWaitMs = 900000; $G3CaptureSlackMs = 30000; $G3RouteUacMs = 120000; $G3RouteRestoreMs = 60000; $G3RoutePublishMs = 120000' +
                "`n" + (Get-G3LaunchFunctions $scriptBytes @('Test-G3RouteIpv4','ConvertFrom-G3RoutePlan','Get-G3CaptureDeadlineTick','Get-G3RouteWindow'))))
            if (-not [IO.Path]::IsPathFullyQualified($RoutePlan) -or
                -not [IO.Path]::GetFullPath($RoutePlan).StartsWith("D:\Temp\arx-g3-$Attempt\",[StringComparison]::OrdinalIgnoreCase)) {
                throw 'ERR_G3_ROUTE_PLAN'
            }
            $planBytes = Read-G3LaunchBytes ([IO.Path]::GetFullPath($RoutePlan)) 4096
            $plan = ConvertFrom-G3RoutePlan $planBytes $RoutePlanSha256
            if ($plan.Attempt -cne $Attempt) { throw 'ERR_G3_ROUTE_PLAN' }
            $record.route_plan_sha256 = $RoutePlanSha256
            $nonce = & $ops.NewNonce
            $spec = @{ ScriptPath = $scriptPath; ScriptSha256 = $RouteScriptSha256; PlanBytes = $planBytes; PlanSha256 = $RoutePlanSha256
                LaunchDir = $launchDir; Nonce = $nonce; OwnerSid = $context.OwnerSid; Mailbox = ''; RequestSha256 = ''; ApplyNonce = '' }
            if ($Action -ceq 'RouteApply') {
                Assert-G3NoLiveLaunch $ops $launchDir @('RouteApply','RouteRecover')
                if (-not $Mailbox -or -not [IO.Path]::IsPathFullyQualified($Mailbox)) { throw 'ERR_G3_ROUTE_STARTED' }
                $request = Read-G3LaunchBytes "$Mailbox\request.json" 1048576
                $startedJson = Read-G3LaunchBytes "$Mailbox\started.json" 4096
                $nowTick = [long](& $ops.Tick)
                $deadline = Get-G3CaptureDeadlineTick $startedJson $request $CaptureRequestSha256 $nowTick
                $window = Get-G3RouteWindow $nowTick $deadline $plan.ObserveSeconds
                $spec.Mode = 'Apply'
                $spec.Mailbox = $Mailbox
                $spec.RequestSha256 = $CaptureRequestSha256
                $spec.ApplyNotAfterTick = $window.ApplyNotAfterTick
                $record.capture_request_sha256 = $CaptureRequestSha256
            } else {
                Assert-G3NoLiveLaunch $ops $launchDir @('RouteRecover')
                Assert-G3RouteRecoverReady $ops $launchDir $Launch $RoutePlanSha256
                $spec.Mode = 'Recover'
                $spec.ApplyNonce = $Launch
                $spec.ApplyNotAfterTick = [long](& $ops.Tick) + 120000
                $record.apply_launch = $Launch
            }
            $command = New-G3RouteCommand $spec
            $started = Start-G3Launch $ops $launchDir $record $nonce $command $spec.ApplyNotAfterTick 'route'
            "G3_LAUNCH_STARTED launch=$($started.Nonce)"
        }
        'Watch' {
            if ($Launch -cnotmatch '\A[0-9a-f]{32}\z' -or -not [IO.File]::Exists("$launchDir\$Launch.launch.json")) { throw 'ERR_G3_LAUNCH_NONCE' }
            $state = Wait-G3LaunchMarker $ops $launchDir $Launch $Marker $TimeoutSeconds $G3LaunchStartSeconds
            if ($state.Detail) { "$Marker $($state.Detail)" } else { $Marker }
        }
        'Signal' {
            $match = @(Get-G3LaunchRecords $ops $launchDir | Where-Object { $_.nonce -ceq $Launch })
            if ($match.Count -ne 1 -or $match[0].action -cne 'RouteApply' -or -not $Signal) { throw 'ERR_G3_LAUNCH_NONCE' }
            & $ops.WriteNew "$launchDir\$Launch.$Signal" ([Text.UTF8Encoding]::new($false).GetBytes("$Signal`n"))
            "G3_ROUTE_SIGNAL $Signal"
        }
    }
} catch {
    $code = [regex]::Match($_.Exception.Message,'\bERR_[A-Z0-9_]+\b')
    if ($code.Success) { throw $code.Value }
    throw 'ERR_G3_LAUNCH_FAILED'
} finally {
    if ($null -ne $launcherLock) { $launcherLock.Dispose() }
}
