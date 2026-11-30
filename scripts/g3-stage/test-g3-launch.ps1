#Requires -Version 7.4
# Unprivileged checks for the click-only G3 launchers and route drift. UAC, route inventory
# and process state are mocked where elevation would be needed. The cmd.exe sanitizer, the
# stage-one bootstrap and the wrapper run for real in non-elevated child processes, which
# write their evidence owned by the current user instead of Administrators. Nothing here
# elevates or changes host networking.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$ScratchRoot)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$testRoot = $PSScriptRoot
$testScratch = $ScratchRoot
. "$testRoot/g3-launch.ps1"
. "$testRoot/g3-route-drift.ps1"
$ErrorActionPreference = 'Stop'

$count = 0
function Check([bool]$Condition,[string]$Case) {
    if (-not $Condition) { throw "FAIL $Case" }
    $script:count++
    Write-Host "PASS $Case"
}

function Refuses([scriptblock]$Run,[string]$Code,[string]$Case) {
    try { $null = & $Run }
    catch {
        if (-not $_.Exception.Message.Contains($Code,[StringComparison]::Ordinal)) { throw "FAIL $Case (got $($_.Exception.Message))" }
        Check $true $Case
        return
    }
    throw "FAIL $Case (accepted)"
}

function Get-FunctionText([string]$Leaf,[string]$Name) {
    $tokens = $null
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile("$testRoot/$Leaf",[ref]$tokens,[ref]$errors)
    if ($errors.Count) { throw "FAIL parsing $Leaf" }
    $node = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $Name },$true)
    if ($null -eq $node) { throw "Fixture function missing: $Name" }
    $node.Extent.Text
}

function Write-Utf8([string]$Path,[string]$Text) {
    [IO.File]::WriteAllBytes($Path,[Text.UTF8Encoding]::new($false).GetBytes($Text))
}

function Hex([byte[]]$Bytes) { Get-G3LaunchSha256 $Bytes }

$fx = [IO.Path]::GetFullPath((Join-Path $testScratch ('g3l' + [guid]::NewGuid().ToString('N').Substring(0,12))))
if ((Get-Item -LiteralPath $testScratch -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe test scratch' }
$null = New-Item -ItemType Directory -Path $fx,"$fx\private","$fx\launch"
$pwsh = [Environment]::ProcessPath
$cmdExe = [IO.Path]::Combine([Environment]::SystemDirectory,'cmd.exe')
$userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$adminsSid = 'S-1-5-32-544'

# --- Shared evidence code is identical in both files ---------------------------------------
foreach ($name in @('Test-G3EvidenceSecurity','ConvertFrom-G3MarkerText','Read-G3HeldEvidence')) {
    Check ((Get-FunctionText 'g3-launch.ps1' $name) -ceq (Get-FunctionText 'g3-route-drift.ps1' $name)) "launcher and route script share $name verbatim"
}

# --- Exact generated Owner, Restore and Status commands --------------------------------------
$Attempt = 'fedcba9876543210'
. ([scriptblock]::Create((Get-FunctionText 'g3-stage.ps1' 'Get-G3BootstrapCommand')))
$stageBytes = [IO.File]::ReadAllBytes("$testRoot/g3-stage.ps1")
[IO.File]::WriteAllBytes("$fx\g3-stage.ps1",$stageBytes)
$stagePin = Hex $stageBytes
$layoutText = ([ordered]@{ version = 1; attempt = $Attempt; owner_sid = 'S-1-5-21-42-431-157-1111'
    scripts = [ordered]@{ 'g3-stage.ps1' = $stagePin } } | ConvertTo-Json -Compress) + "`n"
Write-Utf8 "$fx\private\layout.json" $layoutText
$LayoutSha256 = Hex ([Text.UTF8Encoding]::new($false).GetBytes($layoutText))
$ownerLine = Get-G3BootstrapCommand "$fx\g3-stage.ps1" $stagePin 'Owner'
$restoreLine = Get-G3BootstrapCommand "$fx\g3-stage.ps1" $stagePin 'Restore'
$commands = [ordered]@{}
foreach ($commandMode in @('Stage','Test','Status','Recover','Restore')) { $commands[$commandMode] = Get-G3BootstrapCommand "$fx\g3-stage.ps1" $stagePin $commandMode }
function Save-Commands { Write-Utf8 "$fx\private\commands.json" ($commands | ConvertTo-Json -Compress) }
Save-Commands

$ctx = Get-G3LaunchContext $fx $Attempt $LayoutSha256
Check ($ctx.OwnerSid -ceq 'S-1-5-21-42-431-157-1111') 'layout owner SID is carried for the route token check'
Check ((Resolve-G3OwnerCommand $ctx $ownerLine) -ceq $ownerLine) 'printed Owner line matches the reviewed generator byte for byte'
Refuses { Resolve-G3OwnerCommand $ctx $restoreLine } 'ERR_G3_LAUNCH_COMMAND' 'Restore line offered as Owner refuses'
Refuses { Resolve-G3OwnerCommand $ctx ($ownerLine + ' ') } 'ERR_G3_LAUNCH_COMMAND' 'altered Owner line refuses'
Refuses { Resolve-G3OwnerCommand $ctx $ownerLine.Replace("'Stop'",'"Stop"') } 'ERR_G3_LAUNCH_COMMAND' 'changed quoting refuses'
Refuses { Resolve-G3OwnerCommand $ctx $ownerLine.Replace($Attempt,'0123456789abcdef') } 'ERR_G3_LAUNCH_COMMAND' 'another attempt line refuses'
Refuses { Resolve-G3OwnerCommand $ctx '' } 'ERR_G3_LAUNCH_COMMAND' 'missing Owner line refuses'
Refuses { Get-G3LaunchContext $fx $Attempt ('0' * 64) } 'ERR_G3_LAYOUT_HASH' 'wrong layout digest refuses'
Refuses { Get-G3LaunchContext $fx '0123456789abcdef' $LayoutSha256 } 'ERR_G3_SCHEMA' 'layout for another attempt refuses'
$resolved = Resolve-G3RestoreCommand $ctx
Check ($resolved.Restore -ceq $restoreLine -and $resolved.Status -ceq $commands.Status) 'Restore and Status are regenerated with their pins'
$commands.Status = $commands.Status.Replace('-Action Status','-Action Recover')
Save-Commands
Refuses { Resolve-G3RestoreCommand $ctx } 'ERR_G3_LAUNCH_COMMAND' 'tampered stored Status refuses before it runs'
$commands.Status = Get-G3BootstrapCommand "$fx\g3-stage.ps1" $stagePin 'Status'
$commands.Restore = $restoreLine.Replace('-Action Restore','-Action Owner')
Save-Commands
Refuses { Resolve-G3RestoreCommand $ctx } 'ERR_G3_LAUNCH_COMMAND' 'tampered stored Restore refuses'
$commands.Restore = $restoreLine
$commands.Extra = 'x'
Save-Commands
Refuses { Resolve-G3RestoreCommand $ctx } 'ERR_G3_SCHEMA' 'commands.json with an extra entry refuses'
$commands.Remove('Extra')
Save-Commands
[IO.File]::AppendAllText("$fx\g3-stage.ps1",'# drift')
Refuses { Get-G3LaunchContext $fx $Attempt $LayoutSha256 } 'ERR_G3_SCRIPT_HASH' 'changed entry bytes refuse'
[IO.File]::WriteAllBytes("$fx\g3-stage.ps1",$stageBytes)

# --- Evidence security descriptors -------------------------------------------------------------
function New-Sd([string]$Owner,[hashtable[]]$Aces,[switch]$Unprotected) {
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetOwner([Security.Principal.SecurityIdentifier]::new($Owner))
    $acl.SetAccessRuleProtection(-not $Unprotected,$false)
    foreach ($a in $Aces) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($a.Sid),$a.Rights,'Allow'))
    }
    ,$acl.GetSecurityDescriptorBinaryForm()
}
$elevatedAces = @(@{ Sid = 'S-1-5-18'; Rights = 'FullControl' },@{ Sid = $adminsSid; Rights = 'FullControl' },@{ Sid = $userSid; Rights = 'Read' })
$goodSd = New-Sd $adminsSid $elevatedAces
Check (Test-G3EvidenceSecurity $goodSd $adminsSid) 'Administrators-owned protected evidence is accepted'
Check (-not (Test-G3EvidenceSecurity (New-Sd $userSid $elevatedAces) $adminsSid)) 'evidence owned by the Medium user is refused'
Check (-not (Test-G3EvidenceSecurity (New-Sd $adminsSid ($elevatedAces + @(@{ Sid = $userSid; Rights = 'Write' }))) $adminsSid)) 'evidence writable by the user is refused'
Check (-not (Test-G3EvidenceSecurity (New-Sd $adminsSid ($elevatedAces + @(@{ Sid = 'S-1-1-0'; Rights = 'Delete' }))) $adminsSid)) 'evidence deletable by Everyone is refused'
Check (-not (Test-G3EvidenceSecurity (New-Sd $adminsSid $elevatedAces -Unprotected) $adminsSid)) 'evidence with an inheritable DACL is refused'
Check (-not (Test-G3EvidenceSecurity ([byte[]]@(1,2,3)) $adminsSid)) 'malformed descriptor is refused'

# --- Real cmd.exe sanitizer, stage one and wrapper without elevation -----------------------
$G3EvidenceOwner = $userSid
$fileOps = New-G3LaunchHostOps $pwsh
function Start-Child([string]$File,[string]$Arguments,[hashtable]$Set,[switch]$NoWait) {
    $psi = [Diagnostics.ProcessStartInfo]::new($File,$Arguments)
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    foreach ($name in $G3SanitizedVariables + @('DOTNET_EnableDiagnostics','COMPlus_EnableDiagnostics')) { $null = $psi.Environment.Remove($name) }
    $psi.Environment['PSModulePath'] = $env:PSModulePath
    if ($Set) { foreach ($k in $Set.Keys) { $psi.Environment[$k] = $Set[$k] } }
    $p = [Diagnostics.Process]::Start($psi)
    $null = $p.StandardOutput.ReadToEndAsync()
    $null = $p.StandardError.ReadToEndAsync()
    if ($NoWait) { return $p }
    if (-not $p.WaitForExit(120000)) { $p.Kill(); throw 'FAIL child timed out' }
    $code = $p.ExitCode
    $p.Dispose()
    $code
}
function New-Launch([string]$Nonce,[string]$Command,[long]$NotAfterTick,[string]$Dir = "$fx\launch",[string]$Class = 'owner') {
    $wrapper = New-G3ElevatedWrapper $Dir $Nonce $Class $Command $NotAfterTick $userSid
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($wrapper)
    [IO.File]::WriteAllBytes("$Dir\$Nonce.wrapper.ps1",$bytes)
    New-G3StageOne "$Dir\$Nonce.wrapper.ps1" (Hex $bytes)
}
function Invoke-Direct([string]$StageOne,[hashtable]$Set = @{ DOTNET_EnableDiagnostics = '0' },[switch]$NoWait) {
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($StageOne))
    Start-Child $pwsh "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -EncodedCommand $encoded" $Set -NoWait:$NoWait
}
function Invoke-ViaCmd([string]$StageOne,[hashtable]$Set) {
    $launch = Get-G3ElevatedLaunch $cmdExe $pwsh $StageOne
    Start-Child $launch.FilePath $launch.Arguments $Set
}
function Read-Rows([string]$Nonce,[string]$Dir = "$fx\launch") { Read-G3LaunchMarkers $fileOps "$Dir\$Nonce.markers" $Nonce }
function Tokens([string]$Nonce) { $rows = Read-Rows $Nonce; @($rows | ForEach-Object { $_.Token }) -join ',' }
function Entry([string]$Body) {
    $path = "$fx\entry-$([guid]::NewGuid().ToString('N').Substring(0,8)).ps1"
    Write-Utf8 $path ("param(`$Action,`$Attempt,`$LayoutSha256)`n" + $Body)
    Get-G3BootstrapCommand $path (Hex ([IO.File]::ReadAllBytes($path))) 'Owner'
}
$future = [Environment]::TickCount64 + 600000
$progress = Entry @'
Write-Host 'G3_VOLUMES_READY'
Write-Host 'progress D:\ArxcovoData\private-detail 12.000 GiB'
Write-Host 'G3_LAUNCH_EXIT OK'
Write-Output 'G3_DNS_ENTERED expiry=2026-01-01T15:00:00Z'
Write-Host 'G3_DNS_RESTORE_Restored'
Write-Host 'G3_DNS_SETTLED'
'@
$n1 = '1' * 32
$hook = "$fx\missing-startup-hook.dll"
Check ((Invoke-ViaCmd (New-Launch $n1 $progress $future) @{ DOTNET_STARTUP_HOOKS = $hook; CORECLR_ENABLE_PROFILING = '1'
    CORECLR_PROFILER = '{00000000-0000-0000-0000-000000000001}'; DOTNET_EnableDiagnostics = '1' }) -eq 0) 'cmd /d clears startup-hook and profiler variables before pwsh runs the wrapper'
Check ((Tokens $n1) -ceq 'G3_LAUNCH_STARTED,G3_VOLUMES_READY,G3_DNS_ENTERED,G3_DNS_RESTORE_Restored,G3_DNS_SETTLED,G3_LAUNCH_EXIT') 'markers record progress in order'
$text = [IO.File]::ReadAllText("$fx\launch\$n1.markers")
$rows1 = Read-Rows $n1 'only marker lines are recorded and a forged exit is dropped'
$sd = (Read-G3HeldEvidence "$fx\launch\$n1.markers" 65536).Sd
Check ((Test-G3EvidenceSecurity $sd $userSid) -and -not (Test-G3EvidenceSecurity $sd $adminsSid)) 'wrapper evidence carries the requested owner and a protected admin-only write DACL'
$n0 = '0' * 32
$null = New-Launch $n0 $progress $future
Check ((Invoke-Direct (New-G3StageOne "$fx\launch\$n0.wrapper.ps1" (Hex ([IO.File]::ReadAllBytes("$fx\launch\$n0.wrapper.ps1")))) @{
    DOTNET_STARTUP_HOOKS = $hook; DOTNET_EnableDiagnostics = '0' }) -ne 0 -and -not [IO.File]::Exists("$fx\launch\$n0.markers")) 'without cmd the poisoned startup hook stops pwsh before any wrapper code'
$entered = Wait-G3LaunchMarker $fileOps "$fx\launch" $n1 'G3_DNS_ENTERED' 5 5
Check ($entered.Detail -ceq 'expiry=2026-01-01T15:00:00Z') 'agent observes DNS entry and expiry from authenticated evidence'
Check ((Wait-G3LaunchMarker $fileOps "$fx\launch" $n1 'G3_LAUNCH_EXIT' 5 5).Detail -ceq 'OK') 'agent observes a clean exit'
Refuses { Read-Rows $n1 | Out-Null; Read-G3LaunchMarkers $fileOps "$fx\launch\$n1.markers" ('9' * 32) } 'ERR_G3_MARKER_SCHEMA' 'evidence is bound to its own launch ID'
$forged = '2' * 32
Write-Utf8 "$fx\launch\$forged.markers" ("2026-01-01T12:00:00.000Z G3_LAUNCH_STARTED pid=1 start=1 launch=$forged`n2026-01-01T12:00:00.000Z G3_DNS_SETTLED`n")
Refuses { Read-Rows $forged } 'ERR_G3_EVIDENCE' 'marker file written at Medium is refused'
Copy-Item "$fx\launch\$n1.markers" "$fx\launch\copy.markers"
Check (-not (Test-G3EvidenceSecurity (Read-G3HeldEvidence "$fx\launch\copy.markers" 65536).Sd $userSid)) 'a copied evidence file loses the protected descriptor'

$probeOut = "$fx\probe.txt"
$plant = "$fx\usermods\G3Planted"
$null = New-Item -ItemType Directory -Path $plant
Write-Utf8 "$plant\G3Planted.psm1" 'function Get-G3PlantedEvil { "planted" }'
$probe = Entry @"
`$found = [bool](Get-Command Get-G3PlantedEvil -ErrorAction SilentlyContinue)
`$net = (Get-Command Find-NetRoute -ErrorAction Stop).Module.Path
[IO.File]::WriteAllLines('$probeOut',@(`$env:PSModulePath,(Get-Location).Path,`$env:PATH,[string]`$found,`$net))
"@
$n3 = '3' * 32
Check ((Invoke-Direct (New-Launch $n3 $probe $future) @{ DOTNET_EnableDiagnostics = '0'; PSModulePath = "$fx\usermods;$env:PSModulePath" }) -eq 0) 'probe runs under the wrapper'
$probed = [IO.File]::ReadAllLines($probeOut)
$sys = [Environment]::SystemDirectory
$pshome7 = Split-Path $pwsh
Check ($probed[0] -eq "$pshome7\Modules;$sys\WindowsPowerShell\v1.0\Modules" -and $probed[1] -eq $pshome7 -and
    $probed[2] -eq "$sys;$sys\Wbem;$sys\WindowsPowerShell\v1.0;$pshome7") 'wrapper pins module path, PATH and working directory to administrator locations'
Check ($probed[3] -ceq 'False' -and $probed[4].StartsWith("$sys\WindowsPowerShell\v1.0\Modules\",[StringComparison]::OrdinalIgnoreCase)) 'a planted user module is not loadable and NetTCPIP resolves from System32'
$control = "$fx\control.txt"
$encodedControl = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("[IO.File]::WriteAllText('$control',[string][bool](Get-Command Get-G3PlantedEvil -ErrorAction SilentlyContinue))"))
$null = Start-Child $pwsh "-NoProfile -NonInteractive -EncodedCommand $encodedControl" @{ PSModulePath = "$fx\usermods;$env:PSModulePath" }
Check ([IO.File]::ReadAllText($control) -ceq 'True') 'control: the planted module would autoload without the pinned path'

$n4 = '4' * 32
Check ((Invoke-Direct (New-Launch $n4 $progress $future) @{ CORECLR_PROFILER = '{00000000-0000-0000-0000-000000000001}'; DOTNET_EnableDiagnostics = '0' }) -eq 5 -and
    -not [IO.File]::Exists("$fx\launch\$n4.markers")) 'wrapper refuses a profiler variable that bypassed the sanitizer'
$n5 = '5' * 32
Check ((Invoke-Direct (New-Launch $n5 $progress $future) @{}) -eq 5) 'wrapper refuses diagnostics left enabled'
$n6 = '6' * 32
$stage6 = New-Launch $n6 $progress $future
[IO.File]::AppendAllText("$fx\launch\$n6.wrapper.ps1",'# tamper')
Check ((Invoke-Direct $stage6) -eq 4 -and -not [IO.File]::Exists("$fx\launch\$n6.markers")) 'stage one refuses a changed wrapper file'

$failing = Entry "Write-Host 'G3_VOLUMES_READY'`nthrow 'ERR_G3_AGENT_READY_TIMEOUT'`n"
$n7 = '7' * 32
Check ((Invoke-Direct (New-Launch $n7 $failing $future)) -eq 1) 'payload error exits non-zero'
Check ((Wait-G3LaunchMarker $fileOps "$fx\launch" $n7 'G3_VOLUMES_READY' 5 5).State -ceq 'Reached') 'volumes ready is visible before Stage'
Refuses { Wait-G3LaunchMarker $fileOps "$fx\launch" $n7 'G3_DNS_ENTERED' 5 5 } 'ERR_G3_AGENT_READY_TIMEOUT' 'missed Stage readiness surfaces the owner error code'
$sentinel = "$fx\stale-ran"
$touch = Entry "[IO.File]::WriteAllText('$sentinel','x')`n"
$n8 = '8' * 32
Check ((Invoke-Direct (New-Launch $n8 $touch ([Environment]::TickCount64 - 1000))) -eq 1 -and -not [IO.File]::Exists($sentinel)) 'late UAC approval runs nothing'
Refuses { Wait-G3LaunchMarker $fileOps "$fx\launch" $n8 'G3_LAUNCH_EXIT' 5 5 } 'ERR_G3_LAUNCH_STALE' 'stale launch reports its code'
$before = [IO.File]::ReadAllText("$fx\launch\$n8.markers")
Check ((Invoke-Direct (New-G3StageOne "$fx\launch\$n8.wrapper.ps1" (Hex ([IO.File]::ReadAllBytes("$fx\launch\$n8.wrapper.ps1"))))) -ne 0 -and
    [IO.File]::ReadAllText("$fx\launch\$n8.markers") -ceq $before -and -not [IO.File]::Exists($sentinel)) 'reused launch ID refuses without overwriting evidence'
$n9 = '9' * 32
Check ((Invoke-Direct (New-Launch $n9 (Entry "`$null = Read-Host 'owner input'`n") $future)) -eq 1) 'a console prompt fails instead of waiting for input'
Refuses { Wait-G3LaunchMarker $fileOps "$fx\launch" $n9 'G3_LAUNCH_EXIT' 5 5 } 'ERR_G3_LAUNCH_PAYLOAD' 'prompt failure is reported'
$jtarget = "$fx\jtarget"
$null = New-Item -ItemType Directory -Path $jtarget
$null = New-Item -ItemType Junction -Path "$fx\jlaunch" -Target $jtarget
$wrapperJ = New-G3ElevatedWrapper "$fx\jlaunch" ('b' * 32) 'owner' $progress $future $userSid
$bytesJ = [Text.UTF8Encoding]::new($false).GetBytes($wrapperJ)
[IO.File]::WriteAllBytes("$fx\jb.wrapper.ps1",$bytesJ)
Check ((Invoke-Direct (New-G3StageOne "$fx\jb.wrapper.ps1" (Hex $bytesJ))) -eq 3 -and @(Get-ChildItem -LiteralPath $jtarget -Filter '*.markers').Count -eq 0) 'wrapper refuses a reparse launch directory'

# Elevated class lock and exact process identity, with a long-running Owner-class session.
$release = "$fx\release-hold"
$holder = Entry "Write-Host 'G3_VOLUMES_READY'`n`$t0 = [Environment]::TickCount64`nwhile (-not [IO.File]::Exists('$release') -and [Environment]::TickCount64 - `$t0 -lt 120000) { [Threading.Thread]::Sleep(100) }`n"
$nc = 'c' * 32
$held = Invoke-Direct (New-Launch $nc $holder $future) -NoWait
$waitStart = [Environment]::TickCount64
while (-not ((Tokens $nc) -like '*G3_VOLUMES_READY*')) {
    if ([Environment]::TickCount64 - $waitStart -gt 60000) { throw 'FAIL holder did not start' }
    Start-Sleep -Milliseconds 100
}
$heldId = Get-G3LaunchIdentity (Read-Rows $nc)
Check ((Get-G3LaunchProcessState $fileOps (Read-Rows $nc)) -ceq 'Running' -and $heldId.Pid -eq $held.Id) 'exact PID and start time identify the live elevated session'
$busySentinel = "$fx\busy-ran"
$nd = 'd' * 32
Check ((Invoke-Direct (New-Launch $nd (Entry "[IO.File]::WriteAllText('$busySentinel','x')`n") $future)) -eq 1 -and -not [IO.File]::Exists($busySentinel)) 'a second Owner-class session is refused while the first holds the class lock'
Refuses { Wait-G3LaunchMarker $fileOps "$fx\launch" $nd 'G3_LAUNCH_EXIT' 5 5 } 'ERR_G3_LAUNCH_BUSY' 'the refused session reports the busy lock'
$ne = 'e' * 32
Check ((Invoke-Direct (New-Launch $ne (Entry "Write-Host 'G3_ROUTE_APPLIED'`n") $future "$fx\launch" 'route')) -eq 0) 'the route class is independent of the Owner class'
Write-Utf8 $release 'x'
if (-not $held.WaitForExit(60000)) { throw 'FAIL holder did not exit' }
Check ($held.ExitCode -eq 0 -and (Get-G3LaunchProcessState $fileOps (Read-Rows $nc)) -ceq 'Absent') 'the ended session is proven absent by the same identity'
$held.Dispose()
$nf = 'f' * 32
Check ((Invoke-Direct (New-Launch $nf $progress $future)) -eq 0) 'the class lock is released when the session ends'
Check ((& $fileOps.ProcessState $heldId.Pid ($heldId.StartTicks + 1)) -ceq 'Absent') 'a reused PID with another start time is not the session'

# --- Launch, denied UAC and launch failure (mocked) ----------------------------------------
$G3EvidenceOwner = $adminsSid
$clock = @{ Tick = 1000000L }
$mock = @{ Evidence = @{}; Records = @{}; Files = @{}; Process = @{}; Lines = [Collections.Generic.List[string]]::new(); Started = $null
    Leaves = @{}; Status = 'Absent' }
$mockOps = @{
    Tick = { $clock.Tick }
    Sleep = { param([int]$Ms) $clock.Tick += $Ms }
    Emit = { param([string]$Line) $mock.Lines.Add($Line) }
    CmdPath = { 'C:\Windows\System32\cmd.exe' }
    PwshPath = { 'C:\Program Files\PowerShell\7\pwsh.exe' }
    StartElevated = { param([string]$Exe,[string]$Arguments) & $mock.Started $Exe $Arguments }
    ProcessState = { param([int]$Id,[long]$StartTicks) $s = $mock.Process[$Id]; if ($s -is [scriptblock]) { & $s } else { $s } }
    ReadEvidence = { param([string]$Path) if ($mock.Evidence.ContainsKey($Path)) { @{ Text = $mock.Evidence[$Path]; Sd = $mock.Sd } } else { $null } }
    ListLaunchRecords = { param([string]$Dir) @($mock.Records.Keys | Sort-Object) }
    ReadRecordText = { param([string]$Path) $mock.Records[$Path] }
    WriteNew = {
        param([string]$Path,[byte[]]$Bytes)
        if ($mock.Files.ContainsKey($Path) -or $mock.Records.ContainsKey($Path)) { throw 'exists' }
        if ($Path.EndsWith('.launch.json')) { $mock.Records[$Path] = [Text.Encoding]::UTF8.GetString($Bytes) } else { $mock.Files[$Path] = $Bytes }
    }
    LeafExists = { param([string]$Path) $mock.Leaves.ContainsKey($Path) }
    RunMedium = { param([string]$Command) if ($mock.Status -ceq 'THROW') { throw 'status' }; $mock.Status }
}
$mock.Sd = $goodSd
function Line([string]$Token) { "2026-01-01T12:00:00.000Z $Token`n" }
function Started([string]$Nonce,[int]$ProcessId = 77) { Line "G3_LAUNCH_STARTED pid=$ProcessId start=9 launch=$Nonce" }
$ld = 'D:\ArxcovoData\g3\fedcba9876543210\scratch\launch'
$e32 = 'e' * 32
function Reset-Mock { $mock.Records.Clear(); $mock.Files.Clear(); $mock.Evidence.Clear(); $mock.Lines.Clear() }
$mock.Started = { throw [InvalidOperationException]::new('denied',[ComponentModel.Win32Exception]::new(1223)) }
Refuses { Start-G3Launch $mockOps $ld @{ action = 'Owner' } $e32 $ownerLine ($clock.Tick + 600000) 'owner' } 'ERR_G3_UAC_DENIED' 'denied UAC is reported distinctly'
Check ($mock.Records.ContainsKey("$ld\$e32.launch.json") -and $mock.Files.ContainsKey("$ld\$e32.wrapper.ps1") -and
    $mock.Lines[0] -ceq "G3_LAUNCH_PENDING launch=$e32") 'launch record, wrapper and ID precede the UAC prompt'
Reset-Mock
$mock.Started = { throw [ComponentModel.Win32Exception]::new(2) }
Refuses { Start-G3Launch $mockOps $ld @{ action = 'Owner' } $e32 $ownerLine ($clock.Tick + 600000) 'owner' } 'ERR_G3_LAUNCH_FAILED' 'launch failure is reported'
Reset-Mock
$mock.Started = { }
Refuses { Start-G3Launch $mockOps $ld @{ action = 'Owner' } $e32 $ownerLine ($clock.Tick + 600000) 'owner' } 'ERR_G3_LAUNCH_NO_START' 'an approval whose wrapper never starts times out'
Reset-Mock
$mock.Evidence["$ld\$e32.markers"] = Started ('d' * 32)
Refuses { Start-G3Launch $mockOps $ld @{ action = 'Owner' } $e32 $ownerLine ($clock.Tick + 600000) 'owner' } 'ERR_G3_MARKER_SCHEMA' 'evidence naming another launch refuses'
Reset-Mock
$captured = @{}
$mock.Started = { param($Exe,$Arguments) $captured.Exe = $Exe; $captured.Args = $Arguments }
$mock.Evidence["$ld\$e32.markers"] = Started $e32
$mock.Process[77] = 'Running'
$startedLaunch = Start-G3Launch $mockOps $ld @{ action = 'Owner' } $e32 $ownerLine ($clock.Tick + 600000) 'owner'
$record = $mock.Records["$ld\$e32.launch.json"] | ConvertFrom-Json -AsHashtable
$wrapperText = [Text.Encoding]::UTF8.GetString($mock.Files["$ld\$e32.wrapper.ps1"])
Check ($startedLaunch.Nonce -ceq $e32 -and $captured.Exe -ceq 'C:\Windows\System32\cmd.exe' -and $captured.Args.StartsWith('/d /s /c "set "DOTNET_STARTUP_HOOKS="',[StringComparison]::Ordinal) -and
    $captured.Args.Contains('set "DOTNET_EnableDiagnostics=0"',[StringComparison]::Ordinal) -and
    $captured.Args.Contains('"C:\Program Files\PowerShell\7\pwsh.exe" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -EncodedCommand ',[StringComparison]::Ordinal)) 'elevation starts cmd /d with the fixed sanitizer and pwsh switches'
Check ($record.wrapper_sha256 -ceq (Hex $mock.Files["$ld\$e32.wrapper.ps1"]) -and $record.command_sha256 -ceq (Hex ([Text.Encoding]::UTF8.GetBytes($ownerLine))) -and
    $wrapperText.Contains((ConvertTo-G3SingleQuoted $ownerLine),[StringComparison]::Ordinal) -and $wrapperText.Contains("'$adminsSid'",[StringComparison]::Ordinal)) 'the hashed wrapper embeds the exact Owner line and Administrators evidence ownership'
$stage1 = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String(($captured.Args -split ' ')[-1].TrimEnd('"')))
Check ($stage1.Contains("$ld\$e32.wrapper.ps1",[StringComparison]::Ordinal) -and $stage1.Contains($record.wrapper_sha256,[StringComparison]::Ordinal) -and
    $stage1 -cnotmatch '(?i)\b(?:Get|Set|Import|Invoke|New|Write)-[A-Za-z]') 'stage one pins the wrapper digest and calls no cmdlets'
Refuses { Get-G3ElevatedLaunch $cmdExe 'C:\Program Files\PowerShell\7\pwsh.exe" & calc & "' 'x' } 'ERR_G3_LAUNCH_PWSH' 'a pwsh path with cmd metacharacters refuses'
Refuses { Get-G3ElevatedLaunch $cmdExe 'C:\%TEMP%\pwsh.exe' 'x' } 'ERR_G3_LAUNCH_PWSH' 'a pwsh path with an expansion refuses'

$pf = "$fx\pf"
$null = New-Item -ItemType Directory -Path "$pf\PowerShell\7"
Write-Utf8 "$pf\PowerShell\7\pwsh.exe" 'x'
Check ((Assert-G3TrustedPwsh "$pf\PowerShell\7\pwsh.exe" $pf) -ceq "$pf\PowerShell\7\pwsh.exe") 'trusted absolute pwsh accepted'
foreach ($bad in @('pwsh.exe',"$fx\pwsh.exe","$pf\PowerShell\7\powershell.exe","$pf\PowerShell\7\missing\pwsh.exe")) {
    Refuses { Assert-G3TrustedPwsh $bad $pf } 'ERR_G3_LAUNCH_PWSH' 'untrusted PowerShell executable refuses'
}

# --- Progress, loss and timeout -------------------------------------------------------------
$f32 = 'f' * 32
$mp = "$ld\$f32.markers"
$mock.Evidence[$mp] = (Started $f32) + (Line 'G3_VOLUMES_READY') + '2026-01-01T12:00:00.000Z G3_DNS_ENT'
$mock.Process[77] = 'Running'
Check ((Wait-G3LaunchMarker $mockOps $ld $f32 'G3_VOLUMES_READY' 10 10).State -ceq 'Reached') 'partially written tail is ignored'
Refuses { Wait-G3LaunchMarker $mockOps $ld $f32 'G3_DNS_ENTERED' 10 10 } 'ERR_G3_LAUNCH_TIMEOUT' 'marker wait times out while the session runs'
$mock.Process[77] = 'Inconclusive'
Refuses { Wait-G3LaunchMarker $mockOps $ld $f32 'G3_DNS_ENTERED' 10 10 } 'ERR_G3_LAUNCH_TIMEOUT' 'inconclusive process state never counts as loss'
$mock.Process[77] = 'Absent'
Refuses { Wait-G3LaunchMarker $mockOps $ld $f32 'G3_DNS_ENTERED' 10 10 } 'ERR_G3_LAUNCH_LOST' 'exact process absence without an exit marker is a lost console'
$mock.Evidence[$mp] = (Started $f32) + (Line 'G3_VOLUMES_READY')
$mock.Process[77] = { $mock.Evidence[$mp] += (Line 'G3_DNS_ENTERED expiry=2026-01-01T15:00:00Z') + (Line 'G3_LAUNCH_EXIT OK'); 'Absent' }
Check ((Wait-G3LaunchMarker $mockOps $ld $f32 'G3_DNS_ENTERED' 10 10).Detail -ceq 'expiry=2026-01-01T15:00:00Z') 'final markers are re-read after the process exits'
$mock.Process[77] = 'Absent'
$mock.Evidence[$mp] = (Started $f32) + (Line 'G3_LAUNCH_EXIT OK')
Refuses { Wait-G3LaunchMarker $mockOps $ld $f32 'G3_DNS_ENTERED' 10 10 } 'ERR_G3_MARKER_MISSING' 'clean exit without the expected marker refuses'
$mock.Evidence[$mp] = (Started $f32) + (Line 'G3_LAUNCH_EXIT OK') + (Line 'G3_DNS_SETTLED')
Refuses { Wait-G3LaunchMarker $mockOps $ld $f32 'G3_DNS_SETTLED' 10 10 } 'ERR_G3_MARKER_SCHEMA' 'marker after exit refuses'
$mock.Evidence[$mp] = Line 'G3_VOLUMES_READY'
Refuses { Wait-G3LaunchMarker $mockOps $ld $f32 'G3_VOLUMES_READY' 10 10 } 'ERR_G3_MARKER_SCHEMA' 'markers without the launch identity refuse'
$mock.Evidence[$mp] = (Started $f32) + "2026-01-01T12:00:00.000Z G3_DNS_ENTERED D:\private`n"
Refuses { Wait-G3LaunchMarker $mockOps $ld $f32 'G3_DNS_ENTERED' 10 10 } 'ERR_G3_MARKER_SCHEMA' 'marker detail outside the closed grammar refuses'
$mock.Evidence[$mp] = (Started $f32) + (Line 'G3_DNS_SETTLED') + (Line 'G3_LAUNCH_EXIT OK')
$mock.Sd = New-Sd $userSid $elevatedAces
Refuses { Wait-G3LaunchMarker $mockOps $ld $f32 'G3_DNS_SETTLED' 10 10 } 'ERR_G3_EVIDENCE' 'Medium-owned success evidence cannot satisfy a watch'
$mock.Sd = $goodSd

# --- Restore after a lost console -----------------------------------------------------------
$root = 'D:\ArxcovoData\g3\fedcba9876543210'
Reset-Mock
$mock.Records["$ld\$f32.launch.json"] = (@{ nonce = $f32; action = 'Owner' } | ConvertTo-Json -Compress)
$mock.Evidence[$mp] = (Started $f32) + (Line 'G3_DNS_ENTERED expiry=2026-01-01T15:00:00Z')
$mock.Process[77] = 'Running'
$mock.Leaves["$root\private\test-ended.json"] = $true
Refuses { Assert-G3RestoreReady $mockOps $root $ld 'status' } 'ERR_G3_LAUNCH_ACTIVE' 'Restore refuses while the Owner session runs'
$mock.Process[77] = 'Inconclusive'
Refuses { Assert-G3RestoreReady $mockOps $root $ld 'status' } 'ERR_G3_LAUNCH_INCONCLUSIVE' 'Restore refuses when Owner absence is unproven'
$mock.Process[77] = 'Absent'
$mock.Sd = New-Sd $userSid $elevatedAces
Refuses { Assert-G3RestoreReady $mockOps $root $ld 'status' } 'ERR_G3_EVIDENCE' 'Restore refuses Owner evidence a Medium process could have written'
$mock.Sd = $goodSd
Assert-G3RestoreReady $mockOps $root $ld 'status'
Check $true 'Restore proceeds after exact Owner absence, Recover and TEST absence'
$mock.Status = 'Active'
Refuses { Assert-G3RestoreReady $mockOps $root $ld 'status' } 'ERR_G3_TEST_EXIT_UNCONFIRMED' 'Restore refuses while TEST is active'
$mock.Status = 'THROW'
Refuses { Assert-G3RestoreReady $mockOps $root $ld 'status' } 'ERR_G3_TEST_EXIT_UNCONFIRMED' 'Restore refuses when TEST status fails'
$mock.Status = 'Absent'
$mock.Leaves.Clear()
Refuses { Assert-G3RestoreReady $mockOps $root $ld 'status' } 'ERR_G3_RECOVER_FIRST' 'Restore requires Medium Recover first'
$mock.Leaves["$root\private\test-ended.json"] = $true
$mock.Evidence[$mp] += Line 'G3_LAUNCH_EXIT ERR_G3_CONFIRM_WATCHDOG_RESTORE'
$mock.Process[77] = 'Running'
Assert-G3RestoreReady $mockOps $root $ld 'status'
Check $true 'an Owner session with an authenticated exit no longer blocks Restore'
$mock.Records["$ld\zz.launch.json"] = '{}'
Refuses { Assert-G3RestoreReady $mockOps $root $ld 'status' } 'ERR_G3_LAUNCH_RECORD' 'unexpected launch record refuses'
$mock.Records.Remove("$ld\zz.launch.json")

# --- Route plan -------------------------------------------------------------------------
function PlanBytes($Plan) { ,([Text.UTF8Encoding]::new($false).GetBytes(($Plan | ConvertTo-Json -Compress))) }
function NewPlan {
    [ordered]@{ version = 1; attempt = $Attempt; receiver_ipv4 = '198.51.100.7'; drift_interface_index = 23
        drift_next_hop_ipv4 = '192.0.2.1'; baseline_interface_index = 7; baseline_next_hop_ipv4 = '203.0.113.1'; observe_seconds = 240 }
}
$planBytes = PlanBytes (NewPlan)
$planSha = Hex $planBytes
$plan = ConvertFrom-G3RoutePlan $planBytes $planSha
Check ($plan.Prefix -ceq '198.51.100.7/32' -and $plan.DriftIf -eq 23 -and $plan.BaseHop -ceq '203.0.113.1') 'closed route plan parses'
Refuses { ConvertFrom-G3RoutePlan $planBytes ('0' * 64) } 'ERR_G3_ROUTE_PLAN_HASH' 'route plan digest mismatch refuses'
foreach ($case in @(
    @{ k = 'extra'; v = 1 }, @{ k = 'drift_interface_index'; v = 7 }, @{ k = 'observe_seconds'; v = 10 },
    @{ k = 'observe_seconds'; v = 600 }, @{ k = 'receiver_ipv4'; v = '198.051.100.7' }, @{ k = 'drift_next_hop_ipv4'; v = '0.0.0.0' },
    @{ k = 'drift_interface_index'; v = '23' }, @{ k = 'attempt'; v = 'ABCDEF9876543210' })) {
    $p = NewPlan
    $p[$case.k] = $case.v
    $b = PlanBytes $p
    Refuses { ConvertFrom-G3RoutePlan $b (Hex $b) } 'ERR_G3_ROUTE_PLAN' "route plan refuses bad $($case.k)"
}
$dup = [Text.Encoding]::UTF8.GetBytes(([Text.Encoding]::UTF8.GetString($planBytes)).TrimEnd('}') + ',"version":1}')
Refuses { ConvertFrom-G3RoutePlan $dup (Hex $dup) } 'ERR_G3_ROUTE_PLAN' 'duplicate route plan member refuses'

# --- Capture deadline bound to the exact request on the tick clock ---------------------------
$requestBytes = [Text.Encoding]::UTF8.GetBytes('{"run":"fixture","nonce":"abc"}')
$requestSha = Hex $requestBytes
function StartedBytes([long]$Origin,[long]$Start,[long]$Cutoff,[string]$Digest = $requestSha,[switch]$Extra) {
    $o = [ordered]@{ request_sha256 = @([Convert]::FromHexString($Digest) | ForEach-Object { [int]$_ }); origin_uptime_ms = $Origin
        window_start_ms = $Start; cutoff_ms = $Cutoff }
    if ($Extra) { $o.extra = 1 }
    ,([Text.Encoding]::UTF8.GetBytes(($o | ConvertTo-Json -Compress)))
}
Check ((Get-G3CaptureDeadlineTick (StartedBytes 900000 100000 5000000) $requestBytes $requestSha 1100000) -eq 1870000) 'deadline is window open plus the 900 s wait less slack on the tick clock'
Check ((Get-G3CaptureDeadlineTick (StartedBytes 900000 100000 400000) $requestBytes $requestSha 1100000) -eq 1270000) 'an earlier trial cutoff bounds the deadline'
Refuses { Get-G3CaptureDeadlineTick (StartedBytes 900000 100000 5000000) ([Text.Encoding]::UTF8.GetBytes('{"other":1}')) $requestSha 1100000 } 'ERR_G3_ROUTE_CAPTURE_REQUEST' 'request bytes must match the pinned request digest'
$otherSha = '0' * 64
Refuses { Get-G3CaptureDeadlineTick (StartedBytes 900000 100000 5000000 $otherSha) $requestBytes $requestSha 1100000 } 'ERR_G3_ROUTE_CAPTURE_REQUEST' 'started.json for another capture request refuses'
Refuses { Get-G3CaptureDeadlineTick (StartedBytes 900000 100000 5000000 -Extra) $requestBytes $requestSha 1100000 } 'ERR_G3_ROUTE_STARTED' 'started.json with an extra member refuses'
Refuses { Get-G3CaptureDeadlineTick (StartedBytes 900000 5000 5000) $requestBytes $requestSha 1100000 } 'ERR_G3_ROUTE_STARTED' 'empty capture window refuses'
Refuses { Get-G3CaptureDeadlineTick (StartedBytes 900000 300000 5000000) $requestBytes $requestSha 1100000 } 'ERR_G3_ROUTE_STARTED' 'a window that has not opened on this boot refuses'
Refuses { Get-G3CaptureDeadlineTick ([Text.Encoding]::UTF8.GetBytes('{"request_sha256":[],"origin_uptime_ms":"1","window_start_ms":1,"cutoff_ms":2}')) $requestBytes $requestSha 1100000 } 'ERR_G3_ROUTE_STARTED' 'non-integer started field refuses'
$window = Get-G3RouteWindow 1000000 1900000 240
Check ($window.ApplyNotAfterTick -eq 1120000 -and $window.RestoreByTick -eq 1720000) 'route window reserves UAC, restore and publication on the tick clock'
Refuses { Get-G3RouteWindow 1000000 1500000 240 } 'ERR_G3_ROUTE_WINDOW_SHORT' 'too little capture time left refuses before UAC'
Refuses { Get-G3RouteWindow 1000000 1900001 240 } 'ERR_G3_ROUTE_WINDOW' 'deadline beyond the 15-minute capture wait refuses'
Refuses { Get-G3RouteWindow 1000000 999999 240 } 'ERR_G3_ROUTE_WINDOW' 'past capture deadline refuses'

# --- Route apply/restore against a mocked route inventory -------------------------------
$net = @{}
function Reset-Net {
    $net.Routes = [Collections.Generic.List[hashtable]]::new()
    $net.Routes.Add(@{ Prefix = '0.0.0.0/0'; InterfaceIndex = 7; NextHop = '203.0.113.1'; Store = 'ActiveStore' })
    $net.Removed = [Collections.Generic.List[hashtable]]::new()
    $net.Emitted = [Collections.Generic.List[string]]::new()
    $net.Signals = @{}
    $net.SignalAfterPolls = -1
    $net.Polls = 0
    $net.NewCalls = 0
    $net.NewRoute = { param($Prefix,$If,$Hop) $r = @{ Prefix = $Prefix; InterfaceIndex = $If; NextHop = $Hop; Store = 'ActiveStore' }; $net.Routes.Add($r); $r }
    $net.RemoveRoute = { param($Route) $null = $net.Routes.Remove($Route); $net.Removed.Add($Route) }
    $net.Select = $null
    $net.InventoryFails = $false
    $net.RestoredAt = $null
    $net.AfterRestore = $null
    $net.Boot = 1700000000000L
    $clock.Tick = 1000000L
}
$routeOps = @{
    Tick = { $clock.Tick }
    BootMs = { $net.Boot }
    Sleep = { param([int]$Ms) $clock.Tick += $Ms }
    SelectRoute = {
        param([string]$Receiver)
        if ($net.Select) { return (& $net.Select $Receiver) }
        $exact = @($net.Routes | Where-Object { $_.Prefix -ceq "$Receiver/32" -and $_.Store -ceq 'ActiveStore' })
        if ($exact.Count) { $exact[0] } else { $net.Routes[0] }
    }
    GetPrefixRoutes = { param([string]$Prefix) if ($net.InventoryFails) { throw 'cim' }; @($net.Routes | Where-Object { $_.Prefix -ceq $Prefix }) }
    NewRoute = { param($Prefix,$If,$Hop) $net.NewCalls++; & $net.NewRoute $Prefix $If $Hop }
    RemoveRoute = { param($Route) & $net.RemoveRoute $Route; if ($net.AfterRestore) { & $net.AfterRestore } }
    SignalPresent = {
        param([string]$Name)
        if ($Name -ceq 'observed') { $net.Polls++ }
        if ($net.SignalAfterPolls -ge 0 -and $net.Polls -gt $net.SignalAfterPolls -and $net.Signals.ContainsKey($Name)) { return $true }
        $false
    }
    Emit = { param([string]$Marker) if ($Marker -ceq 'G3_ROUTE_RESTORED') { $net.RestoredAt = $clock.Tick }; $net.Emitted.Add($Marker) }
}
$applyBy = 1120000L
$deadlineTick = 1900000L
function Emitted { ($net.Emitted | ForEach-Object { ($_ -split ' ')[0] }) -join ',' }

Reset-Net
$other = @{ Prefix = '198.51.100.8/32'; InterfaceIndex = 23; NextHop = '192.0.2.1'; Store = 'ActiveStore' }
$net.Routes.Add($other)
$net.Signals.observed = $true
$net.SignalAfterPolls = 3
Check ((Invoke-G3RouteApply $plan $routeOps $applyBy $deadlineTick) -ceq 'RESTORED') 'observed drift applies and restores'
Check ((Emitted) -ceq 'G3_ROUTE_BASELINE_OK,G3_ROUTE_CREATED,G3_ROUTE_APPLIED,G3_ROUTE_OBSERVED,G3_ROUTE_RESTORED') 'route markers are ordered for the observer'
Check ($net.Emitted[1] -ceq "G3_ROUTE_CREATED plan=$planSha boot=1700000000000 tick=1000000") 'creation evidence binds plan, boot and tick'
Check ($net.Removed.Count -eq 1 -and $net.Removed[0].Prefix -ceq '198.51.100.7/32' -and $net.Routes.Contains($other) -and $net.Routes.Count -eq 2) 'exact restore removes only the created route'

Reset-Net
$net.Select = { param($r) @{ Prefix = '0.0.0.0/0'; InterfaceIndex = 9; NextHop = '203.0.113.1' } }
Refuses { Invoke-G3RouteApply $plan $routeOps $applyBy $deadlineTick } 'ERR_G3_ROUTE_BASELINE' 'baseline interface mismatch refuses before mutation'
Check ($net.NewCalls -eq 0 -and (Emitted) -ceq '') 'no route is created on baseline mismatch'
Reset-Net
$net.Select = { param($r) @{ Prefix = '0.0.0.0/0'; InterfaceIndex = 7; NextHop = '203.0.113.9' } }
Refuses { Invoke-G3RouteApply $plan $routeOps $applyBy $deadlineTick } 'ERR_G3_ROUTE_BASELINE' 'baseline next-hop mismatch refuses'
Reset-Net
$preexisting = @{ Prefix = '198.51.100.7/32'; InterfaceIndex = 23; NextHop = '192.0.2.1'; Store = 'PersistentStore' }
$net.Routes.Add($preexisting)
Refuses { Invoke-G3RouteApply $plan $routeOps $applyBy $deadlineTick } 'ERR_G3_ROUTE_EXISTS' 'pre-existing route for the prefix refuses'
Check ($net.NewCalls -eq 0 -and $net.Removed.Count -eq 0 -and $net.Routes.Contains($preexisting)) 'a pre-existing route is never removed by Apply'
Reset-Net
$net.InventoryFails = $true
Refuses { Invoke-G3RouteApply $plan $routeOps $applyBy $deadlineTick } 'ERR_G3_ROUTE_INVENTORY' 'route inventory failure refuses'

Reset-Net
$net.NewRoute = { param($Prefix,$If,$Hop) throw 'New-NetRoute failed' }
Refuses { Invoke-G3RouteApply $plan $routeOps $applyBy $deadlineTick } 'ERR_G3_ROUTE_APPLY' 'apply failure refuses'
Check ((Emitted) -ceq 'G3_ROUTE_BASELINE_OK,G3_ROUTE_ABSENT' -and $net.Removed.Count -eq 0) 'apply failure verifies the baseline without removing anything'
Reset-Net
$net.NewRoute = { param($Prefix,$If,$Hop) $net.Routes.Add(@{ Prefix = $Prefix; InterfaceIndex = $If; NextHop = $Hop; Store = 'ActiveStore' }); throw 'late failure' }
Refuses { Invoke-G3RouteApply $plan $routeOps $applyBy $deadlineTick } 'ERR_G3_ROUTE_APPLY_UNCERTAIN' 'a row appearing after a failed add is unattributed'
Check ($net.Removed.Count -eq 0 -and (Emitted) -ceq 'G3_ROUTE_BASELINE_OK') 'an unattributed row is never removed and no creation evidence is written'

Reset-Net
$net.Select = { param($r) $net.Routes[0] }
Refuses { Invoke-G3RouteApply $plan $routeOps $applyBy $deadlineTick } 'ERR_G3_ROUTE_READBACK' 'readback refuses when Windows does not select the drift route'
Check ($net.Removed.Count -eq 1 -and (Emitted) -ceq 'G3_ROUTE_BASELINE_OK,G3_ROUTE_CREATED,G3_ROUTE_RESTORED') 'readback failure removes the created route before reporting'
Reset-Net
$net.NewRoute = { param($Prefix,$If,$Hop) $r = @{ Prefix = $Prefix; InterfaceIndex = $If; NextHop = '192.0.2.99'; Store = 'ActiveStore' }; $net.Routes.Add($r); $r }
Refuses { Invoke-G3RouteApply $plan $routeOps $applyBy $deadlineTick } 'ERR_G3_ROUTE_RESTORE_DRIFT' 'readback mismatch on the created row refuses blind removal'
Check ($net.Removed.Count -eq 0) 'a route that does not match the plan is left for owner reconciliation'

Reset-Net
Refuses { Invoke-G3RouteApply $plan $routeOps $applyBy $deadlineTick } 'ERR_G3_ROUTE_OBSERVE_TIMEOUT' 'missing observation signal times out'
Check ((Emitted) -ceq 'G3_ROUTE_BASELINE_OK,G3_ROUTE_CREATED,G3_ROUTE_APPLIED,G3_ROUTE_DEADLINE,G3_ROUTE_RESTORED' -and
    $net.RestoredAt -ge 1240000 -and $net.RestoredAt -le 1241000 -and $net.Routes.Count -eq 1) 'observation timeout restores after observe_seconds on the tick clock'
Reset-Net
$p = NewPlan
$p.observe_seconds = 480
$b = PlanBytes $p
$longPlan = ConvertFrom-G3RoutePlan $b (Hex $b)
$w = Get-G3RouteWindow 1000000 1900000 480
$clock.Tick = $w.ApplyNotAfterTick
Refuses { Invoke-G3RouteApply $longPlan $routeOps $w.ApplyNotAfterTick 1900000 } 'ERR_G3_ROUTE_OBSERVE_TIMEOUT' 'latest admissible apply still times out inside the window'
Check ($null -ne $net.RestoredAt -and $net.RestoredAt -le $w.RestoreByTick -and $net.RestoredAt + 180000 -le 1900000) 'restore lands before the capture publication margin'
Reset-Net
Refuses { Invoke-G3RouteApply $longPlan $routeOps $applyBy ($clock.Tick + 240000) } 'ERR_G3_ROUTE_OBSERVE_TIMEOUT' 'restore deadline caps a longer observe window'
Check ($null -ne $net.RestoredAt -and $net.RestoredAt -le $clock.Tick -and $net.RestoredAt -le 1000000 + 60000 + 1000) 'restore happens at the hard deadline, not after the observe window'
Reset-Net
$net.Signals.observed = $true
$net.SignalAfterPolls = 0
$net.AfterRestore = { $clock.Tick = 1790000 }
Refuses { Invoke-G3RouteApply $plan $routeOps $applyBy 1900000 } 'ERR_G3_ROUTE_RESTORE_LATE' 'a restore that eats the publication margin is reported'
Check ($net.Emitted[-1] -ceq 'G3_ROUTE_RESTORED') 'late restore is still proven by its marker'
Reset-Net
Refuses { Invoke-G3RouteApply $plan $routeOps ($clock.Tick - 1) $deadlineTick } 'ERR_G3_ROUTE_LAUNCH_STALE' 'late UAC approval refuses before inventory'
Refuses { Invoke-G3RouteApply $plan $routeOps $applyBy ($clock.Tick + 180000 + 29000) } 'ERR_G3_ROUTE_WINDOW_SHORT' 'restore deadline too close refuses'
Check ($net.NewCalls -eq 0) 'early refusals never mutate routes'

Reset-Net
$net.Signals.abort = $true
$net.SignalAfterPolls = 0
Refuses { Invoke-G3RouteApply $plan $routeOps $applyBy $deadlineTick } 'ERR_G3_ROUTE_ABORTED' 'abort signal ends the window'
Check ($net.Removed.Count -eq 1 -and $net.Emitted[-1] -ceq 'G3_ROUTE_RESTORED') 'abort restores immediately'
Reset-Net
$net.Signals.observed = $true
$net.SignalAfterPolls = 0
$net.RemoveRoute = { param($Route) }
Refuses { Invoke-G3RouteApply $plan $routeOps $applyBy $deadlineTick } 'ERR_G3_ROUTE_RESTORE_VERIFY' 'restore readback refuses when the route remains'
Reset-Net
$net.Signals.observed = $true
$net.SignalAfterPolls = 0
$net.RemoveRoute = { param($Route) throw 'Remove-NetRoute failed' }
Refuses { Invoke-G3RouteApply $plan $routeOps $applyBy $deadlineTick } 'ERR_G3_ROUTE_REMOVE' 'remove failure is reported'
Reset-Net
$net.Signals.observed = $true
$net.SignalAfterPolls = 0
$net.RemoveRoute = { param($Route) $null = $net.Routes.Remove($Route); $net.Select = { param($r) @{ Prefix = '0.0.0.0/0'; InterfaceIndex = 23; NextHop = '192.0.2.1' } } }
Refuses { Invoke-G3RouteApply $plan $routeOps $applyBy $deadlineTick } 'ERR_G3_ROUTE_RESTORE_VERIFY' 'restore requires the original route to be selected again'

# --- Production signal reader, without mocking it --------------------------------------------
$sigDir = "$fx\signals"
$null = New-Item -ItemType Directory -Path $sigDir
$sigId = '5a' * 16
$hostOps = New-G3RouteHostOps $sigDir $sigId
Check (-not (& $hostOps.SignalPresent 'observed') -and -not (& $hostOps.SignalPresent 'abort')) 'production signal reader runs after its factory returns'
Refuses { & $hostOps.SignalPresent 'other' } 'ERR_G3_ROUTE_SIGNAL' 'production signal reader refuses unknown signals'
$hybrid = $routeOps.Clone()
foreach ($k in @('SignalPresent','Sleep','Tick')) { $hybrid[$k] = $hostOps[$k] }
Reset-Net
$liveDeadline = [Environment]::TickCount64 + 600000
$writer = [Diagnostics.Process]::Start($cmdExe,"/d /c ping -n 3 127.0.0.1 >nul & type nul > `"$sigDir\$sigId.observed`"")
$windowOpened = [Environment]::TickCount64
Check ((Invoke-G3RouteApply $plan $hybrid ([Environment]::TickCount64 + 60000) $liveDeadline) -ceq 'RESTORED' -and
    (Emitted) -ceq 'G3_ROUTE_BASELINE_OK,G3_ROUTE_CREATED,G3_ROUTE_APPLIED,G3_ROUTE_OBSERVED,G3_ROUTE_RESTORED' -and
    [Environment]::TickCount64 - $windowOpened -ge 1000) 'the observation window stays open until the real observed signal file appears'
$null = $writer.WaitForExit(10000)
$writer.Dispose()
Remove-Item "$sigDir\$sigId.observed"
[IO.File]::WriteAllText("$sigDir\$sigId.abort",'abort')
Reset-Net
Refuses { Invoke-G3RouteApply $plan $hybrid ([Environment]::TickCount64 + 60000) $liveDeadline } 'ERR_G3_ROUTE_ABORTED' 'the real abort signal file ends the window'

# --- Lost-console route recovery is limited to routes this run created -----------------------
function Evidence([string[]]$Tokens,[string]$Nonce = ('a' * 32)) {
    $text = Line "G3_LAUNCH_STARTED pid=88 start=1 launch=$Nonce"
    foreach ($t in $Tokens) { $text += Line $t }
    ConvertFrom-G3MarkerText $text $Nonce
}
$createdEvidence = Evidence @('G3_ROUTE_BASELINE_OK',"G3_ROUTE_CREATED plan=$planSha boot=1700000000000 tick=900000",'G3_ROUTE_APPLIED')
Reset-Net
$ours = @{ Prefix = '198.51.100.7/32'; InterfaceIndex = 23; NextHop = '192.0.2.1'; Store = 'ActiveStore' }
$net.Routes.Add($ours)
$net.Routes.Add($other)
Check ((Invoke-G3RouteRecover $plan $routeOps $createdEvidence) -ceq 'RESTORED' -and $net.Removed.Count -eq 1 -and $net.Routes.Contains($other)) 'recovery removes the route the named Apply created'
foreach ($scenario in @(
    @{ Name = 'an Apply lost before preflight'; Tokens = @() },
    @{ Name = 'an Apply refused by its pre-existing route check'; Tokens = @('G3_LAUNCH_EXIT ERR_G3_ROUTE_EXISTS') },
    @{ Name = 'an Apply whose add failed'; Tokens = @('G3_ROUTE_BASELINE_OK','G3_LAUNCH_EXIT ERR_G3_ROUTE_APPLY_UNCERTAIN') })) {
    $lost = $scenario
    Reset-Net
    $net.Routes.Add($preexisting.Clone())
    $net.Routes[1].Store = 'ActiveStore'
    Refuses { Invoke-G3RouteRecover $plan $routeOps (Evidence $lost.Tokens) } 'ERR_G3_ROUTE_ATTRIBUTION' "recovery refuses a matching pre-existing route after $($lost.Name)"
    Check ($net.Removed.Count -eq 0 -and $net.Routes.Count -eq 2) "the pre-existing route survives $($lost.Name)"
}
Reset-Net
$net.Routes.Add($ours.Clone())
Refuses { Invoke-G3RouteRecover $plan $routeOps (Evidence @("G3_ROUTE_CREATED plan=$('0' * 64) boot=1700000000000 tick=900000")) } 'ERR_G3_ROUTE_ATTRIBUTION' 'creation evidence for another plan refuses'
$net.Boot = 1700000300000L
Refuses { Invoke-G3RouteRecover $plan $routeOps $createdEvidence } 'ERR_G3_ROUTE_RECOVER_BOOT' 'a matching route on a later boot is not ours'
$net.Boot = 1700000000000L
$clock.Tick = 800000
Refuses { Invoke-G3RouteRecover $plan $routeOps $createdEvidence } 'ERR_G3_ROUTE_RECOVER_BOOT' 'a tick count below the creation tick proves a reboot'
Check ($net.Removed.Count -eq 0) 'boot mismatch removes nothing'
Reset-Net
Check ((Invoke-G3RouteRecover $plan $routeOps $createdEvidence) -ceq 'ABSENT' -and (Emitted) -ceq 'G3_ROUTE_ABSENT') 'recovery after reboot confirms absence and baseline'
Reset-Net
$net.Select = { param($r) @{ Prefix = '0.0.0.0/0'; InterfaceIndex = 23; NextHop = '192.0.2.1' } }
Refuses { Invoke-G3RouteRecover $plan $routeOps $createdEvidence } 'ERR_G3_ROUTE_BASELINE' 'recovery refuses an unexpected selected route'
Reset-Net
$net.Routes.Add(@{ Prefix = '198.51.100.7/32'; InterfaceIndex = 23; NextHop = '192.0.2.50'; Store = 'ActiveStore' })
Refuses { Invoke-G3RouteRecover $plan $routeOps $createdEvidence } 'ERR_G3_ROUTE_RECOVER_AMBIGUOUS' 'recovery refuses a non-matching route'
Check ($net.Removed.Count -eq 0) 'non-matching route is not removed'
Reset-Net
$net.Routes.Add($ours.Clone())
$net.Routes.Add($preexisting.Clone())
Refuses { Invoke-G3RouteRecover $plan $routeOps $createdEvidence } 'ERR_G3_ROUTE_RECOVER_AMBIGUOUS' 'recovery refuses duplicate stores'
Reset-Net
$net.Routes.Add($ours.Clone())
Refuses { Invoke-G3RouteRecover $plan $routeOps (Evidence @("G3_ROUTE_CREATED plan=$planSha boot=1700000000000 tick=900000",'G3_ROUTE_RESTORED')) } 'ERR_G3_ROUTE_ALREADY_RESTORED' 'no recovery after a confirmed restore'

Reset-Mock
$a32 = 'a' * 32
$am = "$ld\$a32.markers"
Refuses { Assert-G3RouteRecoverReady $mockOps $ld $a32 $planSha } 'ERR_G3_ROUTE_ATTRIBUTION' 'Medium recovery check needs the apply launch record'
$mock.Records["$ld\$a32.launch.json"] = (@{ nonce = $a32; action = 'RouteApply' } | ConvertTo-Json -Compress)
Refuses { Assert-G3RouteRecoverReady $mockOps $ld $a32 $planSha } 'ERR_G3_ROUTE_NOT_STARTED' 'Medium recovery check refuses a launch that never started'
$mock.Evidence[$am] = (Started $a32 88) + (Line 'G3_ROUTE_BASELINE_OK')
$mock.Process[88] = 'Absent'
Refuses { Assert-G3RouteRecoverReady $mockOps $ld $a32 $planSha } 'ERR_G3_ROUTE_ATTRIBUTION' 'Medium recovery check refuses an Apply without creation evidence'
$mock.Evidence[$am] += (Line "G3_ROUTE_CREATED plan=$planSha boot=1 tick=2") + (Line 'G3_ROUTE_APPLIED')
Refuses { Assert-G3RouteRecoverReady $mockOps $ld $a32 ('0' * 64) } 'ERR_G3_ROUTE_ATTRIBUTION' 'Medium recovery check refuses a different plan'
$mock.Process[88] = 'Running'
Refuses { Assert-G3RouteRecoverReady $mockOps $ld $a32 $planSha } 'ERR_G3_LAUNCH_ACTIVE' 'recovery waits for the live apply session'
$mock.Process[88] = 'Inconclusive'
Refuses { Assert-G3RouteRecoverReady $mockOps $ld $a32 $planSha } 'ERR_G3_LAUNCH_INCONCLUSIVE' 'recovery refuses unproven absence'
$mock.Process[88] = 'Absent'
Assert-G3RouteRecoverReady $mockOps $ld $a32 $planSha
Check $true 'recovery proceeds after the exact apply process is absent'
$mock.Sd = New-Sd $userSid $elevatedAces
Refuses { Assert-G3RouteRecoverReady $mockOps $ld $a32 $planSha } 'ERR_G3_EVIDENCE' 'Medium-written creation evidence is refused'
$mock.Sd = $goodSd
$mock.Evidence[$am] += (Line 'G3_ROUTE_OBSERVED') + (Line 'G3_ROUTE_RESTORED') + (Line 'G3_LAUNCH_EXIT OK')
Refuses { Assert-G3RouteRecoverReady $mockOps $ld $a32 $planSha } 'ERR_G3_ROUTE_ALREADY_RESTORED' 'no recovery click after a confirmed restore'

# --- Route bootstrap command and route script entry refusals ------------------------------
$routeStub = "$fx\route-stub.ps1"
Write-Utf8 $routeStub 'param($Mode,$PlanBase64,$PlanSha256,$LaunchDir,$Nonce,$OwnerSid,$ApplyNotAfterTick,$Mailbox,$RequestSha256,$ApplyNonce) "$Mode|$PlanBase64|$PlanSha256|$LaunchDir|$Nonce|$OwnerSid|$ApplyNotAfterTick|$Mailbox|$RequestSha256|$ApplyNonce"'
$stubSha = Hex ([IO.File]::ReadAllBytes($routeStub))
$spec = @{ ScriptPath = $routeStub; ScriptSha256 = $stubSha; Mode = 'Apply'; PlanBytes = $planBytes; PlanSha256 = $planSha; LaunchDir = "$fx\launch"
    Nonce = 'b' * 32; OwnerSid = 'S-1-5-21-42-431-157-1111'; ApplyNotAfterTick = 11; Mailbox = 'D:\mailbox'; RequestSha256 = $requestSha; ApplyNonce = '' }
$routeCommand = New-G3RouteCommand $spec
$parts = (& ([scriptblock]::Create($routeCommand))).Split('|')
Check ($routeCommand -cnotmatch '[\r\n]' -and $parts[0] -ceq 'Apply' -and [Convert]::FromBase64String($parts[1]).Length -eq $planBytes.Length -and
    $parts[2] -ceq $planSha -and $parts[5] -ceq $spec.OwnerSid -and $parts[6] -ceq '11' -and $parts[7] -ceq 'D:\mailbox' -and $parts[8] -ceq $requestSha) 'route command passes plan, owner, deadline and capture request'
[IO.File]::AppendAllText($routeStub,' # drift')
Refuses { & ([scriptblock]::Create($routeCommand)) } 'ERR_G3_ROUTE_SCRIPT_HASH' 'route command refuses changed script bytes'
foreach ($bad in @(@{ LaunchDir = "$fx\la'unch" },@{ Mode = 'Delete' },@{ Mailbox = "D:\mail'box" },@{ RequestSha256 = 'xyz' },@{ OwnerSid = "S-1-5'" })) {
    $s = $spec.Clone()
    foreach ($k in $bad.Keys) { $s[$k] = $bad[$k] }
    Refuses { New-G3RouteCommand $s } 'ERR_G3_LAUNCH_COMMAND' "route command refuses a bad $(@($bad.Keys)[0])"
}
$routeScript = [scriptblock]::Create([IO.File]::ReadAllText("$testRoot/g3-route-drift.ps1"))
$goodDir = 'D:\ArxcovoData\g3\fedcba9876543210\scratch\launch'
$planB64 = [Convert]::ToBase64String($planBytes)
Refuses { & $routeScript -Mode Apply -PlanBase64 'x' -PlanSha256 $planSha -LaunchDir 'C:\Windows' -Nonce ('b' * 32) -OwnerSid $userSid } 'ERR_G3_ROUTE_LAUNCH' 'route script refuses a launch directory outside the attempt'
Refuses { & $routeScript -Mode Apply -PlanBase64 '!!' -PlanSha256 $planSha -LaunchDir $goodDir -Nonce ('b' * 32) -OwnerSid $userSid } 'ERR_G3_ROUTE_PLAN' 'route script refuses an unreadable plan before touching routes'
Refuses { & $routeScript -Mode Apply -PlanBase64 $planB64 -PlanSha256 $planSha -LaunchDir 'D:\ArxcovoData\g3\0123456789abcdef\scratch\launch' -Nonce ('b' * 32) -OwnerSid $userSid } 'ERR_G3_ROUTE_LAUNCH' 'route script refuses another attempt'
Refuses { & $routeScript -Mode Apply -PlanBase64 $planB64 -PlanSha256 $planSha -LaunchDir $goodDir -Nonce ('b' * 32) -OwnerSid 'S-1-5-21-1-2-3-4' } 'ERR_G3_ROUTE_TOKEN' 'route script refuses a token that is not the enrolled elevated owner'

# --- Run sheet blocks stay parseable ------------------------------------------------------
$docs = Join-Path $testRoot '..\..\docs'
foreach ($doc in @('g3-staging-run-sheet.md','dev-host-setup.md')) {
    $text = [IO.File]::ReadAllText((Join-Path $docs $doc))
    foreach ($block in [regex]::Matches($text,'(?ms)^[ \t]*```powershell\r?\n(.*?)^[ \t]*```')) {
        $tokens = $null
        $errors = $null
        $null = [Management.Automation.Language.Parser]::ParseInput($block.Groups[1].Value,[ref]$tokens,[ref]$errors)
        if ($errors.Count) { throw "FAIL $doc PowerShell block at offset $($block.Index): $($errors[0].Message)" }
    }
}
Check $true 'run sheet and host setup PowerShell blocks parse'

Write-Host "$count deterministic G3 launch checks passed"
# Child processes above exit non-zero on purpose. Any failed check throws before this line.
exit 0
