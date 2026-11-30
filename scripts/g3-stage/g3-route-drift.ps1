#Requires -Version 7.4
# Elevated, non-interactive G3 route drift. g3-launch.ps1 starts it through a click-only
# RunAs launch that held-reads and hash-checks these exact bytes. Apply adds one IPv4 /32
# ActiveStore route for the dedicated drift receiver only after proving the prefix absent,
# records that this launch created it, reads it back, waits for the observer's bounded
# signal on the qualifier's GetTickCount64 clock and removes only the route it created.
# Recover removes the route only with authenticated evidence that the named Apply created
# it on this boot. Live use is unverified on real hardware.
[CmdletBinding()]
param(
    [ValidateSet('Apply','Recover')][string]$Mode,
    [string]$PlanBase64,
    [string]$PlanSha256,
    [string]$LaunchDir,
    [string]$Nonce,
    [string]$OwnerSid,
    [long]$ApplyNotAfterTick,
    [string]$Mailbox,
    [string]$RequestSha256,
    [string]$ApplyNonce
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$G3RouteUacMs = 120000
$G3RouteRestoreMs = 60000
$G3RoutePublishMs = 120000
$G3CaptureWaitMs = 900000
$G3CaptureSlackMs = 30000
$G3RouteBootSlackMs = 120000

function Test-G3RouteIpv4([object]$Value,[switch]$AllowAny) {
    $ip = $null
    $Value -is [string] -and [Net.IPAddress]::TryParse($Value,[ref]$ip) -and
        $ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork -and $ip.ToString() -ceq $Value -and
        ($AllowAny -or $Value -cne '0.0.0.0')
}

function ConvertFrom-G3RoutePlan([byte[]]$Bytes,[string]$Sha256) {
    if ($null -eq $Bytes -or $Bytes.Length -lt 2 -or $Bytes.Length -gt 4096) { throw 'ERR_G3_ROUTE_PLAN' }
    if ($Sha256 -cnotmatch '^[0-9a-f]{64}$' -or
        [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant() -cne $Sha256) {
        throw 'ERR_G3_ROUTE_PLAN_HASH'
    }
    try {
        $text = [Text.UTF8Encoding]::new($false,$true).GetString($Bytes)
        $doc = [Text.Json.JsonDocument]::Parse($text)
        try {
            $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            if ($doc.RootElement.ValueKind -ne 'Object') { throw 'shape' }
            foreach ($p in $doc.RootElement.EnumerateObject()) {
                if (-not $seen.Add($p.Name) -or $p.Value.ValueKind -in @('Object','Array')) { throw 'shape' }
            }
        } finally { $doc.Dispose() }
        $j = $text | ConvertFrom-Json -AsHashtable -Depth 2
    } catch { throw 'ERR_G3_ROUTE_PLAN' }
    $keys = @('version','attempt','receiver_ipv4','drift_interface_index','drift_next_hop_ipv4',
        'baseline_interface_index','baseline_next_hop_ipv4','observe_seconds')
    if ($j.Count -ne $keys.Count) { throw 'ERR_G3_ROUTE_PLAN' }
    foreach ($k in $keys) { if ($k -cnotin $j.Keys) { throw 'ERR_G3_ROUTE_PLAN' } }
    foreach ($k in @('version','drift_interface_index','baseline_interface_index','observe_seconds')) {
        if ($j[$k] -isnot [long]) { throw 'ERR_G3_ROUTE_PLAN' }
    }
    if ($j.version -ne 1 -or $j.attempt -isnot [string] -or $j.attempt -cnotmatch '^[0-9a-f]{16}$' -or
        -not (Test-G3RouteIpv4 $j.receiver_ipv4) -or -not (Test-G3RouteIpv4 $j.drift_next_hop_ipv4) -or
        -not (Test-G3RouteIpv4 $j.baseline_next_hop_ipv4 -AllowAny) -or
        $j.drift_interface_index -lt 1 -or $j.drift_interface_index -gt [uint32]::MaxValue -or
        $j.baseline_interface_index -lt 1 -or $j.baseline_interface_index -gt [uint32]::MaxValue -or
        $j.drift_interface_index -eq $j.baseline_interface_index -or
        $j.observe_seconds -lt 30 -or $j.observe_seconds -gt 480) { throw 'ERR_G3_ROUTE_PLAN' }
    @{
        Attempt = $j.attempt; Receiver = $j.receiver_ipv4; Prefix = "$($j.receiver_ipv4)/32"
        DriftIf = [uint32]$j.drift_interface_index; DriftHop = $j.drift_next_hop_ipv4
        BaseIf = [uint32]$j.baseline_interface_index; BaseHop = $j.baseline_next_hop_ipv4
        ObserveSeconds = [int]$j.observe_seconds; Sha256 = $Sha256
    }
}

function Get-G3CaptureDeadlineTick([byte[]]$Started,[byte[]]$Request,[string]$RequestSha256,[long]$NowTick) {
    # Binds the drift window to the exact capture request and the qualifier's GetTickCount64
    # clock. The mailbox reply wait starts after the fixture window opens, so
    # origin + window_start + 900 s is a guaranteed lower bound for the capture wait.
    if ($RequestSha256 -cnotmatch '\A[0-9a-f]{64}\z' -or $null -eq $Request -or $Request.Length -lt 2 -or
        [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Request)).ToLowerInvariant() -cne $RequestSha256) {
        throw 'ERR_G3_ROUTE_CAPTURE_REQUEST'
    }
    try {
        $text = [Text.UTF8Encoding]::new($false,$true).GetString($Started)
        $j = $text | ConvertFrom-Json -AsHashtable -Depth 3
    } catch { throw 'ERR_G3_ROUTE_STARTED' }
    $keys = @('request_sha256','origin_uptime_ms','window_start_ms','cutoff_ms')
    if ($j -isnot [Collections.IDictionary] -or $j.Count -ne $keys.Count) { throw 'ERR_G3_ROUTE_STARTED' }
    foreach ($k in $keys) { if ($k -cnotin $j.Keys) { throw 'ERR_G3_ROUTE_STARTED' } }
    foreach ($k in $keys[1..3]) { if ($j[$k] -isnot [long] -or $j[$k] -lt 0 -or $j[$k] -gt 1e15) { throw 'ERR_G3_ROUTE_STARTED' } }
    $digest = @($j.request_sha256)
    if ($digest.Count -ne 32) { throw 'ERR_G3_ROUTE_STARTED' }
    $hex = foreach ($b in $digest) {
        if ($b -isnot [long] -or $b -lt 0 -or $b -gt 255) { throw 'ERR_G3_ROUTE_STARTED' }
        '{0:x2}' -f $b
    }
    if (($hex -join '') -cne $RequestSha256) { throw 'ERR_G3_ROUTE_CAPTURE_REQUEST' }
    $opened = $j.origin_uptime_ms + $j.window_start_ms
    $cutoff = $j.origin_uptime_ms + $j.cutoff_ms
    if ($j.window_start_ms -ge $j.cutoff_ms -or $opened -gt $NowTick) { throw 'ERR_G3_ROUTE_STARTED' }
    [Math]::Min($opened + $G3CaptureWaitMs,$cutoff) - $G3CaptureSlackMs
}

function Get-G3RouteWindow([long]$NowTick,[long]$DeadlineTick,[int]$ObserveSeconds) {
    # UAC click, observation, a restore allowance and the observer's publication margin
    # must all fit before the capture deadline. RestoreBy leaves both allowances after it.
    if ($DeadlineTick -le $NowTick -or $DeadlineTick - $NowTick -gt $G3CaptureWaitMs) { throw 'ERR_G3_ROUTE_WINDOW' }
    if ($NowTick + $G3RouteUacMs + 1000L * $ObserveSeconds + $G3RouteRestoreMs + $G3RoutePublishMs -gt $DeadlineTick) {
        throw 'ERR_G3_ROUTE_WINDOW_SHORT'
    }
    @{ ApplyNotAfterTick = $NowTick + $G3RouteUacMs; RestoreByTick = $DeadlineTick - $G3RouteRestoreMs - $G3RoutePublishMs }
}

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

function Test-G3RouteRow($Row,[uint32]$If,[string]$Hop) {
    $null -ne $Row -and [uint32]$Row.InterfaceIndex -eq $If -and [string]$Row.NextHop -ceq $Hop
}

function Assert-G3RouteSelection($Ops,$Plan,[uint32]$If,[string]$Hop,[string]$Code) {
    try { $sel = & $Ops.SelectRoute $Plan.Receiver } catch { throw $Code }
    if (-not (Test-G3RouteRow $sel $If $Hop)) { throw $Code }
}

function Get-G3RoutePrefixRows($Ops,$Plan) {
    try { $rows = @(& $Ops.GetPrefixRoutes $Plan.Prefix) } catch { throw 'ERR_G3_ROUTE_INVENTORY' }
    foreach ($row in $rows) { if ([string]$row.Prefix -cne $Plan.Prefix) { throw 'ERR_G3_ROUTE_INVENTORY' } }
    ,$rows
}

function Remove-G3OwnedRoute($Ops,$Plan,$Route) {
    # Removes only a route this run proved it created, and only while it is the sole exact row.
    $rows = Get-G3RoutePrefixRows $Ops $Plan
    if ($rows.Count -ne 1 -or -not (Test-G3RouteRow $rows[0] $Plan.DriftIf $Plan.DriftHop)) { throw 'ERR_G3_ROUTE_RESTORE_DRIFT' }
    try { & $Ops.RemoveRoute $Route } catch { throw 'ERR_G3_ROUTE_REMOVE' }
    if ((Get-G3RoutePrefixRows $Ops $Plan).Count -ne 0) { throw 'ERR_G3_ROUTE_RESTORE_VERIFY' }
    Assert-G3RouteSelection $Ops $Plan $Plan.BaseIf $Plan.BaseHop 'ERR_G3_ROUTE_RESTORE_VERIFY'
}

function Invoke-G3RouteApply($Plan,$Ops,[long]$ApplyNotAfterTick,[long]$DeadlineTick) {
    $now = [long](& $Ops.Tick)
    if ($now -gt $ApplyNotAfterTick) { throw 'ERR_G3_ROUTE_LAUNCH_STALE' }
    $restoreBy = $DeadlineTick - $G3RouteRestoreMs - $G3RoutePublishMs
    if ($restoreBy -lt $now + 30000) { throw 'ERR_G3_ROUTE_WINDOW_SHORT' }
    Assert-G3RouteSelection $Ops $Plan $Plan.BaseIf $Plan.BaseHop 'ERR_G3_ROUTE_BASELINE'
    if ((Get-G3RoutePrefixRows $Ops $Plan).Count -ne 0) { throw 'ERR_G3_ROUTE_EXISTS' }
    & $Ops.Emit 'G3_ROUTE_BASELINE_OK'
    $held = $null
    try { $held = & $Ops.NewRoute $Plan.Prefix $Plan.DriftIf $Plan.DriftHop } catch { $held = $null }
    if ($null -eq $held) {
        # Ownership of any row that appeared cannot be proven, so nothing is removed.
        $after = try { (Get-G3RoutePrefixRows $Ops $Plan).Count } catch { -1 }
        if ($after -ne 0) { throw 'ERR_G3_ROUTE_APPLY_UNCERTAIN' }
        Assert-G3RouteSelection $Ops $Plan $Plan.BaseIf $Plan.BaseHop 'ERR_G3_ROUTE_RESTORE_VERIFY'
        & $Ops.Emit 'G3_ROUTE_ABSENT'
        throw 'ERR_G3_ROUTE_APPLY'
    }
    $created = [long](& $Ops.Tick)
    & $Ops.Emit "G3_ROUTE_CREATED plan=$($Plan.Sha256) boot=$([long](& $Ops.BootMs)) tick=$created"
    $primary = $null
    $outcome = 'OBSERVED'
    try {
        $rows = Get-G3RoutePrefixRows $Ops $Plan
        if ($rows.Count -ne 1 -or -not (Test-G3RouteRow $rows[0] $Plan.DriftIf $Plan.DriftHop)) { throw 'ERR_G3_ROUTE_READBACK' }
        Assert-G3RouteSelection $Ops $Plan $Plan.DriftIf $Plan.DriftHop 'ERR_G3_ROUTE_READBACK'
        & $Ops.Emit 'G3_ROUTE_APPLIED'
        $deadline = [Math]::Min($restoreBy,$created + 1000L * $Plan.ObserveSeconds)
        while ($true) {
            if (& $Ops.SignalPresent 'abort') { $outcome = 'ABORTED'; break }
            if (& $Ops.SignalPresent 'observed') { break }
            if ([long](& $Ops.Tick) -ge $deadline) { $outcome = 'DEADLINE'; break }
            & $Ops.Sleep 250
        }
        & $Ops.Emit "G3_ROUTE_$outcome"
    } catch { $primary = $_ }
    finally {
        try {
            Remove-G3OwnedRoute $Ops $Plan $held
            & $Ops.Emit 'G3_ROUTE_RESTORED'
        } catch {
            $c = [regex]::Match($_.Exception.Message,'\bERR_[A-Z0-9_]+\b')
            throw $(if ($c.Success) { $c.Value } else { 'ERR_G3_ROUTE_RESTORE' })
        }
    }
    if ($null -ne $primary) { throw $primary }
    # The restore allowance is a budget, not proof. A restore that eats the publication
    # margin is reported so the observer does not rely on the capture window.
    if ([long](& $Ops.Tick) -gt $DeadlineTick - $G3RoutePublishMs) { throw 'ERR_G3_ROUTE_RESTORE_LATE' }
    if ($outcome -ceq 'ABORTED') { throw 'ERR_G3_ROUTE_ABORTED' }
    if ($outcome -ceq 'DEADLINE') { throw 'ERR_G3_ROUTE_OBSERVE_TIMEOUT' }
    'RESTORED'
}

function Invoke-G3RouteRecover($Plan,$Ops,$Evidence) {
    # Evidence is the authenticated marker log of the named Apply launch.
    $created = @($Evidence | Where-Object { $_.Token -ceq 'G3_ROUTE_CREATED' })
    if ($created.Count -ne 1) { throw 'ERR_G3_ROUTE_ATTRIBUTION' }
    $m = [regex]::Match($created[0].Detail,'\Aplan=([0-9a-f]{64}) boot=([0-9]+) tick=([0-9]+)\z')
    if (-not $m.Success -or $m.Groups[1].Value -cne $Plan.Sha256) { throw 'ERR_G3_ROUTE_ATTRIBUTION' }
    if (@($Evidence | Where-Object { $_.Token -ceq 'G3_ROUTE_RESTORED' }).Count -ne 0) { throw 'ERR_G3_ROUTE_ALREADY_RESTORED' }
    $rows = Get-G3RoutePrefixRows $Ops $Plan
    if ($rows.Count -eq 0) {
        Assert-G3RouteSelection $Ops $Plan $Plan.BaseIf $Plan.BaseHop 'ERR_G3_ROUTE_BASELINE'
        & $Ops.Emit 'G3_ROUTE_ABSENT'
        return 'ABSENT'
    }
    $nowTick = [long](& $Ops.Tick)
    if ($nowTick -lt [long]$m.Groups[3].Value -or
        [Math]::Abs([long](& $Ops.BootMs) - [long]$m.Groups[2].Value) -gt $G3RouteBootSlackMs) { throw 'ERR_G3_ROUTE_RECOVER_BOOT' }
    if ($rows.Count -ne 1 -or -not (Test-G3RouteRow $rows[0] $Plan.DriftIf $Plan.DriftHop)) { throw 'ERR_G3_ROUTE_RECOVER_AMBIGUOUS' }
    Remove-G3OwnedRoute $Ops $Plan $rows[0]
    & $Ops.Emit 'G3_ROUTE_RESTORED'
    'RESTORED'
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

function Read-G3MailboxBytes([string]$Path,[int]$Max) {
    if (([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'ERR_G3_ROUTE_STARTED' }
    $f = [IO.FileStream]::new($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if ($f.Length -lt 2 -or $f.Length -gt $Max) { throw 'ERR_G3_ROUTE_STARTED' }
        $b = [byte[]]::new($f.Length)
        $f.ReadExactly($b)
        ,$b
    } finally { $f.Dispose() }
}

function New-G3RouteHostOps([string]$Dir,[string]$Id) {
    # Signal paths are bound into the closure; the factory's locals are gone when it is called.
    $signals = @{ observed = [IO.Path]::Combine($Dir,"$Id.observed"); abort = [IO.Path]::Combine($Dir,"$Id.abort") }
    $signalPresent = {
        param([string]$Name)
        if (-not $signals.ContainsKey($Name)) { throw 'ERR_G3_ROUTE_SIGNAL' }
        [IO.File]::Exists($signals[$Name])
    }.GetNewClosure()
    @{
        Tick = { [Environment]::TickCount64 }
        BootMs = { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() - [Environment]::TickCount64 }
        SelectRoute = {
            param([string]$Receiver)
            $routes = @(Find-NetRoute -RemoteIPAddress $Receiver -ErrorAction Stop |
                Where-Object { $_.PSObject.Properties['DestinationPrefix'] -and $_.PSObject.Properties['NextHop'] })
            if ($routes.Count -ne 1) { throw 'ERR_G3_ROUTE_SELECTION' }
            @{ Prefix = $routes[0].DestinationPrefix; InterfaceIndex = $routes[0].InterfaceIndex; NextHop = $routes[0].NextHop }
        }
        GetPrefixRoutes = {
            param([string]$Prefix)
            foreach ($store in @('ActiveStore','PersistentStore')) {
                Get-NetRoute -AddressFamily IPv4 -PolicyStore $store -ErrorAction Stop | Where-Object DestinationPrefix -EQ $Prefix |
                    ForEach-Object { @{ Prefix = $_.DestinationPrefix; InterfaceIndex = $_.InterfaceIndex; NextHop = $_.NextHop; Store = $store } }
            }
        }
        NewRoute = {
            param([string]$Prefix,[uint32]$If,[string]$Hop)
            $r = @(New-NetRoute -AddressFamily IPv4 -DestinationPrefix $Prefix -InterfaceIndex $If -NextHop $Hop `
                -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop)
            if ($r.Count -ne 1) { throw 'ERR_G3_ROUTE_APPLY' }
            $r[0]
        }
        RemoveRoute = {
            param($Route)
            if ($Route -is [hashtable]) {
                $Route = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -DestinationPrefix $Route.Prefix `
                    -InterfaceIndex $Route.InterfaceIndex -NextHop $Route.NextHop -ErrorAction Stop)
                if ($Route.Count -ne 1) { throw 'ERR_G3_ROUTE_RECOVER_AMBIGUOUS' }
                $Route = $Route[0]
            }
            Remove-NetRoute -InputObject $Route -Confirm:$false -ErrorAction Stop
        }
        SignalPresent = $signalPresent
        Sleep = { param([int]$Ms) Start-Sleep -Milliseconds $Ms }
        Emit = { param([string]$Marker) Write-Host $Marker }
    }
}

if (-not $Mode) { return }
try {
    if ($LaunchDir -cnotmatch '\AD:\\ArxcovoData\\g3\\[0-9a-f]{16}\\scratch\\launch\z' -or $Nonce -cnotmatch '\A[0-9a-f]{32}\z' -or
        $OwnerSid -cnotmatch '\AS-1-(5-21|12-1)(-[0-9]+){3,}\z') {
        throw 'ERR_G3_ROUTE_LAUNCH'
    }
    try { $planBytes = [Convert]::FromBase64String($PlanBase64) } catch { throw 'ERR_G3_ROUTE_PLAN' }
    $plan = ConvertFrom-G3RoutePlan $planBytes $PlanSha256
    if (-not $LaunchDir.StartsWith("D:\ArxcovoData\g3\$($plan.Attempt)\",[StringComparison]::Ordinal)) { throw 'ERR_G3_ROUTE_LAUNCH' }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($identity.User.Value -cne $OwnerSid -or
        -not [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'ERR_G3_ROUTE_TOKEN'
    }
    $ops = New-G3RouteHostOps $LaunchDir $Nonce
    if ($Mode -ceq 'Apply') {
        if ($Mailbox -cnotmatch '\AD:\\(?:[A-Za-z0-9_.-]+\\)*[A-Za-z0-9_.-]+\z' -or $Mailbox -match '\\\.\.?(\\|\z)') { throw 'ERR_G3_ROUTE_STARTED' }
        $request = Read-G3MailboxBytes "$Mailbox\request.json" 1048576
        $started = Read-G3MailboxBytes "$Mailbox\started.json" 4096
        $deadline = Get-G3CaptureDeadlineTick $started $request $RequestSha256 ([Environment]::TickCount64)
        $null = Invoke-G3RouteApply $plan $ops $ApplyNotAfterTick $deadline
    } else {
        if ($ApplyNonce -cnotmatch '\A[0-9a-f]{32}\z') { throw 'ERR_G3_ROUTE_ATTRIBUTION' }
        $evidence = Read-G3HeldEvidence "$LaunchDir\$ApplyNonce.markers" 65536
        if (-not (Test-G3EvidenceSecurity $evidence.Sd 'S-1-5-32-544')) { throw 'ERR_G3_EVIDENCE' }
        $null = Invoke-G3RouteRecover $plan $ops (ConvertFrom-G3MarkerText $evidence.Text $ApplyNonce)
    }
} catch {
    $code = [regex]::Match($_.Exception.Message,'\bERR_[A-Z0-9_]+\b')
    if ($code.Success) { throw $code.Value }
    throw 'ERR_G3_ROUTE_FAILED'
}
