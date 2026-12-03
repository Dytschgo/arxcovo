#Requires -Version 7.4
# G3 route drift creates a finite IPv4 ActiveStore lease. Windows expires
# the lease. Apply and Recover only verify the table after creation.

$G3RouteUacMs = 120000L
$G3RouteRestoreMs = 60000L
$G3RoutePublishMs = 120000L
$G3CaptureWaitMs = 900000L
$G3CaptureSlackMs = 30000L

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


function Initialize-G3RouteClock {
    if ('ArxG3RouteClock' -as [type]) { return }
    # Match the qualifier's GetTickCount64 and ProcessTelemetryIdInformation
    # boot-id query (crates/arxd/src/vm/windows/qualification/boot.rs).
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class ArxG3RouteClock {
    [DllImport("kernel32.dll", ExactSpelling = true)]
    public static extern long GetTickCount64();

    [DllImport("ntdll.dll", ExactSpelling = true)]
    private static extern int NtQueryInformationProcess(
        IntPtr process, uint informationClass, IntPtr buffer, uint capacity, out uint size);

    public static string BootId() {
        const int capacity = 16384;
        const int header = 92;
        var buffer = Marshal.AllocHGlobal(capacity);
        try {
            int status = NtQueryInformationProcess(new IntPtr(-1), 64, buffer, capacity, out uint size);
            if (status != 0 || size < header || size > capacity)
                throw new InvalidOperationException("ERR_G3_ROUTE_BOOT");
            int boot = Marshal.ReadInt32(buffer, 60);
            int headerLength = Marshal.ReadInt32(buffer);
            if (headerLength < header || headerLength > size ||
                Marshal.ReadInt32(buffer, 4) != Environment.ProcessId || boot == 0)
                throw new InvalidOperationException("ERR_G3_ROUTE_BOOT");
            return unchecked((uint)boot).ToString("x8");
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }
}
'@
}

# Native request and timing JSON is unambiguous: no object may repeat a key
# (compared ignoring case), and the request and each target admit only their
# native fields.
function Assert-G3UniqueJson([Text.Json.JsonElement]$Element) {
    if ($Element.ValueKind -eq [Text.Json.JsonValueKind]::Object) {
        $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($prop in $Element.EnumerateObject()) {
            if (-not $names.Add($prop.Name)) { throw 'duplicate' }
            Assert-G3UniqueJson $prop.Value
        }
    } elseif ($Element.ValueKind -eq [Text.Json.JsonValueKind]::Array) {
        foreach ($item in $Element.EnumerateArray()) { Assert-G3UniqueJson $item }
    }
}

function Assert-G3CaptureRequestShape([Text.Json.JsonElement]$Root) {
    if ($Root.ValueKind -ne [Text.Json.JsonValueKind]::Object) { throw 'shape' }
    Assert-G3UniqueJson $Root
    $fields = @('run','boot','generation','nonce','route','topology','policy','origin_port','mode',
        'host_port','profile','fixture_binding','targets','issued_ms','cutoff_ms')
    foreach ($prop in $Root.EnumerateObject()) {
        if ($prop.Name -cnotin $fields) { throw 'shape' }
    }
    $targets = [Text.Json.JsonElement]::new()
    if (-not $Root.TryGetProperty('targets',[ref]$targets)) { return }
    if ($targets.ValueKind -ne [Text.Json.JsonValueKind]::Array) { throw 'shape' }
    foreach ($target in $targets.EnumerateArray()) {
        if ($target.ValueKind -ne [Text.Json.JsonValueKind]::Object) { throw 'shape' }
        foreach ($prop in $target.EnumerateObject()) {
            if ($prop.Name -cnotin @('case','transport','identity','destination','evidence_type')) { throw 'shape' }
        }
    }
}

function Get-G3CaptureDeadlineTick([byte[]]$Started,[byte[]]$Request,[string]$RequestSha256,[string]$StartedSha256,[long]$NowTick) {
    if ($RequestSha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
        (Get-G3RouteSha256 $Request) -cne $RequestSha256) { throw 'ERR_G3_ROUTE_CAPTURE_REQUEST' }
    if ($StartedSha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
        (Get-G3RouteSha256 $Started) -cne $StartedSha256) { throw 'ERR_G3_ROUTE_CAPTURE_TIMING' }
    $utf8 = [Text.UTF8Encoding]::new($false,$true)
    $timing = $null
    $capture = $null
    try {
        $timing = [Text.Json.JsonDocument]::Parse($utf8.GetString($Started))
        $capture = [Text.Json.JsonDocument]::Parse($utf8.GetString($Request))
        $timingKeys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($prop in $timing.RootElement.EnumerateObject()) {
            if ($prop.Name -cnotin @('request_sha256','origin_uptime_ms','window_start_ms','cutoff_ms') -or
                -not $timingKeys.Add($prop.Name)) { throw 'shape' }
        }
        Assert-G3UniqueJson $timing.RootElement
        Assert-G3CaptureRequestShape $capture.RootElement
        $root = $timing.RootElement
        $digest = [Collections.Generic.List[byte]]::new()
        foreach ($item in $root.GetProperty('request_sha256').EnumerateArray()) { $digest.Add($item.GetByte()) }
        $issued = $capture.RootElement.GetProperty('issued_ms').GetInt64()
        $requestCutoff = $capture.RootElement.GetProperty('cutoff_ms').GetInt64()
        $origin = $root.GetProperty('origin_uptime_ms').GetInt64()
        $startedAt = $root.GetProperty('window_start_ms').GetInt64()
        $cutoff = $root.GetProperty('cutoff_ms').GetInt64()
    } catch { throw 'ERR_G3_ROUTE_STARTED' }
    finally {
        if ($null -ne $timing) { $timing.Dispose() }
        if ($null -ne $capture) { $capture.Dispose() }
    }
    if ([Convert]::ToHexString($digest.ToArray()).ToLowerInvariant() -cne $RequestSha256) { throw 'ERR_G3_ROUTE_CAPTURE_REQUEST' }
    if ($cutoff -ne $requestCutoff -or $issued -lt 0 -or $startedAt -lt $issued -or
        $startedAt -ge $cutoff -or $cutoff -gt 25200000L -or $origin -lt 0 -or $origin -gt $NowTick) {
        throw 'ERR_G3_ROUTE_STARTED'
    }
    $opened = $origin + $startedAt
    if ($opened -gt $NowTick) { throw 'ERR_G3_ROUTE_STARTED' }
    [Math]::Min($opened + $G3CaptureWaitMs,$origin + $cutoff) - $G3CaptureSlackMs
}

function Get-G3RouteSha256([byte[]]$Bytes) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}

function Get-G3RouteWindow([long]$NowTick,[long]$DeadlineTick,[int]$ObserveSeconds) {
    if ($DeadlineTick -le $NowTick -or $DeadlineTick - $NowTick -gt $G3CaptureWaitMs) { throw 'ERR_G3_ROUTE_WINDOW' }
    if ($NowTick + $G3RouteUacMs + 1000L * $ObserveSeconds + $G3RouteRestoreMs + $G3RoutePublishMs -gt $DeadlineTick) {
        throw 'ERR_G3_ROUTE_WINDOW_SHORT'
    }
    $NowTick + $G3RouteUacMs
}

function Read-G3RouteDeadline([string]$Mailbox,[string]$RequestSha256,[string]$StartedSha256,[long]$NowTick) {
    if ($Mailbox -cnotmatch '\AD:\\(?:[A-Za-z0-9_.-]+\\)*[A-Za-z0-9_.-]+\z' -or
        $Mailbox -match '\\\.\.?(\\|\z)' -or $Mailbox -match '[.]($|\\)') { throw 'ERR_G3_ROUTE_STARTED' }
    $request = Read-G3RouteFile "$Mailbox\request.json" 1048576
    $started = Read-G3RouteFile "$Mailbox\started.json" 4096
    Get-G3CaptureDeadlineTick $started $request $RequestSha256 $StartedSha256 $NowTick
}

function Read-G3RouteFile([string]$Path,[int]$Limit) {
    for ($item = $Path; $item; $item = [IO.Path]::GetDirectoryName($item)) {
        if ([IO.File]::GetAttributes($item) -band [IO.FileAttributes]::ReparsePoint) { throw 'ERR_G3_ROUTE_STARTED' }
    }
    $file = [IO.FileStream]::new($Path,'Open','Read','Read')
    try {
        if ($file.Length -lt 2 -or $file.Length -gt $Limit) { throw 'ERR_G3_ROUTE_STARTED' }
        $bytes = [byte[]]::new($file.Length)
        $file.ReadExactly($bytes)
        ,$bytes
    } finally { $file.Dispose() }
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


function Get-G3RouteRowDigest($Row,[string]$Nonce) {
    if ($Row.InstanceId -isnot [string] -or [string]::IsNullOrEmpty($Row.InstanceId) -or $Row.InstanceId.Length -gt 1024) {
        throw 'ERR_G3_ROUTE_READBACK'
    }
    $identity = @($Nonce,$Row.InstanceId,$Row.Prefix,$Row.InterfaceIndex,$Row.NextHop,$Row.Metric,$Row.Store) | ConvertTo-Json -Compress
    Get-G3RouteSha256 ([Text.Encoding]::UTF8.GetBytes($identity))
}

function Test-G3RouteLease($Row,[string]$Nonce,[string]$RowDigest,[long]$RemainingMs,[switch]$AllowExpired) {
    $Row.Store -ceq 'ActiveStore' -and $Row.LifetimeMs -ge 0 -and ($AllowExpired -or $Row.LifetimeMs -gt 0) -and $Row.LifetimeMs -le $RemainingMs -and
        (Get-G3RouteRowDigest $Row $Nonce) -ceq $RowDigest
}

function Wait-G3RouteBaseline($Plan,$Ops,[long]$Expires,[long]$RestoreLimit,[string]$Nonce,[string]$RowDigest) {
    while ($true) {
        $rows = Get-G3RoutePrefixRows $Ops $Plan
        if ($rows.Count -eq 0) { break }
        $now = [long](& $Ops.Tick)
        if ($now -ge $RestoreLimit) { throw 'ERR_G3_ROUTE_RESTORE_LATE' }
        $remaining = [Math]::Max(0L,$Expires - $now) + 1000L
        if ($rows.Count -ne 1 -or $now -ge $Expires + $G3RouteRestoreMs -or
            -not (Test-G3RouteLease $rows[0] $Nonce $RowDigest $remaining -AllowExpired)) { throw 'ERR_G3_ROUTE_RESTORE_DRIFT' }
        & $Ops.Sleep 250
    }
    Assert-G3RouteSelection $Ops $Plan $Plan.BaseIf $Plan.BaseHop 'ERR_G3_ROUTE_RESTORE_VERIFY'
    if ((Get-G3RoutePrefixRows $Ops $Plan).Count -ne 0) { throw 'ERR_G3_ROUTE_RESTORE_DRIFT' }
    if ([long](& $Ops.Tick) -ge $RestoreLimit) { throw 'ERR_G3_ROUTE_RESTORE_LATE' }
}

function Invoke-G3RouteApply($Plan,$Ops,[string]$Nonce,[string]$Boot,[long]$ApplyNotAfterTick,[long]$DeadlineTick,[switch]$Fixture) {
    $restoreLimit = $DeadlineTick - $G3RoutePublishMs
    $leaseMs = 1000L * $Plan.ObserveSeconds
    if ([long](& $Ops.Tick) -ge $ApplyNotAfterTick) { throw 'ERR_G3_ROUTE_LAUNCH_STALE' }
    Assert-G3RouteSelection $Ops $Plan $Plan.BaseIf $Plan.BaseHop 'ERR_G3_ROUTE_BASELINE'
    if ((Get-G3RoutePrefixRows $Ops $Plan).Count -ne 0) { throw 'ERR_G3_ROUTE_EXISTS' }
    & $Ops.Emit 'G3_ROUTE_BASELINE_OK'
    $metric = [uint16][Security.Cryptography.RandomNumberGenerator]::GetInt32(256, 10000)
    $now = [long](& $Ops.Tick)
    if ($now -ge $ApplyNotAfterTick) { throw 'ERR_G3_ROUTE_LAUNCH_STALE' }
    if ($now + $leaseMs + $G3RouteRestoreMs -gt $restoreLimit) { throw 'ERR_G3_ROUTE_WINDOW_SHORT' }
    try { $created = & $Ops.NewRoute $Plan.Prefix $Plan.DriftIf $Plan.DriftHop $metric $Plan.ObserveSeconds }
    catch { throw 'ERR_G3_ROUTE_APPLY_UNCERTAIN' }

    # Capture the provider's returned row immediately. Even an interruption
    # here leaves a finite lease. No error path issues a delete or update.
    $createdAt = [long](& $Ops.Tick)
    $expires = $createdAt + $leaseMs
    $digest = Get-G3RouteRowDigest $created $Nonce
    if ($created.Prefix -cne $Plan.Prefix -or -not (Test-G3RouteRow $created $Plan.DriftIf $Plan.DriftHop) -or
        $created.Metric -ne $metric -or -not (Test-G3RouteLease $created $Nonce $digest $leaseMs)) { throw 'ERR_G3_ROUTE_READBACK' }
    & $Ops.Emit "G3_ROUTE_CREATED plan=$($Plan.Sha256) boot=$Boot created=$createdAt expires=$expires row=$digest"
    $rows = Get-G3RoutePrefixRows $Ops $Plan
    if ($rows.Count -ne 1 -or -not (Test-G3RouteLease $rows[0] $Nonce $digest $leaseMs)) { throw 'ERR_G3_ROUTE_READBACK' }
    Assert-G3RouteSelection $Ops $Plan $Plan.DriftIf $Plan.DriftHop 'ERR_G3_ROUTE_READBACK'
    if ($Fixture) {
        & $Ops.Emit "G3_ROUTE_APPLIED if=$($Plan.DriftIf) hop=$($Plan.DriftHop) receiver=$($Plan.Receiver)"
    } else {
        & $Ops.Emit 'G3_ROUTE_APPLIED'
    }

    $outcome = 'DEADLINE'
    $observeUntil = [Math]::Min($expires,$restoreLimit)
    while ([long](& $Ops.Tick) -lt $observeUntil) {
        if (& $Ops.SignalPresent 'abort') { $outcome = 'ABORTED'; break }
        if (& $Ops.SignalPresent 'observed') {
            $rows = Get-G3RoutePrefixRows $Ops $Plan
            if ($rows.Count -eq 0) { break }
            if ($rows.Count -ne 1 -or -not (Test-G3RouteLease $rows[0] $Nonce $digest $leaseMs)) { throw 'ERR_G3_ROUTE_RESTORE_DRIFT' }
            $outcome = 'OBSERVED'
            break
        }
        & $Ops.Sleep 250
    }
    & $Ops.Emit "G3_ROUTE_$outcome"
    Wait-G3RouteBaseline $Plan $Ops $expires $restoreLimit $Nonce $digest
    if ($outcome -ceq 'ABORTED' -or (& $Ops.SignalPresent 'abort')) { throw 'ERR_G3_ROUTE_ABORTED' }
    if ($outcome -ceq 'DEADLINE') { throw 'ERR_G3_ROUTE_OBSERVE_TIMEOUT' }
    # This marker authorizes publication. Check the margin after all provider
    # calls and signals, including a provider response that took too long.
    if ([long](& $Ops.Tick) -ge $restoreLimit) { throw 'ERR_G3_ROUTE_RESTORE_LATE' }
    & $Ops.Emit 'G3_ROUTE_RESTORED'
}

function Confirm-G3RouteRecovery($Plan,$Ops,[string]$ApplyNonce,[string]$Boot,$Rows) {
    if ($Rows.Count -eq 0 -or $Rows[0].Action -cne 'RouteApply') { throw 'ERR_G3_ROUTE_ATTRIBUTION' }
    $created = @($Rows | Where-Object { $_.Token -ceq 'G3_ROUTE_CREATED' })
    if ($created.Count -ne 1) { throw 'ERR_G3_ROUTE_ATTRIBUTION' }
    $match = [regex]::Match($created[0].Detail,'\Aplan=([0-9a-f]{64}) boot=([0-9a-f]{8}) created=([0-9]{1,19}) expires=([0-9]{1,19}) row=([0-9a-f]{64})\z')
    if (-not $match.Success -or $match.Groups[1].Value -cne $Plan.Sha256) { throw 'ERR_G3_ROUTE_ATTRIBUTION' }
    if ($match.Groups[2].Value -cne $Boot) { throw 'ERR_G3_ROUTE_RECOVER_BOOT' }
    if ($Rows.Token -ccontains 'G3_ROUTE_RESTORED') { throw 'ERR_G3_ROUTE_ALREADY_RESTORED' }
    $createdAt = [long]$match.Groups[3].Value
    $expires = [long]$match.Groups[4].Value
    $now = [long](& $Ops.Tick)
    if ($createdAt -gt $now -or $expires - $createdAt -ne 1000L * $Plan.ObserveSeconds) { throw 'ERR_G3_ROUTE_ATTRIBUTION' }
    $routes = Get-G3RoutePrefixRows $Ops $Plan
    if ($routes.Count) {
        if ($routes.Count -eq 1 -and $now -lt $expires -and
            (Test-G3RouteLease $routes[0] $ApplyNonce $match.Groups[5].Value ($expires - $now + 1000L))) { throw 'ERR_G3_ROUTE_LEASE_ACTIVE' }
        throw 'ERR_G3_ROUTE_RECOVER_AMBIGUOUS'
    }
    Assert-G3RouteSelection $Ops $Plan $Plan.BaseIf $Plan.BaseHop 'ERR_G3_ROUTE_RESTORE_VERIFY'
    if ((Get-G3RoutePrefixRows $Ops $Plan).Count -ne 0) { throw 'ERR_G3_ROUTE_RECOVER_AMBIGUOUS' }
}

function ConvertTo-G3RouteRow($Route,[string]$Store) {
    @{
        Prefix = $Route.DestinationPrefix
        InterfaceIndex = $Route.InterfaceIndex
        NextHop = $Route.NextHop
        InstanceId = $Route.InstanceId
        Metric = $Route.RouteMetric
        LifetimeMs = $Route.ValidLifetime.TotalMilliseconds
        Store = $Store
    }
}

function New-G3RouteHostOps([string]$Dir,[string]$Id) {
    $signals = @{ observed = [IO.Path]::Combine($Dir,"$Id.observed"); abort = [IO.Path]::Combine($Dir,"$Id.abort") }
    $signalPresent = {
        param([string]$Name)
        if (-not $signals.ContainsKey($Name)) { throw 'ERR_G3_ROUTE_SIGNAL' }
        [IO.File]::Exists($signals[$Name])
    }.GetNewClosure()
    @{
        Tick = { [ArxG3RouteClock]::GetTickCount64() }
        SelectRoute = {
            param([string]$Receiver)
            $routes = @(Find-NetRoute -RemoteIPAddress $Receiver -ErrorAction Stop |
                Where-Object { $_.PSObject.Properties['DestinationPrefix'] -and $_.PSObject.Properties['NextHop'] })
            if ($routes.Count -ne 1) { throw 'ERR_G3_ROUTE_SELECTION' }
            $routes[0]
        }
        GetPrefixRoutes = {
            param([string]$Prefix)
            foreach ($store in @('ActiveStore','PersistentStore')) {
                try {
                    Get-NetRoute -AddressFamily IPv4 -PolicyStore $store -DestinationPrefix $Prefix -ErrorAction Stop |
                        ForEach-Object { ConvertTo-G3RouteRow $_ $store }
                } catch {
                    if ($_.CategoryInfo.Category -ne 'ObjectNotFound' -or
                        $_.FullyQualifiedErrorId -cne 'CmdletizationQuery_NotFound,Get-NetRoute') { throw }
                }
            }
        }
        NewRoute = {
            param([string]$Prefix,[uint32]$If,[string]$Hop,[uint16]$Metric,[int]$Seconds)
            $lifetime = [TimeSpan]::FromSeconds($Seconds)
            $rows = @(New-NetRoute -AddressFamily IPv4 -DestinationPrefix $Prefix -InterfaceIndex $If -NextHop $Hop `
                -PolicyStore ActiveStore -RouteMetric $Metric -Publish No -ValidLifetime $lifetime -PreferredLifetime $lifetime `
                -Confirm:$false -ErrorAction Stop)
            if ($rows.Count -ne 1) { throw 'ERR_G3_ROUTE_APPLY_UNCERTAIN' }
            ConvertTo-G3RouteRow $rows[0] 'ActiveStore'
        }
        SignalPresent = $signalPresent
        Sleep = { param([int]$Ms) Start-Sleep -Milliseconds $Ms }
        Emit = { param([string]$Marker) Write-Host $Marker }
    }
}

function Invoke-G3RouteSession($Pins,[string]$Directory,[string]$Volume,[string]$AuthoritySid) {
    $boot = [ArxG3RouteClock]::BootId()
    if ($boot -cne $Pins.route.boot) { throw 'ERR_G3_ROUTE_RECOVER_BOOT' }
    $plan = ConvertFrom-G3RoutePlan ([Convert]::FromBase64String($Pins.route.plan)) $Pins.route.planHash
    if ($plan.Attempt -cne $Pins.attempt) { throw 'ERR_G3_ROUTE_PLAN' }
    $ops = New-G3RouteHostOps $Pins.route.signals $Pins.nonce
    $now = [ArxG3RouteClock]::GetTickCount64()
    if ($now -ge $Pins.notAfter) { throw 'ERR_G3_LAUNCH_STALE' }
    if ($Pins.action -ceq 'RouteApply') {
        $deadline = Read-G3RouteDeadline $Pins.route.mailbox $Pins.route.requestHash $Pins.route.startedHash $now
        $ready = Read-G3FixtureLeaseReady $Pins.route.mailbox $Pins.route.requestHash $Pins.route.startedHash $Pins.route.planHash
        if ($ready -cne [string]$Pins.route['readyHash']) { throw 'ERR_G3_ROUTE_LEASE_READY' }
        if ($ready) { Claim-G3FixtureLease $Pins $Directory $Volume $AuthoritySid $ready }
        Invoke-G3RouteApply $plan $ops $Pins.nonce $boot $Pins.notAfter $deadline -Fixture:([bool]$ready)
    } else {
        $id = $Pins.route.apply
        if ($id -cnotmatch '\A[0-9a-f]{32}\z') { throw 'ERR_G3_ROUTE_ATTRIBUTION' }
        $rows = Read-G3LaunchMarkers "$Directory\$id.markers" $id $Pins.attempt $Pins.layout $Pins.owner $AuthoritySid
        if ([IO.File]::Exists("$Directory\$id.recovered")) { throw 'ERR_G3_ROUTE_ALREADY_RESTORED' }
        Confirm-G3RouteRecovery $plan $ops $id $boot $rows
        $acl = New-G3LaunchAcl $Pins.owner $AuthoritySid
        $receipt = [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new("$Directory\$id.recovered"),
            'CreateNew','Read,Write','None',4096,'None',$acl)
        try {
            Assert-G3LaunchFacts $receipt.SafeFileHandle "$Volume$($Directory.Substring(3))\$id.recovered"
            Assert-G3LaunchAcl ([ArxG3StorageNative]::QueryHeldSecurityDescriptor($receipt.SafeFileHandle)) $Pins.owner $AuthoritySid
            $receipt.Write([Text.Encoding]::UTF8.GetBytes("apply=$id recover=$($Pins.nonce) boot=$boot`n"))
            $receipt.Flush($true)
        } finally { $receipt.Dispose() }
        Write-Host 'G3_ROUTE_ABSENT'
    }
}

function Read-G3FixtureLeaseReady([string]$Mailbox,[string]$RequestHash,[string]$StartedHash,[string]$PlanHash) {
    # Full-profile requests carry no profile and need no readiness record.
    # Open-minimal requests must present the exact single-use record that the
    # native qualifier publishes after all regular rows and drift retries.
    $request = Read-G3RouteFile "$Mailbox\request.json" 1048576
    $started = Read-G3RouteFile "$Mailbox\started.json" 4096
    if ((Get-G3RouteSha256 $request) -cne $RequestHash -or (Get-G3RouteSha256 $started) -cne $StartedHash) {
        throw 'ERR_G3_ROUTE_LEASE_READY'
    }
    $utf8 = [Text.UTF8Encoding]::new($false,$true)
    $capture = $null
    $timing = $null
    $regular = [Collections.Generic.List[int]]::new()
    $drift = [Collections.Generic.List[int]]::new()
    try {
        $capture = [Text.Json.JsonDocument]::Parse($utf8.GetString($request))
        $root = $capture.RootElement
        Assert-G3CaptureRequestShape $root
        $profileValue = [Text.Json.JsonElement]::new()
        if (-not $root.TryGetProperty('profile',[ref]$profileValue)) { return '' }
        if ($profileValue.ValueKind -ne [Text.Json.JsonValueKind]::String -or
            $profileValue.GetString() -cne 'open-minimal') { throw 'shape' }
        $index = 0
        foreach ($target in $root.GetProperty('targets').EnumerateArray()) {
            if ($target.GetProperty('case').GetString() -ceq 'RouteDrift') { $drift.Add($index) } else { $regular.Add($index) }
            $index++
        }
        $timing = [Text.Json.JsonDocument]::Parse($utf8.GetString($started))
        Assert-G3UniqueJson $timing.RootElement
        $windowStart = $timing.RootElement.GetProperty('window_start_ms').GetUInt64()
        $cutoff = $timing.RootElement.GetProperty('cutoff_ms').GetUInt64()
    } catch { throw 'ERR_G3_ROUTE_LEASE_READY' }
    finally {
        if ($null -ne $capture) { $capture.Dispose() }
        if ($null -ne $timing) { $timing.Dispose() }
    }
    if ($index -lt 1 -or $index -gt 128 -or $drift.Count -eq 0 -or $PlanHash -cnotmatch '\A[0-9a-f]{64}\z') {
        throw 'ERR_G3_ROUTE_LEASE_READY'
    }
    $schedule = '["arx-open-minimal-schedule-v1","{0}","{1}",[{2}],[{3}]]' -f $RequestHash, $StartedHash,
        ($regular -join ','), ($drift -join ',')
    $expected = '{{"request":"{0}","started":"{1}","schedule":"{2}","window":[{3},{4}],"route_plan":"{5}"}}' -f $RequestHash,
        $StartedHash, (Get-G3RouteSha256 $utf8.GetBytes($schedule)), $windowStart, $cutoff, $PlanHash
    try { $ready = Read-G3RouteFile "$Mailbox\lease-ready.json" 4096 } catch { throw 'ERR_G3_ROUTE_LEASE_READY' }
    if (-not [Linq.Enumerable]::SequenceEqual([byte[]]$ready,[byte[]]$utf8.GetBytes($expected))) { throw 'ERR_G3_ROUTE_LEASE_READY' }
    Get-G3RouteSha256 $ready
}

function Claim-G3FixtureLease($Pins,[string]$Directory,[string]$Volume,[string]$AuthoritySid,[string]$ReadyHash) {
    if ($ReadyHash -cnotmatch '\A[0-9a-f]{64}\z') { throw 'ERR_G3_ROUTE_LEASE_READY' }
    $leaf = "$ReadyHash.lease"
    $acl = New-G3LaunchAcl $Pins.owner $AuthoritySid
    $claim = [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new("$Directory\$leaf"),
        'CreateNew','Read,Write','None',4096,'None',$acl)
    try {
        Assert-G3LaunchFacts $claim.SafeFileHandle "$Volume$($Directory.Substring(3))\$leaf"
        Assert-G3LaunchAcl ([ArxG3StorageNative]::QueryHeldSecurityDescriptor($claim.SafeFileHandle)) $Pins.owner $AuthoritySid
        $claim.Write([Text.Encoding]::ASCII.GetBytes($Pins.nonce))
        $claim.Flush($true)
    } finally { $claim.Dispose() }
}
