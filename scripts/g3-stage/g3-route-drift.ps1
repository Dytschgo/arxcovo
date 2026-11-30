#Requires -Version 7.4
# Elevated, non-interactive G3 route drift. g3-launch.ps1 starts it through a click-only
# RunAs launch that held-reads and hash-checks these exact bytes. It adds one IPv4 /32
# ActiveStore route for the dedicated drift receiver, reads it back, waits for the
# observer's bounded completion signal and removes only that route. Recover removes the
# exact route after a lost console. Live use is unverified on real hardware.
[CmdletBinding()]
param(
    [ValidateSet('Apply','Recover')][string]$Mode,
    [string]$PlanBase64,
    [string]$PlanSha256,
    [string]$LaunchDir,
    [string]$Nonce,
    [long]$ApplyNotAfterTicks,
    [long]$RestoreByTicks
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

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

function Remove-G3ExactRoute($Ops,$Plan,$Held) {
    # Removes only the held route, and only when it is the sole route for the exact prefix.
    $rows = Get-G3RoutePrefixRows $Ops $Plan
    if ($rows.Count -eq 0 -and $null -eq $Held) { return $false }
    if ($rows.Count -ne 1 -or -not (Test-G3RouteRow $rows[0] $Plan.DriftIf $Plan.DriftHop)) { throw 'ERR_G3_ROUTE_RESTORE_DRIFT' }
    $target = if ($null -ne $Held) { $Held } else { $rows[0] }
    try { & $Ops.RemoveRoute $target } catch { throw 'ERR_G3_ROUTE_REMOVE' }
    if ((Get-G3RoutePrefixRows $Ops $Plan).Count -ne 0) { throw 'ERR_G3_ROUTE_RESTORE_VERIFY' }
    Assert-G3RouteSelection $Ops $Plan $Plan.BaseIf $Plan.BaseHop 'ERR_G3_ROUTE_RESTORE_VERIFY'
    $true
}

function Invoke-G3RouteApply($Plan,$Ops,[DateTimeOffset]$ApplyNotAfter,[DateTimeOffset]$RestoreBy) {
    if ((& $Ops.Now) -gt $ApplyNotAfter) { throw 'ERR_G3_ROUTE_LAUNCH_STALE' }
    $minimumRestoreBy = (& $Ops.Now).AddSeconds(30)
    if ($RestoreBy -lt $minimumRestoreBy) { throw 'ERR_G3_ROUTE_WINDOW_SHORT' }
    Assert-G3RouteSelection $Ops $Plan $Plan.BaseIf $Plan.BaseHop 'ERR_G3_ROUTE_BASELINE'
    if ((Get-G3RoutePrefixRows $Ops $Plan).Count -ne 0) { throw 'ERR_G3_ROUTE_EXISTS' }
    & $Ops.Emit 'G3_ROUTE_BASELINE_OK'
    $held = $null
    $primary = $null
    $outcome = 'OBSERVED'
    try {
        try { $held = & $Ops.NewRoute $Plan.Prefix $Plan.DriftIf $Plan.DriftHop } catch { throw 'ERR_G3_ROUTE_APPLY' }
        if ($null -eq $held) { throw 'ERR_G3_ROUTE_APPLY' }
        $rows = Get-G3RoutePrefixRows $Ops $Plan
        if ($rows.Count -ne 1 -or -not (Test-G3RouteRow $rows[0] $Plan.DriftIf $Plan.DriftHop)) { throw 'ERR_G3_ROUTE_READBACK' }
        Assert-G3RouteSelection $Ops $Plan $Plan.DriftIf $Plan.DriftHop 'ERR_G3_ROUTE_READBACK'
        & $Ops.Emit 'G3_ROUTE_APPLIED'
        $deadline = [DateTimeOffset]::FromUnixTimeMilliseconds(
            [Math]::Min($RestoreBy.ToUnixTimeMilliseconds(),(& $Ops.Now).AddSeconds($Plan.ObserveSeconds).ToUnixTimeMilliseconds()))
        while ($true) {
            if (& $Ops.SignalPresent 'abort') { $outcome = 'ABORTED'; break }
            if (& $Ops.SignalPresent 'observed') { break }
            if ((& $Ops.Now) -ge $deadline) { $outcome = 'DEADLINE'; break }
            & $Ops.Sleep 250
        }
        & $Ops.Emit "G3_ROUTE_$outcome"
    } catch { $primary = $_ }
    finally {
        # Restore runs on every exit, including apply failure and early refusal. A
        # partially created exact route is removed because the prefix was absent before.
        try {
            if (Remove-G3ExactRoute $Ops $Plan $held) { & $Ops.Emit 'G3_ROUTE_RESTORED' }
            else { Assert-G3RouteSelection $Ops $Plan $Plan.BaseIf $Plan.BaseHop 'ERR_G3_ROUTE_RESTORE_VERIFY'; & $Ops.Emit 'G3_ROUTE_ABSENT' }
        } catch {
            $c = [regex]::Match($_.Exception.Message,'\bERR_[A-Z0-9_]+\b')
            throw $(if ($c.Success) { $c.Value } else { 'ERR_G3_ROUTE_RESTORE' })
        }
    }
    if ($null -ne $primary) { throw $primary }
    if ($outcome -ceq 'ABORTED') { throw 'ERR_G3_ROUTE_ABORTED' }
    if ($outcome -ceq 'DEADLINE') { throw 'ERR_G3_ROUTE_OBSERVE_TIMEOUT' }
    'RESTORED'
}

function Invoke-G3RouteRecover($Plan,$Ops) {
    $rows = Get-G3RoutePrefixRows $Ops $Plan
    if ($rows.Count -eq 0) {
        Assert-G3RouteSelection $Ops $Plan $Plan.BaseIf $Plan.BaseHop 'ERR_G3_ROUTE_BASELINE'
        & $Ops.Emit 'G3_ROUTE_ABSENT'
        return 'ABSENT'
    }
    if ($rows.Count -ne 1 -or -not (Test-G3RouteRow $rows[0] $Plan.DriftIf $Plan.DriftHop)) { throw 'ERR_G3_ROUTE_RECOVER_AMBIGUOUS' }
    $null = Remove-G3ExactRoute $Ops $Plan $null
    & $Ops.Emit 'G3_ROUTE_RESTORED'
    'RESTORED'
}

function New-G3RouteHostOps([string]$Dir,[string]$Id) {
    $selectRoute = {
        param([string]$Receiver)
        $routes = @(Find-NetRoute -RemoteIPAddress $Receiver -ErrorAction Stop |
            Where-Object { $_.PSObject.Properties['DestinationPrefix'] -and $_.PSObject.Properties['NextHop'] })
        if ($routes.Count -ne 1) { throw 'ERR_G3_ROUTE_SELECTION' }
        @{ Prefix = $routes[0].DestinationPrefix; InterfaceIndex = $routes[0].InterfaceIndex; NextHop = $routes[0].NextHop }
    }
    $prefixRoutes = {
        param([string]$Prefix)
        foreach ($store in @('ActiveStore','PersistentStore')) {
            Get-NetRoute -AddressFamily IPv4 -PolicyStore $store -ErrorAction Stop | Where-Object DestinationPrefix -EQ $Prefix |
                ForEach-Object { @{ Prefix = $_.DestinationPrefix; InterfaceIndex = $_.InterfaceIndex; NextHop = $_.NextHop; Store = $store } }
        }
    }
    @{
        Now = { [DateTimeOffset]::UtcNow }
        SelectRoute = $selectRoute
        GetPrefixRoutes = $prefixRoutes
        NewRoute = {
            param([string]$Prefix,[uint32]$If,[string]$Hop)
            New-NetRoute -AddressFamily IPv4 -DestinationPrefix $Prefix -InterfaceIndex $If -NextHop $Hop `
                -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop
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
        SignalPresent = { param([string]$Name) [IO.File]::Exists("$Dir\$Id.$Name") }
        Sleep = { param([int]$Ms) Start-Sleep -Milliseconds $Ms }
        Emit = { param([string]$Marker) Write-Host $Marker }
    }
}

if (-not $Mode) { return }
try {
    if ($LaunchDir -cnotmatch '^D:\\ArxcovoData\\g3\\[0-9a-f]{16}\\scratch\\launch$' -or $Nonce -cnotmatch '^[0-9a-f]{32}$') {
        throw 'ERR_G3_ROUTE_LAUNCH'
    }
    try { $planBytes = [Convert]::FromBase64String($PlanBase64) } catch { throw 'ERR_G3_ROUTE_PLAN' }
    $plan = ConvertFrom-G3RoutePlan $planBytes $PlanSha256
    if (-not $LaunchDir.StartsWith("D:\ArxcovoData\g3\$($plan.Attempt)\",[StringComparison]::Ordinal)) { throw 'ERR_G3_ROUTE_LAUNCH' }
    $ops = New-G3RouteHostOps $LaunchDir $Nonce
    if ($Mode -ceq 'Apply') {
        $null = Invoke-G3RouteApply $plan $ops ([DateTimeOffset]::new($ApplyNotAfterTicks,[TimeSpan]::Zero)) ([DateTimeOffset]::new($RestoreByTicks,[TimeSpan]::Zero))
    } else {
        $null = Invoke-G3RouteRecover $plan $ops
    }
} catch {
    $code = [regex]::Match($_.Exception.Message,'\bERR_[A-Z0-9_]+\b')
    if ($code.Success) { throw $code.Value }
    throw 'ERR_G3_ROUTE_FAILED'
}
