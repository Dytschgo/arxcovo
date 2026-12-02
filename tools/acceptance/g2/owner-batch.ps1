param(
    [ValidateSet('Install', 'Rotate', 'VerifyCommands')][string]$Action,
    [System.Collections.IDictionary]$Pins
)

Import-Module -Name (Join-Path $PSHOME 'Modules\CimCmdlets\CimCmdlets.psd1')
Import-Module -Name (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1')
Import-Module -Name (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Diagnostics\Microsoft.PowerShell.Diagnostics.psd1')
$PSNativeCommandUseErrorActionPreference = $false

if ($Action -eq 'VerifyCommands') {
    foreach ($name in 'Get-CimInstance', 'Invoke-CimMethod', 'Get-Acl', 'Get-WinEvent', 'Get-FileHash',
        'Get-Date', 'Get-Item', 'Get-ChildItem', 'New-Item', 'Copy-Item', 'Rename-Item', 'Select-Object',
        'Where-Object', 'Start-Sleep', 'Test-Path', 'Out-Host') {
        if (-not (Get-Command -Name $name -CommandType Cmdlet)) { throw 'ERR_BUNDLE_G2_COMMAND' }
    }
    'G2_OWNER_COMMANDS_READY'
    return
}

function Confirm-G2Hash([string]$Path, [string]$Hash, [long]$Limit) {
    Assert-BundleBootstrapPath $Path
    if ((Get-Item -LiteralPath $Path).Length -gt $Limit -or
        (Get-FileHash -LiteralPath $Path).Hash.ToLowerInvariant() -cne $Hash) { throw 'ERR_BUNDLE_G2_HASH' }
}

function Open-G2PinnedVmFixture([string]$Path, [string]$Hash) {
    if ($Hash -cnotmatch '\A[0-9a-f]{64}\z') { throw 'ERR_BUNDLE_G2_VM_FIXTURE_PIN' }
    Assert-BundleBootstrapPath $Path
    $file = [IO.File]::Open($Path, 'Open', 'Read', 'Read')
    try {
        Assert-BundleBootstrapPath $Path
        if ($file.Length -lt 2 -or $file.Length -gt 64KB -or
            (Get-FileHash -InputStream $file).Hash.ToLowerInvariant() -cne $Hash) {
            throw 'ERR_BUNDLE_G2_VM_FIXTURE_PIN'
        }
        $file
    } catch { $file.Dispose(); throw }
}

function New-G2BatchAcl([string]$OwnerSid, [switch]$Directory) {
    $security = if ($Directory) { [Security.AccessControl.DirectorySecurity]::new() }
        else { [Security.AccessControl.FileSecurity]::new() }
    $read = if ($Directory) { 'FRFX' } else { 'FR' }
    $security.SetSecurityDescriptorSddlForm("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;$read;;;${OwnerSid})")
    $security
}

function Get-G2OrdinaryDirectoryAcl([string]$Path) {
    $attributes = [IO.File]::GetAttributes($Path)
    if (($attributes -band 'ReparsePoint') -or -not ($attributes -band 'Directory')) {
        throw 'ERR_BUNDLE_G2_OUTPUT_DIRECTORY'
    }
    $acl = [IO.FileSystemAclExtensions]::GetAccessControl([IO.DirectoryInfo]::new($Path))
    [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
}

function Assert-G2OutputParentAcl([Security.AccessControl.RawSecurityDescriptor]$Descriptor, [switch]$DriveRoot) {
    # SYSTEM, Administrators, and Windows Modules Installer (TrustedInstaller).
    $trusted = 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    if ($Descriptor.Owner.Value -notin $trusted -or $null -eq $Descriptor.DiscretionaryAcl) {
        throw 'ERR_BUNDLE_G2_OUTPUT_DIRECTORY'
    }
    # Deny untrusted changes to the object, its ownership or ACL, and deletion of children.
    # The drive root may grant creation of unrelated child directories.
    $blocked = if ($DriveRoot) { 0x500D0152 } else { 0x500D0156 }
    foreach ($ace in $Descriptor.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback -or
            $ace.AceType -notin 'AccessAllowed', 'AccessDenied') { throw 'ERR_BUNDLE_G2_OUTPUT_DIRECTORY' }
        if ($ace.AceType -eq 'AccessAllowed' -and -not ($ace.AceFlags -band 'InheritOnly') -and
            $ace.SecurityIdentifier.Value -notin $trusted -and ($ace.AccessMask -band $blocked)) {
            throw 'ERR_BUNDLE_G2_OUTPUT_DIRECTORY'
        }
    }
}

function Assert-G2BatchDirectoryAcl([Security.AccessControl.RawSecurityDescriptor]$Descriptor, [string]$OwnerSid) {
    $expected = @{ 'S-1-5-18' = 0x1F01FF; 'S-1-5-32-544' = 0x1F01FF; $OwnerSid = 0x1200A9 }
    if ($Descriptor.Owner.Value -cne 'S-1-5-32-544' -or $null -eq $Descriptor.DiscretionaryAcl -or
        -not ($Descriptor.ControlFlags -band 'DiscretionaryAclProtected') -or
        $Descriptor.DiscretionaryAcl.Count -ne $expected.Count) { throw 'ERR_BUNDLE_G2_OUTPUT_DIRECTORY' }
    foreach ($ace in $Descriptor.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.AceType -ne 'AccessAllowed' -or
            $ace.AceFlags -ne 'None' -or $expected[$ace.SecurityIdentifier.Value] -ne $ace.AccessMask) {
            throw 'ERR_BUNDLE_G2_OUTPUT_DIRECTORY'
        }
        $expected.Remove($ace.SecurityIdentifier.Value)
    }
}

function Get-G2BatchDirectory([string]$ProgramFiles, [string]$RunId, [string]$OwnerSid, [switch]$Create) {
    # Work down from the drive root. Each checked parent prevents Medium from
    # replacing the next directory or changing its own attributes or DACL.
    Assert-G2OutputParentAcl (Get-G2OrdinaryDirectoryAcl ([IO.Path]::GetPathRoot($ProgramFiles))) -DriveRoot
    Assert-G2OutputParentAcl (Get-G2OrdinaryDirectoryAcl $ProgramFiles)
    $path = Join-Path $ProgramFiles "Arxcovo-g2-$RunId"
    if ($Create) {
        # Create with the protected DACL in one operation. Verify even if
        # CreateDirectory returns a pre-existing directory.
        $null = [IO.FileSystemAclExtensions]::CreateDirectory((New-G2BatchAcl $OwnerSid -Directory), $path)
    }
    Assert-G2BatchDirectoryAcl (Get-G2OrdinaryDirectoryAcl $path) $OwnerSid
    $path
}

function Open-G2BatchOutput([string]$Path, [Security.AccessControl.FileSecurity]$Acl) {
    [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($Path), 'CreateNew',
        'Read,Write', 'None', 4096, 'None', $Acl)
}

function Open-G2BatchLog([string]$ProgramFiles, [string]$RunId, [string]$Batch, [string]$OwnerSid) {
    $directory = Get-G2BatchDirectory $ProgramFiles $RunId $OwnerSid -Create:($Batch -ceq 'install')
    @{
        Directory = $directory
        File = Open-G2BatchOutput (Join-Path $directory "owner-$Batch.log") (New-G2BatchAcl $OwnerSid)
    }
}

function New-G2VmFixtureAcl([string]$OwnerSid) {
    # ForegroundConfig requires the worker's own SID to own the fixture.
    # OWNER RIGHTS suppresses implicit owner DACL writes; the worker gets read access.
    $security = [Security.AccessControl.FileSecurity]::new()
    $security.SetSecurityDescriptorSddlForm("O:${OwnerSid}D:P(D;;WD;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;${OwnerSid})")
    $security
}

function Save-G2PinnedVmFixture([string]$Source, [string]$Hash, [string]$Directory, [string]$OwnerSid) {
    $inputFile = Open-G2PinnedVmFixture $Source $Hash
    try {
        $path = Join-Path $Directory 'vm-fixture.json'
        $acl = New-G2VmFixtureAcl $OwnerSid
        $outputFile = Open-G2BatchOutput $path $acl
        try {
            $actual = [IO.FileSystemAclExtensions]::GetAccessControl($outputFile)
            if ($actual.GetSecurityDescriptorSddlForm('Owner,Access') -cne $acl.GetSecurityDescriptorSddlForm('Owner,Access')) {
                throw 'ERR_BUNDLE_G2_VM_FIXTURE_ACL'
            }
            $inputFile.Position = 0
            $inputFile.CopyTo($outputFile)
            $outputFile.Flush($true)
            $outputFile.Position = 0
            if ((Get-FileHash -InputStream $outputFile).Hash.ToLowerInvariant() -cne $Hash) {
                throw 'ERR_BUNDLE_G2_VM_FIXTURE_PIN'
            }
        } finally { $outputFile.Dispose() }
        $path
    } finally { $inputFile.Dispose() }
}

function Write-G2BatchLine([string]$Line) {
    $bytes = [Text.Encoding]::UTF8.GetBytes("$Line`n")
    if ($batchLog.Position + $bytes.Length -gt 8192) { throw 'ERR_BUNDLE_G2_LOG_LIMIT' }
    $batchLog.Write($bytes)
    $batchLog.Flush($true)
}

function Write-G2Marker([string]$Line) {
    Write-G2BatchLine $Line
    Write-Host $Line
}

function Get-G2BatchErrorCode($ErrorRecord) {
    $code = $ErrorRecord.Exception.Message
    if ($code -cmatch '\AERR_BUNDLE_[A-Z0-9_]+\z') { $code } else { 'ERR_BUNDLE_G2_OPERATION' }
}

function Invoke-G2Cli([string[]]$Arguments) {
    & $arxd @Arguments
    $status = $LASTEXITCODE
    Write-G2BatchLine "G2_NATIVE_EXIT arxd-$($Arguments[1]) $status"
    if ($status -ne 0) { throw 'ERR_BUNDLE_G2_CLI' }
}

function Invoke-G2Sc([string]$Query) {
    & $sc $Query arxd
    $status = $LASTEXITCODE
    Write-G2BatchLine "G2_NATIVE_EXIT sc-$Query $status"
    if ($status -ne 0) { throw 'ERR_BUNDLE_G2_SCM_QUERY' }
}

function Set-G2Acl([string]$Operation, [string[]]$Arguments) {
    $null = & $icacls @Arguments
    $status = $LASTEXITCODE
    Write-G2BatchLine "G2_NATIVE_EXIT icacls-$Operation $status"
    if ($status -ne 0) { throw 'ERR_BUNDLE_G2_INSTALL_ACL' }
}

function Wait-G2Signal([string]$Name, [timespan]$Timeout = [timespan]::FromMinutes(3)) {
    $signal = Join-Path $run "$Name.ready"
    Write-G2Marker "G2_WAIT $Name"
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($timer.Elapsed -lt $Timeout) {
        if ([IO.File]::Exists($signal)) {
            Assert-BundleBootstrapPath $signal
            if ([IO.FileInfo]::new($signal).Length -ne 0) { throw 'ERR_BUNDLE_G2_SIGNAL' }
            return
        }
        Start-Sleep -Milliseconds 250
    }
    throw 'ERR_BUNDLE_G2_SIGNAL_TIMEOUT'
}

function Assert-G2PrivateAcl([string]$Path, [switch]$CredentialFile) {
    if ($CredentialFile) { Assert-BundleBootstrapPath $Path }
    $acl = Get-Acl -LiteralPath $Path
    if (-not $acl.AreAccessRulesProtected -or
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-18') {
        throw 'ERR_BUNDLE_G2_STATE_ACL'
    }
    if ($CredentialFile) {
        $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
        if ($rules.Count -ne 2 -or 'S-1-5-18' -notin $rules.IdentityReference.Value -or
            'S-1-5-32-544' -notin $rules.IdentityReference.Value -or
            @($rules | Where-Object { $_.AccessControlType -ne 'Allow' -or $_.FileSystemRights -ne 'FullControl' }).Count) {
            throw 'ERR_BUNDLE_G2_CREDENTIAL_ACL'
        }
    }
}

function Assert-G2Dashboard([string]$Directory) {
    $pending = [Collections.Generic.Queue[string]]::new()
    $pending.Enqueue($Directory)
    $count = 0
    $files = 0
    while ($pending.Count) {
        $path = $pending.Dequeue()
        $item = Get-Item -LiteralPath $path -Force
        if (++$count -gt 512 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'ERR_BUNDLE_G2_UI_PATH'
        }
        $acl = Get-Acl -LiteralPath $path
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin 'S-1-5-18', 'S-1-5-32-544' -or
            @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
                $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin 'S-1-5-18', 'S-1-5-32-544'
            }).Count) { throw 'ERR_BUNDLE_G2_UI_ACL' }
        if ($item.PSIsContainer) {
            foreach ($child in Get-ChildItem -LiteralPath $path -Force) { $pending.Enqueue($child.FullName) }
        } else {
            $name = [IO.Path]::GetRelativePath($Directory, $path).Replace('\', '/')
            if (-not $manifest.Contains($name)) { throw 'ERR_BUNDLE_G2_UI_MANIFEST' }
            Confirm-G2Hash $path $manifest[$name] 8MB
            $links = @(& $fsutil hardlink list $path)
            $status = $LASTEXITCODE
            if ($status -ne 0 -or $links.Count -ne 1) {
                Write-G2BatchLine "G2_NATIVE_EXIT fsutil-hardlink $status"
                throw 'ERR_BUNDLE_G2_UI_LINK'
            }
            $files++
        }
    }
    if ($files -ne $manifest.Count) { throw 'ERR_BUNDLE_G2_UI_MANIFEST' }
}

function Confirm-G2Provisioning {
    Assert-G2PrivateAcl $config
    Assert-G2PrivateAcl $credentialDir
    foreach ($name in 'dashboard-owner.lock', 'dashboard-owner.phc') {
        Assert-G2PrivateAcl (Join-Path $credentialDir $name) -CredentialFile
    }
    Assert-G2Dashboard $dashboard
    Write-G2Marker 'G2_PROVISIONING_VERIFIED'
}

function Get-G2Service {
    Get-CimInstance Win32_Service -Filter "Name = 'arxd'" -OperationTimeoutSec 5
}

function Confirm-G2Supervisor {
    $service = Get-G2Service
    Confirm-G2Hash $arxd $Pins.binary 128MB
    if (-not $service -or $service.State -ne 'Running' -or $service.ProcessId -le 0 -or
        $service.PathName -ine ('"{0}" service run' -f $arxd)) { throw 'ERR_BUNDLE_G2_SUPERVISOR' }
    $process = Get-CimInstance Win32_Process -Filter "ProcessId = $($service.ProcessId)" -OperationTimeoutSec 5
    $identity = Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid -OperationTimeoutSec 5
    $listeners = @(Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -Filter "LocalAddress = '127.0.0.1' AND LocalPort = 47613 AND State = 2" -OperationTimeoutSec 5)
    if ($process.ExecutablePath -ine $arxd -or $process.SessionId -ne 0 -or
        $identity.ReturnValue -ne 0 -or $identity.Sid -ne 'S-1-5-18' -or
        $listeners.Count -ne 1 -or $listeners[0].OwningProcess -ne $service.ProcessId) {
        throw 'ERR_BUNDLE_G2_ATTRIBUTION'
    }
    Write-G2Marker 'G2_SUPERVISOR_ATTRIBUTED'
}

function Assert-G2Stopped {
    $service = Get-G2Service
    if (-not $service -or $service.State -ne 'Stopped' -or $service.ProcessId -ne 0 -or
        $service.ExitCode -ne 0 -or $service.ServiceSpecificExitCode -ne 0) {
        throw 'ERR_BUNDLE_G2_STOP_VERIFICATION'
    }
}

function Invoke-G2RotateStopped([scriptblock]$WhileStopped, [switch]$Recovery) {
    $recoveryAttempted = $false
    try {
        Invoke-G2Cli @('service','stop')
        Assert-G2Stopped
        & $WhileStopped
        Assert-G2Stopped
        if ($Recovery) {
            $recoveryAttempted = $true
            Invoke-G2Recovery
        }
    } catch {
        Write-G2Marker "G2_ROTATE_INTERRUPTED $(Get-G2BatchErrorCode $_)"
        throw
    } finally {
        $resetError = $null
        if ($recoveryAttempted) {
            # Clear delayed start again before the controlled restore.
            try { Invoke-G2Cli @('service','stop') }
            catch { $resetError = $_ }
        }
        try {
            Invoke-G2Cli @('service','start')
            Confirm-G2Supervisor
            Write-G2Marker 'G2_ROTATE_RESTORE_VERIFIED'
        } catch {
            Write-G2Marker "G2_ROTATE_RESTORE_FAILED $(Get-G2BatchErrorCode $_)"
            throw 'ERR_BUNDLE_G2_RESTORE'
        }
        if ($resetError) {
            Write-G2Marker "G2_ROTATE_INTERRUPTED $(Get-G2BatchErrorCode $resetError)"
            throw $resetError
        }
    }
}

function Invoke-G2Recovery {
    $since = Get-Date
    $socket = [Net.Sockets.Socket]::new('InterNetwork', 'Stream', 'Tcp')
    try {
        $socket.ExclusiveAddressUse = $true
        $socket.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 47613))
        $socket.Listen(1)
        $null = & $arxd service start 2>&1
        $status = $LASTEXITCODE
        Write-G2BatchLine "G2_NATIVE_EXIT arxd-collision-start $status"
        if ($status -eq 0) { throw 'ERR_BUNDLE_G2_COLLISION_STARTED' }
        if ($status -ne 1) { throw 'ERR_BUNDLE_G2_COLLISION_START' }
        for ($sample = 1; $sample -le 24; $sample++) {
            $status = Get-G2Service
            if (-not $status -or $status.State -eq 'Running') { throw 'ERR_BUNDLE_G2_COLLISION_RUNNING' }
            Write-G2Marker ('G2_RECOVERY_SAMPLE {0} win32={1} service={2}' -f $sample, $status.ExitCode, $status.ServiceSpecificExitCode)
            Start-Sleep -Seconds 2
        }
    } finally { $socket.Dispose() }
    Get-WinEvent -FilterHashtable @{
        LogName = 'System'; ProviderName = 'Service Control Manager'
        Id = 7024, 7031, 7036; StartTime = $since
    } -MaxEvents 256 -ErrorAction SilentlyContinue | Where-Object {
        $_.Properties[0].Value -eq 'arxd'
    } | Select-Object -First 30 TimeCreated, Id, Message | Out-Host
}

$root = 'D:\Temp\arx-g2-pr7'
$env:TMP = $env:TEMP = "$root\tmp"
$env:CARGO_TARGET_DIR = "$root\target"
$env:ARX_OBSERVER_ROOT = "$root\observer"
$programFiles = 'C:\Program Files'
$install = Join-Path $programFiles 'Arxcovo'
$arxd = Join-Path $install 'arxd.exe'
$dashboard = Join-Path $install 'dashboard'
$release = Join-Path $root 'release'
$run = Join-Path $env:ARX_OBSERVER_ROOT $Pins.run
$configRoot = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Arxcovo'
$config = Join-Path $configRoot 'config\arxd.json'
$credentialDir = Join-Path $configRoot 'state\dashboard'
$icacls = Join-Path ([Environment]::SystemDirectory) 'icacls.exe'
$fsutil = Join-Path ([Environment]::SystemDirectory) 'fsutil.exe'
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if ($sid -cne $Pins.sid -or $Pins.run -cnotmatch '\A[0-9a-f]{12}\z') { throw 'ERR_BUNDLE_G2_CALLER' }
function Read-G2DashboardManifest {
    $manifestPath = Join-Path $release 'dashboard-manifest.json'
    Assert-BundleBootstrapPath $manifestPath
    $manifestFile = [IO.File]::Open($manifestPath, 'Open', 'Read', 'Read')
    try {
        if ($manifestFile.Length -gt 65536) { throw 'ERR_BUNDLE_G2_UI_MANIFEST' }
        $bytes = [byte[]]::new($manifestFile.Length)
        $manifestFile.ReadExactly($bytes)
        if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant() -cne $Pins.manifest) {
            throw 'ERR_BUNDLE_G2_UI_MANIFEST'
        }
    } finally { $manifestFile.Dispose() }
    $value = [Text.UTF8Encoding]::new($false, $true).GetString($bytes) | ConvertFrom-Json -AsHashtable
    if ($value -isnot [System.Collections.IDictionary] -or $value.Count -notin (1..256)) {
        throw 'ERR_BUNDLE_G2_UI_MANIFEST'
    }
    foreach ($name in $value.Keys) {
        if ($name -cnotmatch '\A[A-Za-z0-9_-][A-Za-z0-9_.-]*(/[A-Za-z0-9_-][A-Za-z0-9_.-]*){0,8}\z' -or
            $value[$name] -isnot [string] -or $value[$name] -cnotmatch '\A[0-9a-f]{64}\z') {
            throw 'ERR_BUNDLE_G2_UI_MANIFEST'
        }
    }
    $value
}

function Invoke-G2Install {
    if ((Get-G2Service) -or (Test-Path -LiteralPath $install) -or (Test-Path -LiteralPath $configRoot)) {
        throw 'ERR_BUNDLE_G2_EXISTING_INSTALL'
    }
    $source = Join-Path $release 'arxd.exe'
    Confirm-G2Hash $source $Pins.binary 128MB
    $null = New-Item -ItemType Directory -Path $install
    Set-G2Acl install-dacl @($install, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-32-545:(OI)(CI)RX')
    Set-G2Acl install-owner @($install, '/setowner', '*S-1-5-32-544')
    Copy-Item -LiteralPath $source -Destination $arxd
    Confirm-G2Hash $arxd $Pins.binary 128MB

    $stage = Join-Path $install 'dashboard.staging'
    $null = New-Item -ItemType Directory -Path $stage
    Set-G2Acl dashboard-dacl @($stage, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F')
    foreach ($name in $manifest.Keys) {
        $inputPath = Join-Path "$release\dashboard" $name.Replace('/', '\')
        $outputPath = Join-Path $stage $name.Replace('/', '\')
        Confirm-G2Hash $inputPath $manifest[$name] 8MB
        $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($outputPath))
        Copy-Item -LiteralPath $inputPath -Destination $outputPath
    }
    Set-G2Acl dashboard-owner @($stage, '/setowner', '*S-1-5-32-544', '/T')
    Assert-G2Dashboard $stage
    Rename-Item -LiteralPath $stage -NewName 'dashboard'
    Invoke-G2Cli @('service','install')
    $configure = @('service','configure','--owner-sid',$sid,'--client-account',$sid,'--rights','standard',
        '--workspace',$Pins.workspace,'--env',('PATH=' + $Pins.tool_path),'--agent',$Pins.registration,
        '--dashboard-listen','127.0.0.1:47613')
    if ($fixturePath) {
        $configure += @('--owner-vm-config', $fixturePath)
    }
    Invoke-G2Cli $configure
    $before = (Get-FileHash -LiteralPath $config).Hash
    $configure[3] = 'S-1-12-1-1555555555-1666666666-1777777777-1888888888'
    $refusal = @(& $arxd @configure 2>&1)
    $status = $LASTEXITCODE
    Write-G2BatchLine "G2_NATIVE_EXIT arxd-configure-refusal $status"
    if ($status -ne 3 -or "$refusal" -cne 'arxd: service-identity' -or
        (Get-FileHash -LiteralPath $config).Hash -cne $before) { throw 'ERR_BUNDLE_G2_TOKEN_REFUSAL' }
    Write-G2Marker 'G2_CONFIGURE_TOKEN_REFUSED'
    Invoke-G2Sc qc
    Invoke-G2Cli @('service','dashboard-password')
    Confirm-G2Provisioning
    Wait-G2Signal 'initial-denial'
    Invoke-G2Cli @('service','start')
    Confirm-G2Supervisor
    Wait-G2Signal 'initial-complete'
}

function Invoke-G2Rotate {
    Confirm-G2Supervisor
    foreach ($query in 'qfailure', 'qfailureflag') {
        Invoke-G2Sc $query
    }
    Wait-G2Signal 'pre-rotation-session'
    Invoke-G2RotateStopped {
        Invoke-G2Cli @('service','dashboard-password')
        Confirm-G2Provisioning
        Wait-G2Signal 'rotation-denial'
    }
    Wait-G2Signal 'rotation-complete'
    Invoke-G2RotateStopped { Wait-G2Signal 'clean-stop' } -Recovery:$Pins.recovery
    Wait-G2Signal 'restored'
}

Assert-BundleBootstrapPath (Join-Path $run 'Preflight.json')
$batchName = $Action.ToLowerInvariant()
$isInstall = $Action -eq 'Install'
$log = Open-G2BatchLog $programFiles $Pins.run $batchName $sid
$batchLog = $log.File
try {
    $mode = if ($isInstall) { 'fixture=' + ($Pins.vm_fixture_sha256 ? $Pins.vm_fixture_sha256 : 'none') }
        else { 'recovery=' + [int]$Pins.recovery }
    Write-G2BatchLine "G2_OWNER_BATCH_START 2 $($Pins.run) $batchName $($Pins.sha256) $($Pins.binary) $($Pins.manifest) $mode"
    try {
        $manifest = Read-G2DashboardManifest
        if ($isInstall) {
            $fixturePath = $null
            if ($Pins.vm_fixture_sha256) {
                $fixturePath = Save-G2PinnedVmFixture (Join-Path $release 'vm-fixture.json') $Pins.vm_fixture_sha256 `
                    $log.Directory $sid
                Write-G2Marker 'G2_VM_FIXTURE_VERIFIED'
            }
            Invoke-G2Install
        } else {
            Invoke-G2Rotate
        }
        Write-G2Marker 'G2_OWNER_BATCH_COMPLETE'
    } catch {
        $code = Get-G2BatchErrorCode $_
        Write-G2BatchLine "G2_OWNER_BATCH_FAILED $code"
        Write-G2BatchLine "G2_OWNER_BATCH_EXIT 1 $code"
        throw $code
    }
    Write-G2BatchLine 'G2_OWNER_BATCH_EXIT 0 OK'
} finally { $batchLog.Dispose() }
