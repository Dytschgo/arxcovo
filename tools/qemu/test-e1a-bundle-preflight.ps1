$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/e1a-bundle-preflight.ps1"

# Synthetic SID and in-memory descriptors. No filesystem ACL changes.
$owner = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-101-102-103-1001')
$entries = "(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200A9;;;$owner)"
function Check([string]$Sddl, [string[]]$Expected) {
    $raw = [Security.AccessControl.RawSecurityDescriptor]::new($Sddl)
    $actual = @(Get-E1aAclViolation $raw $owner)
    if (($actual -join "`n") -cne ($Expected -join "`n")) {
        throw "Unexpected diagnostics for synthetic ACL: $($actual -join '; ')"
    }
}

Check "O:BAD:P$entries" @()
Check "O:BAD:P$entries(A;OICI;FA;;;WD)" @(
    'ACE[3] trustee=other type=AccessAllowed flags=ObjectInherit, ContainerInherit mask=0x001F01FF (unexpected trustee, expected explicit non-inheritable ACE)'
)
Check "O:SYD:$entries" @('owner is not Administrators', 'DACL inheritance is enabled')
Check 'O:BAD:PNO_ACCESS_CONTROL' @('DACL missing or null')
Check "O:BAD:P(A;;FA;;;BA)(D;;FA;;;BA)(A;;FA;;;$owner)" @(
    'ACE[1] trustee=Administrators type=AccessDenied flags=None mask=0x001F01FF (expected ordinary allow, duplicate trustee)',
    'ACE[2] trustee=owner login type=AccessAllowed flags=None mask=0x001F01FF (expected mask 0x001200A9)',
    'missing ACE for SYSTEM'
)
Write-Output 'E1a ACL preflight descriptor tests passed'

# Use the task's D: scratch directory and intercept ACL reads.
$scratch = [IO.Path]::GetFullPath($env:TEMP)
if ($scratch -notmatch '^D:\\Temp\\[A-Za-z0-9 _.-]+(?:\\[A-Za-z0-9 _.-]+)*$') {
    throw 'Set TEMP to a task-owned directory under D:\Temp'
}
$null = Get-E1aOrdinaryDirectoryChain $scratch
$fixture = Join-Path $scratch "e1a-preflight-$([guid]::NewGuid())"
$ancestor = Join-Path $fixture 'ancestor'
$parent = Join-Path $ancestor 'parent'
$payload = Join-Path $parent 'payload'
$relocated = Join-Path $fixture 'relocated'
$aclReads = [Collections.Generic.List[string]]::new()

function Get-Acl([string]$LiteralPath) {
    $aclReads.Add($LiteralPath)
    $LiteralPath
}

function Assert-E1aAclRefused([IO.FileSystemInfo]$Node, [string]$ErrorId) {
    try {
        $null = Get-E1aNodeAcl $Node
        throw 'Expected the preflight to refuse the changed ancestor'
    } catch {
        if ($_.FullyQualifiedErrorId -cne $ErrorId) { throw }
    }
    if ($aclReads.Count -ne 1) { throw 'A refused preflight reached Get-Acl' }
}

New-Item -ItemType Directory -Path $fixture | Out-Null
try {
    New-Item -ItemType Directory -Path $ancestor, $parent | Out-Null
    New-Item -ItemType File -Path $payload | Out-Null
    $node = Get-E1aTree $fixture | Where-Object FullName -CEQ $payload
    if ((Get-E1aNodeAcl $node) -cne $payload -or $aclReads.Count -ne 1) {
        throw 'Expected one ACL read of the ordinary payload'
    }

    Move-Item -LiteralPath $ancestor -Destination $relocated
    Assert-E1aAclRefused $node 'PathNotFound,Microsoft.PowerShell.Commands.GetItemCommand'

    New-Item -ItemType Junction -Path $ancestor -Target $relocated | Out-Null
    if (-not [IO.File]::Exists($payload)) { throw 'Expected the junction to reach the payload' }
    Assert-E1aAclRefused $node 'Expected ordinary bundle ancestors'
} finally {
    $item = Get-Item -LiteralPath $ancestor -Force -ErrorAction SilentlyContinue
    if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        [IO.Directory]::Delete($ancestor)
    }
    $null = Get-E1aTree $fixture
    Remove-Item -LiteralPath $fixture -Recurse -Force
}
Write-Output 'E1a ACL preflight ancestor tests passed'
