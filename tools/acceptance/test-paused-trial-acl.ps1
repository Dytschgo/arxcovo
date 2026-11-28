$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/paused-trial-acl.ps1"

$scratch = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$name = 'arx-paused-acl-' + [guid]::NewGuid().ToString('N')
$root = [IO.Directory]::CreateDirectory((Join-Path $scratch $name))
$bundle = Join-Path $root.FullName 'bundle'
$junction = Join-Path $bundle 'new-junction'
$outside = Join-Path $root.FullName 'outside'
try {
    $bundleDir = [IO.Directory]::CreateDirectory($bundle)
    $outsideDir = [IO.Directory]::CreateDirectory($outside)
    foreach ($directory in @($bundleDir, $outsideDir)) {
        $acl = [IO.FileSystemAclExtensions]::GetAccessControl($directory)
        $acl.SetAccessRuleProtection($true, $true)
        [IO.FileSystemAclExtensions]::SetAccessControl($directory, $acl)
    }

    $setupNodes = @(Get-PausedTrialBundleNodes $bundle)
    if ($setupNodes.Count -ne 1) { throw 'Fixture bundle should begin empty' }
    New-Item -ItemType Junction -Path $junction -Target $outside | Out-Null
    try {
        Reset-PausedTrialBundleDacl $bundle | Out-Null
        throw 'Rollback accepted the newly inserted junction'
    } catch {
        if ($_.Exception.Message -ne 'Reparse point in paused-trial path') { throw }
    }
    foreach ($directory in @($bundleDir, $outsideDir)) {
        if (-not [IO.FileSystemAclExtensions]::GetAccessControl($directory).AreAccessRulesProtected) {
            throw 'A DACL reset ran before refusing the junction'
        }
    }

    [IO.Directory]::Delete($junction)
    Reset-PausedTrialBundleDacl $bundle | Out-Null
    if ([IO.FileSystemAclExtensions]::GetAccessControl($bundleDir).AreAccessRulesProtected) {
        throw 'Rollback failed to restore inheritance on the ordinary bundle'
    }
    if (-not [IO.FileSystemAclExtensions]::GetAccessControl($outsideDir).AreAccessRulesProtected) {
        throw 'Rollback changed an unrelated directory'
    }
    'Paused-trial ACL rollback fixture passed.'
} finally {
    if ([IO.Directory]::Exists($junction)) { [IO.Directory]::Delete($junction) }
    [IO.Directory]::Delete($root.FullName, $true)
}
