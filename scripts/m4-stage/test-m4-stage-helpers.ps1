#Requires -Version 7.0
<#
.SYNOPSIS
    Deterministic regression tests for the M4 stage scripts in scripts/m4-stage.
.DESCRIPTION
    Run from non-elevated (Medium) PowerShell 7:
        pwsh -NoProfile -File scripts/m4-stage/test-m4-stage-helpers.ps1

    Covers the real-hardware Step 1-2 regressions:
      - New-LocalUser -Description exceeding the 48-character cmdlet/NetUserAdd cap;
      - Add-LocalGroupMember -Member given a [SecurityIdentifier], which PowerShell 7 cannot
        convert to LocalPrincipal;
      - Set-Acl re-ACL of existing files at medium integrity (replaced by DACL-only
        FileSystemAclExtensions.SetAccessControl).

    Safety: refuses an elevated token; never calls New-LocalUser, Set-LocalUser,
    Add-LocalGroupMember or Remove-LocalGroupMember (they are shadowed by throwing functions
    below). Parameter binding is checked against side-effect-free probes generated from the
    real cmdlet metadata. All file writes go under a per-run directory in
    D:/Temp/arx-m4-stage-fix-test, removed in finally. The frozen staged copies are only
    hashed, never opened for writing. No SIDs, usernames or machine names are printed.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Guard rails: any accidental account mutation in this test fails instead of running.
function New-LocalUser { throw 'test guard: New-LocalUser must never run in tests' }
function Set-LocalUser { throw 'test guard: Set-LocalUser must never run in tests' }
function Add-LocalGroupMember { throw 'test guard: Add-LocalGroupMember must never run in tests' }
function Remove-LocalGroupMember { throw 'test guard: Remove-LocalGroupMember must never run in tests' }

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ([Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run these tests from non-elevated PowerShell 7 (refusing elevated token).'
}
$groupsCsv = & whoami.exe /groups /fo csv
if ($LASTEXITCODE -ne 0) { throw 'whoami /groups failed.' }
$integrityRows = @($groupsCsv | ConvertFrom-Csv | Where-Object { $_.SID -like 'S-1-16-*' })
if ($integrityRows.Count -ne 1 -or $integrityRows[0].SID -ne 'S-1-16-8192') {
    throw 'These tests require exactly medium integrity (S-1-16-8192).'
}
Remove-Variable groupsCsv, integrityRows

$Here = $PSScriptRoot
$OwnerElevatedPath = Join-Path $Here 'owner-elevated.ps1'
$InitPath = Join-Path $Here 'init-non-elevated-prereqs.ps1'
$SelfPath = $PSCommandPath

$FrozenFiles = [ordered]@{
    'D:\ArxcovoData\qualify\stage\owner-elevated.ps1'            = '29AC355203E010D985B6F922CECC958B346C1BE07642237348F9E271721347C8'
    'D:\ArxcovoData\qualify\stage\init-non-elevated-prereqs.ps1' = '9177A9B35D4C2DB589F63E9D21B20054C76FD5A768E508FCBF104494E23E868F'
}

$ScratchRoot = [IO.Path]::GetFullPath('D:\Temp\arx-m4-stage-fix-test')
$RunRoot = Join-Path $ScratchRoot ('run-' + [Guid]::NewGuid().ToString('N'))
$savedTmp = $env:TMP
$savedTemp = $env:TEMP

$script:Passed = 0
$script:Failed = 0

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

function Invoke-TestCase([string]$Name, [scriptblock]$Body) {
    try {
        & $Body
        $script:Passed++
        Write-Host "[PASS] $Name"
    } catch {
        $script:Failed++
        Write-Host "[FAIL] $Name :: $($_.Exception.Message)"
    }
}

function Get-ScriptAst([string]$Path) {
    $tokens = $null
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    return [pscustomobject]@{ Ast = $ast; Errors = @($errors) }
}

function Get-CommandCalls($Ast, [string]$Name) {
    # Leading comma: always return one array object (empty or single results must not unroll).
    return , @($Ast.FindAll({
        param($n)
        $n -is [Management.Automation.Language.CommandAst] -and
            $n.GetCommandName() -and ($n.GetCommandName() -ieq $Name -or $n.GetCommandName() -like "*\$Name")
    }, $true))
}

# Map -Param -> argument AST for a CommandAst (named parameters only).
function Get-NamedArguments([Management.Automation.Language.CommandAst]$Call) {
    $map = [ordered]@{}
    $elements = $Call.CommandElements
    for ($i = 1; $i -lt $elements.Count; $i++) {
        $el = $elements[$i]
        if ($el -is [Management.Automation.Language.CommandParameterAst]) {
            if ($null -ne $el.Argument) {
                $map[$el.ParameterName] = $el.Argument
            } elseif ($i + 1 -lt $elements.Count -and
                      $elements[$i + 1] -isnot [Management.Automation.Language.CommandParameterAst]) {
                $map[$el.ParameterName] = $elements[$i + 1]
                $i++
            } else {
                $map[$el.ParameterName] = $null
            }
        }
    }
    return $map
}

function Get-FunctionAst($Ast, [string]$Name) {
    $found = @($Ast.FindAll({
        param($n)
        $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ieq $Name
    }, $true))
    if ($found.Count -ne 1) { throw "Expected exactly one function '$Name', found $($found.Count)." }
    return $found[0]
}

# Side-effect-free binding probe built from the real cmdlet's parameter metadata: the PowerShell
# binder applies the same types, parameter sets and validation attributes, but nothing executes.
function New-BindProbe([string]$QualifiedName) {
    $cmd = Get-Command -Name $QualifiedName -CommandType Cmdlet
    $meta = [Management.Automation.CommandMetadata]::new($cmd)
    $binding = [Management.Automation.ProxyCommand]::GetCmdletBindingAttribute($meta)
    $params = [Management.Automation.ProxyCommand]::GetParamBlock($meta)
    return [scriptblock]::Create("$binding`nparam(`n$params`n)`nend { `$PSBoundParameters }")
}

function Assert-OrdinaryRunPath([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    if (-not $full.StartsWith($RunRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) -and
        -not $full.Equals($RunRoot, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing path outside the test run root: $Path"
    }
    return $full
}

function Get-FrozenHashes {
    $result = [ordered]@{}
    foreach ($p in $FrozenFiles.Keys) {
        $result[$p] = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
    }
    return $result
}

$initialFrozen = Get-FrozenHashes

try {
    New-Item -ItemType Directory -Force -Path $ScratchRoot | Out-Null
    if ((Get-Item -LiteralPath $ScratchRoot -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Scratch root must not be a reparse point.'
    }
    New-Item -ItemType Directory -Path $RunRoot | Out-Null
    $env:TMP = Join-Path $RunRoot 'tmp'
    $env:TEMP = $env:TMP
    New-Item -ItemType Directory -Path $env:TMP | Out-Null

    Import-Module Microsoft.PowerShell.LocalAccounts -ErrorAction Stop

    $ownerParsed = Get-ScriptAst $OwnerElevatedPath
    $initParsed = Get-ScriptAst $InitPath
    $ownerAst = $ownerParsed.Ast
    $initAst = $initParsed.Ast

    # --- 1. Parse ----------------------------------------------------------------
    foreach ($p in @($OwnerElevatedPath, $InitPath, $SelfPath)) {
        Invoke-TestCase "parse: $(Split-Path -Leaf $p) has zero parse errors" {
            $parsed = Get-ScriptAst $p
            Assert-True ($parsed.Errors.Count -eq 0) "$($parsed.Errors.Count) parse error(s): $(($parsed.Errors | ForEach-Object Message) -join '; ')"
        }
    }

    # --- 2. New-LocalUser parameter constraints (real metadata) ------------------
    $newUserCmd = Get-Command Microsoft.PowerShell.LocalAccounts\New-LocalUser -CommandType Cmdlet
    $descLength = @($newUserCmd.Parameters['Description'].Attributes |
        Where-Object { $_ -is [Management.Automation.ValidateLengthAttribute] })
    $nameLength = @($newUserCmd.Parameters['Name'].Attributes |
        Where-Object { $_ -is [Management.Automation.ValidateLengthAttribute] })
    $oldDescription = 'Standard non-admin local account for Arxcovo M4 console witness'
    $newUserProbe = New-BindProbe 'Microsoft.PowerShell.LocalAccounts\New-LocalUser'
    $probePassword = [SecureString]::new()
    foreach ($ch in 'probe-only'.ToCharArray()) { $probePassword.AppendChar($ch) }
    $probePassword.MakeReadOnly()

    Invoke-TestCase 'New-LocalUser: real -Description ValidateLength max is 48' {
        Assert-True ($descLength.Count -eq 1) 'Description has no single ValidateLengthAttribute.'
        Assert-True ($descLength[0].MaxLength -eq 48) "Description MaxLength is $($descLength[0].MaxLength), expected 48."
    }

    Invoke-TestCase 'New-LocalUser: old 63-char description is rejected by the real ValidateLengthAttribute' {
        Assert-True ($oldDescription.Length -eq 63) 'Old description fixture length changed.'
        $rejected = $false
        try {
            $null = & $newUserProbe -Name 'arx-probe' -Password $probePassword -Description $oldDescription
        } catch [Management.Automation.ParameterBindingException] {
            $rejected = $_.Exception.Message -match 'Description'
        }
        Assert-True $rejected 'Old 63-char description was not rejected by real New-LocalUser binding.'
    }

    $newUserCalls = Get-CommandCalls $ownerAst 'New-LocalUser'
    $witnessParam = @($ownerAst.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'WitnessUserName' })

    Invoke-TestCase 'New-LocalUser: every call in owner-elevated.ps1 binds against real metadata with -Description <= 48' {
        Assert-True ($newUserCalls.Count -ge 1) 'No New-LocalUser call found.'
        Assert-True ($witnessParam.Count -eq 1 -and $witnessParam[0].DefaultValue -is [Management.Automation.Language.StringConstantExpressionAst]) 'WitnessUserName default not found.'
        $defaultName = $witnessParam[0].DefaultValue.Value
        Assert-True ($nameLength.Count -eq 1 -and $defaultName.Length -ge $nameLength[0].MinLength -and $defaultName.Length -le $nameLength[0].MaxLength) 'WitnessUserName default violates real -Name length.'
        foreach ($call in $newUserCalls) {
            $named = Get-NamedArguments $call
            foreach ($key in $named.Keys) {
                $resolved = @($newUserCmd.Parameters.Keys | Where-Object { $_ -ieq $key -or $_ -like "$key*" })
                Assert-True ($resolved.Count -ge 1) "New-LocalUser has no parameter '-$key'."
            }
            Assert-True ($named.Contains('Description')) "New-LocalUser call at line $($call.Extent.StartLineNumber) has no -Description."
            $desc = $named['Description']
            Assert-True ($desc -is [Management.Automation.Language.StringConstantExpressionAst]) 'Description must be a string literal.'
            Assert-True ($desc.Value.Length -le 48) "Description is $($desc.Value.Length) chars (> 48)."
            $splat = @{ Name = $defaultName; Password = $probePassword; Description = $desc.Value }
            if ($named.Contains('FullName')) {
                Assert-True ($named['FullName'] -is [Management.Automation.Language.StringConstantExpressionAst]) 'FullName must be a string literal.'
                $splat.FullName = $named['FullName'].Value
            }
            $bound = & $newUserProbe @splat
            Assert-True ($bound['Description'] -ceq $desc.Value) 'Probe did not bind Description.'
        }
    }

    Invoke-TestCase 'New-LocalUser/Set-LocalUser: no Set-LocalUser call, and no other user-mutating call' {
        Assert-True ((Get-CommandCalls $ownerAst 'Set-LocalUser').Count -eq 0) 'Unexpected Set-LocalUser call.'
        Assert-True ((Get-CommandCalls $ownerAst 'Remove-LocalGroupMember').Count -eq 0) 'Unexpected Remove-LocalGroupMember call.'
        Assert-True ((Get-CommandCalls $ownerAst 'Remove-LocalUser').Count -eq 0) 'Unexpected Remove-LocalUser call.'
    }

    # --- 3. Add-LocalGroupMember binding (real metadata + real objects, read-only) -
    $addMemberCmd = Get-Command Microsoft.PowerShell.LocalAccounts\Add-LocalGroupMember -CommandType Cmdlet
    $principalType = $addMemberCmd.Parameters['Member'].ParameterType.GetElementType()
    $addMemberProbe = New-BindProbe 'Microsoft.PowerShell.LocalAccounts\Add-LocalGroupMember'
    $realUser = @(Microsoft.PowerShell.LocalAccounts\Get-LocalUser -ErrorAction Stop | Select-Object -First 1)[0]
    $usersGroup = Microsoft.PowerShell.LocalAccounts\Get-LocalGroup -SID 'S-1-5-32-545' -ErrorAction Stop
    $addCalls = Get-CommandCalls $ownerAst 'Add-LocalGroupMember'

    Invoke-TestCase 'Add-LocalGroupMember: -Member is LocalPrincipal[] in real metadata' {
        Assert-True ($principalType.FullName -eq 'Microsoft.PowerShell.Commands.LocalPrincipal') "Member element type is $($principalType.FullName)."
        Assert-True ($realUser -is $principalType) 'LocalUser is not a LocalPrincipal.'
    }

    Invoke-TestCase 'Add-LocalGroupMember: [SecurityIdentifier] fails real conversion and binding' {
        $sid = $realUser.SID
        Assert-True ($sid -is [Security.Principal.SecurityIdentifier]) 'Fixture SID is not a SecurityIdentifier.'
        $convFailed = $false
        try { $null = [Management.Automation.LanguagePrimitives]::ConvertTo($sid, $principalType) } catch { $convFailed = $true }
        Assert-True $convFailed 'SecurityIdentifier unexpectedly converted to LocalPrincipal.'
        $bindFailed = $false
        try {
            $null = & $addMemberProbe -Group $usersGroup -Member $sid
        } catch [Management.Automation.ParameterBindingException] {
            $bindFailed = $_.Exception.Message -match 'Member'
        }
        Assert-True $bindFailed 'SecurityIdentifier -Member unexpectedly bound.'
    }

    Invoke-TestCase 'Add-LocalGroupMember: LocalUser object binds with the exact SID; string SID converts' {
        $bound = & $addMemberProbe -Group $usersGroup -Member $realUser
        $members = @($bound['Member'])
        Assert-True ($members.Count -eq 1) 'Expected one bound member.'
        Assert-True ($members[0].SID -eq $realUser.SID) 'Bound LocalPrincipal lost the exact SID.'
        $fromString = [Management.Automation.LanguagePrimitives]::ConvertTo([string]$realUser.SID.Value, $principalType)
        Assert-True ($fromString -is $principalType) 'String SID did not convert to LocalPrincipal.'
    }

    Invoke-TestCase 'Add-LocalGroupMember: every call in owner-elevated.ps1 passes a LocalUser variable, never .SID' {
        Assert-True ($addCalls.Count -eq 2) "Expected 2 Add-LocalGroupMember calls, found $($addCalls.Count)."
        foreach ($call in $addCalls) {
            $named = Get-NamedArguments $call
            Assert-True ($named.Contains('Member')) "Call at line $($call.Extent.StartLineNumber) lacks -Member."
            $member = $named['Member']
            $sidMembers = @($member.FindAll({
                param($n)
                $n -is [Management.Automation.Language.MemberExpressionAst] -and
                    $n.Member -is [Management.Automation.Language.StringConstantExpressionAst] -and $n.Member.Value -ieq 'SID'
            }, $true))
            Assert-True ($sidMembers.Count -eq 0) "Call at line $($call.Extent.StartLineNumber) passes a .SID object."
            Assert-True ($member -is [Management.Automation.Language.VariableExpressionAst]) "Call at line $($call.Extent.StartLineNumber) -Member is not a variable."
            Assert-True ($member.VariablePath.UserPath -in @('existingWitness', 'created')) "Unexpected -Member variable `$$($member.VariablePath.UserPath)."
        }
    }

    Invoke-TestCase 'Add-LocalGroupMember: -Member variables come from Get-LocalUser / New-LocalUser (LocalUser objects)' {
        $assigns = @($ownerAst.FindAll({
            param($n)
            $n -is [Management.Automation.Language.AssignmentStatementAst] -and
                $n.Left -is [Management.Automation.Language.VariableExpressionAst] -and
                $n.Left.VariablePath.UserPath -in @('created', 'matchedWitness')
        }, $true))
        $createdAssign = @($assigns | Where-Object { $_.Left.VariablePath.UserPath -eq 'created' })
        $matchedAssign = @($assigns | Where-Object { $_.Left.VariablePath.UserPath -eq 'matchedWitness' })
        Assert-True ($createdAssign.Count -eq 1 -and $createdAssign[0].Right.Extent.Text -match '^New-LocalUser\b') '$created is not assigned from New-LocalUser.'
        Assert-True ($matchedAssign.Count -eq 1 -and $matchedAssign[0].Right.Extent.Text -match 'Get-LocalUser\b') '$matchedWitness is not assigned from Get-LocalUser.'
    }

    # --- 4. Medium-integrity DACL-only re-ACL (real init-script helper code) -----
    $ownerSid = $identity.User
    $adminsSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    Invoke-TestCase 'init: real helper functions are present and load into the test (L1270/L1352 code under test)' {
        foreach ($fnName in @('Get-OrdinaryItem', 'Assert-OwnerPrivateAcl', 'New-OwnerPrivateFileAcl',
                              'New-EnrollmentOnlyFileAcl', 'New-OwnerPrivateFileDacl',
                              'New-EnrollmentOnlyFileDacl', 'Set-ProtectedFileDacl')) {
            . ([scriptblock]::Create((Get-FunctionAst $initAst $fnName).Extent.Text))
            Set-Item -LiteralPath "function:script:$fnName" -Value (Get-Item -LiteralPath "function:$fnName").ScriptBlock
        }
    }

    function Assert-ExactProtectedDacl([string]$Path, [Security.Principal.SecurityIdentifier[]]$ExpectedSids,
                                       [Security.Principal.SecurityIdentifier]$ExpectedOwner) {
        $acl = Get-Acl -LiteralPath $Path
        Assert-True $acl.AreAccessRulesProtected 'DACL is not protected.'
        Assert-True ($acl.GetOwner([Security.Principal.SecurityIdentifier]) -eq $ExpectedOwner) 'Owner changed.'
        $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
        Assert-True ($rules.Count -eq $ExpectedSids.Count) "Expected $($ExpectedSids.Count) ACE(s), found $($rules.Count)."
        foreach ($rule in $rules) {
            Assert-True (-not $rule.IsInherited) 'ACE is inherited.'
            Assert-True ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow) 'ACE is not Allow.'
            Assert-True ($rule.FileSystemRights -eq [Security.AccessControl.FileSystemRights]::FullControl) "ACE rights are $($rule.FileSystemRights)."
            Assert-True ($rule.InheritanceFlags -eq [Security.AccessControl.InheritanceFlags]::None) 'File ACE has inheritance flags.'
        }
        $actual = @($rules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object)
        $expected = @($ExpectedSids | ForEach-Object { $_.Value } | Sort-Object)
        Assert-True (($actual -join '|') -ceq ($expected -join '|')) 'ACE trustees differ from expected.'
    }

    # Mirror of P:\arx-prod: owner-private protected directory with inheritable 3-ACE DACL.
    $prodDir = Assert-OrdinaryRunPath (Join-Path $RunRoot 'arx-prod')
    New-Item -ItemType Directory -Path $prodDir | Out-Null
    $dirDacl = [Security.AccessControl.DirectorySecurity]::new()
    $dirDacl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($ownerSid, $adminsSid, $systemSid)) {
        $dirDacl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit',
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow))
    }
    [IO.FileSystemAclExtensions]::SetAccessControl([IO.DirectoryInfo]::new($prodDir), $dirDacl)

    Invoke-TestCase 'DACL helpers: post-create helpers build protected DACL-only objects without an owner' {
        $a = New-OwnerPrivateFileDacl
        $b = New-EnrollmentOnlyFileDacl
        foreach ($x in @($a, $b)) {
            Assert-True $x.AreAccessRulesProtected 'Helper DACL is not protected.'
            Assert-True ($null -eq $x.GetOwner([Security.Principal.SecurityIdentifier])) 'Helper DACL carries an owner.'
        }
        Assert-True (@($a.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])).Count -eq 3) 'Owner-private DACL is not 3 ACEs.'
        Assert-True (@($b.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])).Count -eq 1) 'Enrollment DACL is not 1 ACE.'
    }

    Invoke-TestCase 'L1270: activity.sqlite3 re-ACL via SetAccessControl at medium integrity -> exact protected 3-ACE DACL, owner unchanged' {
        $db = Assert-OrdinaryRunPath (Join-Path $prodDir 'activity.sqlite3')
        [IO.File]::WriteAllBytes($db, [byte[]]::new(4096))
        $ownerBefore = (Get-Acl -LiteralPath $db).GetOwner([Security.Principal.SecurityIdentifier])
        Assert-True ($ownerBefore -eq $ownerSid) 'Fixture file is not owned by the current user.'
        Set-ProtectedFileDacl -Path $db -Dacl (New-OwnerPrivateFileDacl)
        Assert-ExactProtectedDacl -Path $db -ExpectedSids @($ownerSid, $adminsSid, $systemSid) -ExpectedOwner $ownerBefore
        Assert-OwnerPrivateAcl -Path $db
        # Idempotent re-run on the now-protected file.
        Set-ProtectedFileDacl -Path $db -Dacl (New-OwnerPrivateFileDacl)
        Assert-ExactProtectedDacl -Path $db -ExpectedSids @($ownerSid, $adminsSid, $systemSid) -ExpectedOwner $ownerBefore
    }

    Invoke-TestCase 'L1299: create-time activity.lock via FileSystemAclExtensions.Create -> protected 3-ACE DACL' {
        $lock = Assert-OrdinaryRunPath (Join-Path $prodDir 'activity.lock')
        $stream = [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($lock), [IO.FileMode]::CreateNew,
            [Security.AccessControl.FileSystemRights]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::None,
            (New-OwnerPrivateFileAcl))
        $stream.Dispose()
        Assert-ExactProtectedDacl -Path $lock -ExpectedSids @($ownerSid, $adminsSid, $systemSid) -ExpectedOwner $ownerSid
        Assert-OwnerPrivateAcl -Path $lock
    }

    $qualifyDir = Assert-OrdinaryRunPath (Join-Path $RunRoot 'qualify')
    New-Item -ItemType Directory -Path $qualifyDir | Out-Null
    [IO.FileSystemAclExtensions]::SetAccessControl([IO.DirectoryInfo]::new($qualifyDir), $dirDacl)
    $enrollPath = Assert-OrdinaryRunPath (Join-Path $qualifyDir 'm4-full-enrollment.json')

    Invoke-TestCase 'L1361: create-time enrollment via FileSystemAclExtensions.Create -> protected 1-ACE owner-only DACL' {
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes("{`"v`":1}`n")
        $stream = [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($enrollPath), [IO.FileMode]::CreateNew,
            [Security.AccessControl.FileSystemRights]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::None,
            (New-EnrollmentOnlyFileAcl))
        try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
        Assert-ExactProtectedDacl -Path $enrollPath -ExpectedSids @($ownerSid) -ExpectedOwner $ownerSid
    }

    Invoke-TestCase 'L1352 negative: Set-Acl of the old SetOwner ACL on the existing protected enrollment fails at medium integrity' {
        $threw = $false
        try {
            Set-Acl -LiteralPath $enrollPath -AclObject (New-EnrollmentOnlyFileAcl) -ErrorAction Stop
        } catch {
            $ex = $_.Exception
            $threw = $ex -is [Security.AccessControl.PrivilegeNotHeldException] -or $ex -is [UnauthorizedAccessException]
        }
        Assert-True $threw 'Set-Acl unexpectedly succeeded (old failure not reproduced on this host).'
        Assert-ExactProtectedDacl -Path $enrollPath -ExpectedSids @($ownerSid) -ExpectedOwner $ownerSid
    }

    Invoke-TestCase 'L1352: existing enrollment overwrite + SetAccessControl at medium integrity -> exact protected 1-ACE DACL, owner unchanged' {
        $ownerBefore = (Get-Acl -LiteralPath $enrollPath).GetOwner([Security.Principal.SecurityIdentifier])
        Assert-OwnerPrivateAcl -Path $enrollPath
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes("{`"v`":2}`n")
        [IO.File]::WriteAllBytes($enrollPath, $bytes)
        Set-ProtectedFileDacl -Path $enrollPath -Dacl (New-EnrollmentOnlyFileDacl)
        Assert-ExactProtectedDacl -Path $enrollPath -ExpectedSids @($ownerSid) -ExpectedOwner $ownerBefore
        Assert-OwnerPrivateAcl -Path $enrollPath
        $readBack = [IO.File]::ReadAllBytes($enrollPath)
        Assert-True ([Convert]::ToBase64String($readBack) -ceq [Convert]::ToBase64String($bytes)) 'Enrollment bytes differ after re-ACL.'
    }

    Invoke-TestCase 'Set-ProtectedFileDacl refuses a directory target' {
        $refused = $false
        try { Set-ProtectedFileDacl -Path $prodDir -Dacl (New-OwnerPrivateFileDacl) } catch { $refused = $_.Exception.Message -match 'ordinary file' }
        Assert-True $refused 'Directory target was not refused.'
    }

    Invoke-TestCase 'init AST: zero Set-Acl calls; post-create helpers have zero SetOwner; SetOwner only in create-time helpers used by Create' {
        Assert-True ((Get-CommandCalls $initAst 'Set-Acl').Count -eq 0) 'Set-Acl call remains in init-non-elevated-prereqs.ps1.'
        $setOwnerCalls = @($initAst.FindAll({
            param($n)
            $n -is [Management.Automation.Language.InvokeMemberExpressionAst] -and
                $n.Member -is [Management.Automation.Language.StringConstantExpressionAst] -and $n.Member.Value -ieq 'SetOwner'
        }, $true))
        foreach ($call in $setOwnerCalls) {
            $fn = $call.Parent
            while ($null -ne $fn -and $fn -isnot [Management.Automation.Language.FunctionDefinitionAst]) { $fn = $fn.Parent }
            Assert-True ($null -ne $fn -and $fn.Name -in @('New-OwnerPrivateFileAcl', 'New-EnrollmentOnlyFileAcl')) "SetOwner at line $($call.Extent.StartLineNumber) is outside create-time helpers."
        }
        foreach ($helper in @('New-OwnerPrivateFileAcl', 'New-EnrollmentOnlyFileAcl')) {
            foreach ($use in (Get-CommandCalls $initAst $helper)) {
                $p = $use.Parent
                while ($null -ne $p -and -not ($p -is [Management.Automation.Language.InvokeMemberExpressionAst] -and
                       $p.Static -and $p.Member.Value -ieq 'Create' -and $p.Expression.TypeName.FullName -match 'FileSystemAclExtensions$')) {
                    $p = $p.Parent
                }
                Assert-True ($null -ne $p) "$helper at line $($use.Extent.StartLineNumber) is not a FileSystemAclExtensions::Create argument."
            }
        }
        $applies = Get-CommandCalls $initAst 'Set-ProtectedFileDacl'
        Assert-True ($applies.Count -eq 2) "Expected 2 Set-ProtectedFileDacl calls, found $($applies.Count)."
        $pairs = @($applies | ForEach-Object {
            $named = Get-NamedArguments $_
            '{0}<-{1}' -f $named['Path'].Extent.Text, $named['Dacl'].Extent.Text
        } | Sort-Object)
        Assert-True (($pairs -join ';') -ceq '$dbPath<-(New-OwnerPrivateFileDacl);$outFull<-(New-EnrollmentOnlyFileDacl)') "Unexpected Set-ProtectedFileDacl targets: $($pairs -join ';')"
    }

    # --- 5. Custody / safety -------------------------------------------------------
    Invoke-TestCase 'custody: no private SIDs, usernames, machine names, emails or private IPv4 literals in scripts/m4-stage' {
        $allowedSids = @('S-1-5-18', 'S-1-5-20', 'S-1-5-32-544', 'S-1-5-32-545', 'S-1-16', 'S-1-16-8192')
        $allowedQuads = @('10.0.26300.9457')
        $privateWords = @($env:USERNAME, $env:COMPUTERNAME, $env:USERDOMAIN) | Where-Object { $_ -and $_.Length -ge 4 }
        $problems = [Collections.Generic.List[string]]::new()
        foreach ($file in Get-ChildItem -LiteralPath $Here -File) {
            $lineNo = 0
            foreach ($line in [IO.File]::ReadAllLines($file.FullName)) {
                $lineNo++
                foreach ($m in [regex]::Matches($line, 'S-1-\d+(?:-\d+)+')) {
                    if ($m.Value -notin $allowedSids) { $problems.Add("$($file.Name):$lineNo non-well-known SID") }
                }
                foreach ($m in [regex]::Matches($line, '(?<![\d.])\d{1,5}\.\d{1,5}\.\d{1,5}\.\d{1,5}(?![\d.])')) {
                    if ($m.Value -in $allowedQuads) { continue }
                    $ip = $null
                    if ([Net.IPAddress]::TryParse($m.Value, [ref]$ip)) {
                        $o = $ip.GetAddressBytes()
                        if ($o[0] -eq 10 -or ($o[0] -eq 172 -and $o[1] -ge 16 -and $o[1] -le 31) -or
                            ($o[0] -eq 192 -and $o[1] -eq 168) -or ($o[0] -eq 169 -and $o[1] -eq 254) -or
                            ($o[0] -eq 100 -and $o[1] -ge 64 -and $o[1] -le 127)) {
                            $problems.Add("$($file.Name):$lineNo private IPv4 literal")
                        }
                    }
                }
                if ($line -match '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}') { $problems.Add("$($file.Name):$lineNo email address") }
                foreach ($w in $privateWords) {
                    if ($line.IndexOf($w, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $problems.Add("$($file.Name):$lineNo private account/machine name") }
                }
            }
        }
        Assert-True ($problems.Count -eq 0) ($problems -join '; ')
    }

    Invoke-TestCase 'custody: frozen staged scripts are byte-identical to their recorded SHA-256' {
        $now = Get-FrozenHashes
        foreach ($p in $FrozenFiles.Keys) {
            Assert-True ($initialFrozen[$p] -ceq $FrozenFiles[$p]) "Frozen file hash differed before tests: $(Split-Path -Leaf $p)"
            Assert-True ($now[$p] -ceq $FrozenFiles[$p]) "Frozen file hash changed: $(Split-Path -Leaf $p)"
        }
    }
} finally {
    $env:TMP = $savedTmp
    $env:TEMP = $savedTemp
    if (Test-Path -LiteralPath $RunRoot) {
        $runItem = Get-Item -LiteralPath $RunRoot -Force
        if ($runItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Run root became a reparse point; refusing cleanup.'
        }
        Remove-Item -LiteralPath $RunRoot -Recurse -Force
    }
    if ((Test-Path -LiteralPath $ScratchRoot) -and -not (Get-ChildItem -LiteralPath $ScratchRoot -Force | Select-Object -First 1)) {
        Remove-Item -LiteralPath $ScratchRoot -Force
    }
}

Invoke-TestCase 'cleanup: per-run scratch directory removed' {
    Assert-True (-not (Test-Path -LiteralPath $RunRoot)) 'Run root still exists.'
}

Write-Host ("RESULT: {0} passed, {1} failed" -f $script:Passed, $script:Failed)
exit ([int]($script:Failed -gt 0))
