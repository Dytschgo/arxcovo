function Assert-G2Medium {
    if (-not $IsWindows) { throw 'G2_WINDOWS_REQUIRED' }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        $groups = & ([IO.Path]::Combine([Environment]::SystemDirectory, 'whoami.exe')) /groups /fo csv /nh
        if ($LASTEXITCODE -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
            [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0 -or
            -not ($groups -match '"S-1-16-8192"')) { throw 'G2_MEDIUM_REQUIRED' }
    } finally { $identity.Dispose() }
}
