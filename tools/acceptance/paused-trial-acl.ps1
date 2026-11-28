# Shared by the paused-trial owner setup and rollback in docs/dev-host-setup.md.
function Get-PausedTrialOrdinaryItem([string] $Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Reparse point in paused-trial path'
    }
    return $item
}

function Get-PausedTrialBundleNodes([string] $Bundle) {
    $ErrorActionPreference = 'Stop'
    if ($Bundle -notmatch '^[A-Za-z]:[\\/]') {
        throw 'Expected an absolute local bundle path'
    }
    $root = [IO.DirectoryInfo]::new($Bundle)
    $ancestors = [Collections.Generic.Stack[string]]::new()
    for ($parent = $root; $null -ne $parent; $parent = $parent.Parent) {
        $ancestors.Push($parent.FullName)
    }
    while ($ancestors.Count -gt 0) {
        if ((Get-PausedTrialOrdinaryItem ($ancestors.Pop())) -isnot [IO.DirectoryInfo]) {
            throw 'Expected a bundle directory'
        }
    }

    $pending = [Collections.Generic.Queue[string]]::new()
    $nodes = [Collections.Generic.List[IO.FileSystemInfo]]::new()
    $pending.Enqueue($root.FullName)
    while ($pending.Count -gt 0) {
        $node = Get-PausedTrialOrdinaryItem ($pending.Dequeue())
        $nodes.Add($node)
        if ($node -is [IO.DirectoryInfo]) {
            foreach ($entry in $node.EnumerateFileSystemInfos()) {
                if ($pending.Count + $nodes.Count -ge 512) { throw 'Bundle exceeds setup bound' }
                $pending.Enqueue($entry.FullName)
            }
        }
    }
    return $nodes
}

function Reset-PausedTrialBundleDacl([string] $Bundle) {
    $ErrorActionPreference = 'Stop'
    $icacls = Join-Path ([Environment]::SystemDirectory) 'icacls.exe'
    # /L does not keep /T from traversing junctions. Rescan immediately before reset.
    $nodes = @(Get-PausedTrialBundleNodes $Bundle)
    & $icacls $nodes[0].FullName /reset /T /L
    if ($LASTEXITCODE -ne 0) { throw 'Paused-trial bundle ACL reset failed' }
}
