# Agent scratch on D:

Before running a command, set its scratch environment explicitly. Each delegated
task must carry the same requirement and its own D: paths; parent intent does not
configure a child process. Builds, worktrees, observer output and downloaded tool
data belong on D:. Existing owner caches remain untouched.

Use a task-specific root, for example:

```powershell
$ErrorActionPreference = 'Stop'
$taskRoot = 'D:/Temp/arx-TASK'
$env:TMP = "$taskRoot/tmp"
$env:TEMP = $env:TMP
$env:CARGO_TARGET_DIR = "$taskRoot/target"
$env:CARGO_HOME = "$taskRoot/cargo-home"
New-Item -ItemType Directory -Force -Path $env:TMP,$env:CARGO_TARGET_DIR,$env:CARGO_HOME | Out-Null
[pscustomobject]@{
    TMP = $env:TMP
    TEMP = $env:TEMP
    CARGO_TARGET_DIR = $env:CARGO_TARGET_DIR
    CARGO_HOME = $env:CARGO_HOME
    CFreeBytes = (Get-PSDrive C).Free
}
```

Replace `TASK` with the task identifier. An existing task-owned D: Cargo directory
may be reused explicitly. Set any tool-specific scratch/output flags too; setting
`TMP` does not override an explicit observer path. When using npm or Playwright,
set `npm_config_cache` and `PLAYWRIGHT_BROWSERS_PATH` under the task root on D:.

Check the printed paths before launching the tool and record the output location
in the task evidence. Check C: free space again before a large build: below
20,000,000,000 bytes, pause large builds and report the measured space. Continue
small documentation, review or remote CI work that needs no large local build.

For cleanup, inventory only attributable agent outputs. Resolve absolute paths,
verify they remain within the intended root, and reject reparse points. Preserve
logs/evidence on D: with hash verification before deleting their C: copies. Keep
caches, user data, Lab Manager state, VM disks and backups intact. Record measured
volume space separately from logical bytes deleted; concurrent disk activity can
change free space independently.

## ADR 0101 static SQLite checks on Linux

Use a prepared Linux x86-64 host as the ordinary nonroot login. Have the pinned
Rust and Cargo from `rust-toolchain.toml`, its `x86_64-unknown-linux-musl` target,
the host C linker, a musl C compiler, GNU binutils and Python 3.11+ available.
Have the locked Cargo dependencies already cached. Use stock build settings and
an existing absolute, caller-owned task scratch directory without symlinks or
write access for group or other users. Run this command from the checkout root.

```sh
python3 -I -B scripts/run-static-sqlite.py --scratch "$ARX_SCRATCH_ROOT"
```

Pass `--musl-cc x86_64-linux-musl-gcc` if that is the installed compiler name.
Set `CARGO_BUILD_JOBS` to respect host CPU and memory reserves. The command
builds the locked release daemon and release-profile library tests in a private
temporary target. It checks the SQLite and rusqlite features, the linked
definitions and the static PIE format of each executable. Both builds must
produce identical SQLite archive bytes. The command checks the executable
and archive hashes before and after running the three cluster suites and
the exact v3 migration test. It reports hashes,
features and observed counts, removes the temporary build on exit, and stops
on the first failure. The release daemon is inspected without launching it.
Privileged entry, exclusion of mutable SQLite extensions, and installed-service
qualification remain separate checks under [ADR 0101](adr/0101-limited-root-service-handshake.md).

On the public `Dytschgo/arxcovo` repository, the **Linux static SQLite** workflow
runs when its workflow or staging helper changes on main, or in a same-repository
PR from `test/linux-static-sqlite-hosted` targeting main. It can also be dispatched
from main. The job checks out the triggering SHA, stages pinned musl and Linux
headers and Rust in private runner scratch, and runs the same command above.
GitHub Actions logs record the phase and elapsed time against a shared 780-second
budget.
