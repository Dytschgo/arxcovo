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
builds the locked release daemon in a private temporary target. To fit the cold
build budget, only the library test command sets
`profile.release.package.arxd.opt-level=0`. The verifier checks Cargo's reported
optimization levels for the test crate (0), daemon (3), and both SQLite crates
(3 in both builds). It checks the exact SQLite and rusqlite features and the static
PIE format of each executable. The two SQLite archives must match. The command
checks executable and archive hashes before and after the tests, reports test
counts and removes the temporary build on exit. It inspects the daemon without
launching it.

The verifier reads the linked Unix and memdb VFS slots and checks the loader
calls in both images. It checks the Rust target `libc.a` hash and the final musl
`dlopen` body, including its fixed diagnostic and error path. The stub discards
the pathname and returns a null handle. SQLite therefore has no handle for
symbol resolution, initializer invocation or extension cleanup. The isolated
libtest case checks the separate SQL and C loading gates on a disposable file
database and exercises memdb forwarding. Both the original name and the `.so`
retry name have plain text fixtures and calibrated inotify watches. Inotify
detects opens of those files. The linked instructions establish the absence of
a pathname lookup before the stub returns.

The packaged `service run --unit-abi=d2-1` path reaches ordinary Activity SQLite
initialization after the installed bootstrap and can subsequently open bound
stores. The exact argv test, Activity migration and three cluster suites exercise
these contracts in the matching static library image. The fixed
`service stop-cleanup --unit-abi=d2-1` path dispatches to ordinary endpoint
cleanup and exits before application or store setup. The existing packaged
cleanup fixture checks success and profile refusal. The verifier checks both
unit commands and the linked daemon dispatcher. The static provider evidence
applies across both verbs and their common startup and exit. Source review must
account for SQLite initialization and mutable VFS, automatic extension and
configuration callers. The fixed Activity pathname uses the native default VFS,
and memdb captures that VFS at initialization. SQLite's internal API table still
contains registration and loader entry points. Entry ordering, actual privileged
execution and installed-service qualification remain separate under
[ADR 0101](adr/0101-limited-root-service-handshake.md).

On the public `Dytschgo/arxcovo` repository, the **Linux static SQLite** workflow
runs on main and in same-repository PRs targeting main when its workflow, staging
helper, verifier or static loader regression changes. The exact allowed PR
branches are `test/linux-static-sqlite-hosted` and
`test/linux-static-sqlite-exclusion`. It can also be dispatched from main. The
job checks out the triggering SHA, stages pinned musl and Linux headers and Rust
in private runner scratch, and runs the same verifier command. GitHub Actions
logs record the phase and elapsed time against a shared 780-second budget.
