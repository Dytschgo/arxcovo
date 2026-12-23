# arxd performance measurements

Run this command from the repository root on Windows.

```powershell
pwsh -NoProfile -File scripts/measure-arxd.ps1
```

The command runs an ignored `arxd` library test in Cargo's release profile
and saves `latency.json` and `profile.json` under `D:/Temp/arx-r7-bench`.
Each pass prints one JSON object. Use `-Mode Latency` or `-Mode Profile` to
run one pass. On Linux, pass `-ScratchRoot` with an absolute, private,
short path that leaves room for the Unix socket name. Builds are separate
from sample collection and can take several minutes on a fresh cache.

Results include the Git revision and dirty flag, logical CPU count, sampled
host-wide CPU load, sample count, nearest-rank p50/p95/p99 and IQR. Latency
and IQR use nanoseconds. Results are marked **PROVISIONAL**. Compare clean
revisions on the same quiet host, filesystem and build profile. There are
160 observations per read and 100 per write or startup case after eight
warmups. The control compares the same timer with and without a 5 ms delay.
Timing data is outside required CI.

The dashboard benchmark sends authenticated requests through the Axum router
and consumes each response body. It covers host and VM list/detail, activity
list, and single-host and batched CPU history. It excludes connection setup
and network latency. VM reads use the local dashboard catalog fixture.
The store benchmark calls the audit append/completion and audited list
methods, the VM status query and the VM audit transaction. Seeding is outside
the measurement. Near-limit means the applicable product limits: 1,000
action rows, 199 read rows plus the list's cursor, a 50-entry activity page,
eight VMs with 16 snapshots total, 128 VM audit receipts, or 24 hours of
CPU history. Initial database page counts are reported and databases stay
below 1,024 pages. The small write fixtures grow during sampling. The near-limit
write fixtures exercise steady-state retention.

Application startup runs the service host through its `Running` report,
including the production Activity opener, startup audit and a unique local
endpoint. The setup hooks supply disposable config/layout and preflight
fixtures. The two cases use a new database and a closed, populated database.
VM reopen uses the production opener on a closed, settled VM store. These
cases start with fresh application or database handles in the same process.
The operating system page cache is uncontrolled. Installed bootstrap,
native executor and hypervisor qualification are outside this measurement.

The profile pass patches a scratch copy of the pinned SQLite amalgamation
and links it only into the benchmark test. It counts calls to SQLite's common
prepare path, including internal SQL and recompilation, and reports
wall-clock time spent in prepare, step and VFS sync. Step is inclusive, so
these phase times can overlap. The profile counts include implicit prepares
from transaction helpers, PRAGMAs and batch execution. Profiles carry
instrumentation overhead. Use the unmodified latency pass for comparisons,
and use the profiling pass to estimate where to look next.
