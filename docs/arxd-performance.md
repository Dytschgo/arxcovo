# arxd performance measurements

Run this command from the repository root on Windows.

```powershell
pwsh -NoProfile -File scripts/measure-arxd.ps1
```

The command runs an ignored `arxd` library test in Cargo's release profile
and saves `latency.json` and `profile.json` under `D:/Temp/arx-r7-bench`.
Each pass prints one JSON object. Use `-Mode Latency` or `-Mode Profile` to
run one pass. For a quick harness check, use `-Mode Latency -Smoke`. It
uses one warmup and three observations per case, lowers arxd's optimization
level and writes a separate `latency-smoke.json` marked invalid for comparison.
Builds can take several minutes on a fresh cache. The script keeps Cargo's
`target` directory under scratch for reuse. To reclaim its space, remove
that task-owned `target` directory after the Cargo processes have exited.

On Linux, pass `-ScratchRoot` with a short absolute path to a caller-owned
directory so the Unix socket name fits. Create it with mode `0700` before
running. The runner checks for reparse points. Ownership and permissions
are the caller's responsibility.

Results include the revision and dirty flag, CPU count, CPU load before and
during sampling, sample count, nearest-rank p50/p95/p99 and IQR, all latency
values in nanoseconds. A result is invalid for comparison when the host is
over 10% busy before sampling or any interval reaches over 10% estimated
background load during the pass. The monitor samples every 250 ms or the
platform's CPU sampling floor, whichever is longer. It subtracts CPU time
attributed to the benchmark process, divided by the logical CPU count, from
the concurrent host usage. This leaves room for the benchmark's own work
while flagging competing workloads. Missing load samples also invalidate a
normal run. Invalid results set `valid_for_comparison` to `false`, retain
their samples for diagnosis and carry a reason in the JSON and on stderr.

Compare clean revisions on the same quiet host, filesystem and build profile.
There are 160 observations per read and 100 per write or startup case after
eight warmups. At 100 observations, p99 is the second-largest sample and
should be treated as indicative. The 5 ms injected sleep typically measures
about 15.6 ms on Windows because the timer wakes on the default system tick.
The control proves delay detection. It does not calibrate the timer against
a precise 5 ms reference. Timing data is outside required CI.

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
fixtures. The `fresh_db` case creates a database. The `existing_db` case
opens a closed, populated database. VM reopen uses the production opener on
a closed, settled VM store. These cases start with fresh application or
database handles in the same process. The operating system page cache is
uncontrolled. Installed bootstrap, native executor and hypervisor
qualification are outside this measurement.

The profile pass patches a scratch copy of the pinned SQLite amalgamation
and links it only into the benchmark test. It counts calls reaching SQLite's
common prepare entry and reports wall-clock time in prepare, step and
VFS sync. Step is inclusive, so the phase times can overlap. The profile
includes implicit prepares from transaction helpers, PRAGMAs and batch
execution that reach that entry. Use stock latency for comparisons and
the instrumented pass for attribution.

In the first loaded run, prepares took a small share of Activity writes,
VM audit writes and application startup. VM store reopen spent about 40%
of its instrumented median in prepare and uses a fresh SQLite connection
per sample, so per-connection caching cannot carry statements across reopens.
For some reads prepare was a large share of a sub-millisecond operation.
Small Activity lists spent about 0.35 ms of a 0.54 ms instrumented median
in prepare. These figures are provisional and illustrate where a quiet
rerun can help separate SQLite costs from scheduler noise.
