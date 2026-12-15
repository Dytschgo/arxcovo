# Proof 3 entry lifecycle and shipping account agreement

ADR 0101 D2-3, Option P2-A uses two disposable x86-64 TCG boots of the
same sealed kernel, initrd and systemd 259.5 root. Only the userdb disk
changes. PID 1 starts the unmodified packaged services. The host decides
both verdicts from observations outside those services. No host service
is installed or elevated. TEST stays closed. The installed Linux paths,
LH-07 and LH-08 remain **unverified on real hardware**.

## Build and staging

`pinned.py` imports the Proof 2 toolchain, kernel, package, QEMU and account
pins by reference. `binaries.py` builds both triples in one private target.
After locked fetch and metadata, stage 1 builds musl `arxcovo-b1` and GNU
`arx-lookup` offline without release variables. Only stage 2 receives both
held hashes and the release flag to build musl `arxd`. Each build follows
a preflight without the musl compiler override. GNU metadata disables
workspace defaults so the daemon's full feature cannot leak into lookup's
dependency graph. Both the lookup graph and its Cargo messages must exclude
`rusqlite` and `libsqlite3-sys`. The musl daemon retains the full bound-SQLite
provenance audit.

Check all four role gates on private copies of the static PIEs. Check the
GNU loader and direct dependencies, then verify transitive libraries and
late NSS modules on sealed readback. The same compiler builds a guest
driver, a GNU NSS observer and a host probe linked to the stage 1 B1
library. Rehash the three distinct audited images and emit `release.sha256`
last, owned by root with mode 0644, in B1, lookup, daemon order. The probe
computes the Rust v3 launch closure from sealed readback digests. Its
result must equal the independent Python encoder over held B1 and daemon
bytes.

`rootfs.py` pins both service units, only the daemon standard-rights
drop-in, and the lookup sysusers file by size and digest. The account
overlay locks lookup at 982. The daemon owner is `fixture` (1061, primary
group 1072). Check the full tree and 256 MiB ext4 superblock by readback.
Check both account trees separately. The driver requires D-Bus and userdb.
Its ordering reference keeps the daemon unit loaded across activations.
The packaged daemon pulls in lookup through `Wants=` and `After=`. PID 1
creates the preserved runtime parent before the driver arms its watch.

## Account differential

`protocol.py` reverifies all five seals and the staged runtime before each
boot. The networkless guest echoes a fresh challenge, reports a bounded
summary and waits for ACK. The host requires EOF and clean QEMU exit.
`evidence.py` rejects duplicate fields, wrong types and unknown keys.

In each boot a separate process with UID and GID 981, no supplementary
groups, no effective capabilities and no new privileges performs default
NSS calls. Forward and reverse lookups must succeed. The primary group
changes from 1072 to 1073. Other membership and privilege checks must agree.
PID 1 must report lookup READY before daemon startup and the same healthy
lookup invocation, PID and timestamps at the end, with no restart.

Boot A runs the lifecycle below. At every READY, including the automatic
restart, the driver stops all daemon threads and confirms a stable census.
The unfiltered tracer needs CAP_SYS_ADMIN and CAP_SYS_PTRACE. The matching
kernel config must enable SECCOMP_FILTER and CHECKPOINT_RESTORE. Read the
filter length first, then require exactly one pinned 26-instruction program,
NNP, bounding set 0x1c1, effective ⊆ permitted ⊆ 0xc1, and empty inheritable
and ambient sets on each serving thread. Check PID 1's zero securebits and
rights in both boots. The production securebits refusal tests remain required.

Boot B starts the daemon once. Require a failed start job, a fresh main
exiting 3 without READY, unchanged active-enter timestamp, no restart,
and clean Role 2 exit 0. Verify the canonical done receipt against boot,
invocation and daemon digest, and reject a commit guard. In both boots
verify receipts separately from the application files. Only the empty
manager-owned runtime parent may remain. An inotify watch covers transient
publication from before StartUnit through cleanup.

A receipt alone cannot establish account disagreement. The guest traces
one lookup accept, the full request and EOF, the reply and write shutdown,
and the candidate daemon's matching read, EOF, session rechecks and close
within the check budget. A missed observation, timeout or incomplete
exchange fails the proof. No account payload is traced. Proof 2 alone
establishes binding transfer and comparison-point labels.

## Boot A cases and outside evidence

The driver talks to PID 1's private bus (`/run/systemd/private`). Before each activation it calls `ResetFailedUnit`. For every snapshot it reads:

- `ActiveState`, `SubState`, `Result`, `MainPID`, `ControlPID`, `ExecMain*`;
- `InactiveExitTimestampMonotonic`, `ActiveEnterTimestampMonotonic` (PID 1's own record of READY, independent of polling), `InvocationID`, `RestartMode`, `NRestarts`;
- the `ExecStopPost` record (path, argv, pid, monotonic start and exit, code, status).

It also records the `/run/arxcovo/arxd.sock` endpoint, the activation directories and a fingerprint of the state files. Only absence (`NotFound`) reads as "absent"; any other observation error fails the driver. An activation begins only on a new, non-empty `InvocationID` read after any reload. The final snapshot is read 300 ms after the terminal state, past PID 1's GC sweep.

Every snapshot must report `RestartMode=normal`. The `running`, `crash` and `final` snapshots of one activation must carry the same main record (invocation, `ExecMainPID`, `ExecMainStartTimestamp`, `I`, READY time and `NRestarts`), so a collected-and-reloaded blank unit or a stale record fails.

Across cases, in the driver's order (the five lifecycle activations, then each environment row that started one), every activation's `pre` must equal the previous activation's `final` field for field: the driver samples `pre` before `ResetFailedUnit`, any reload and `StartUnit`, and nothing between the two changes a property PID 1 reports for the unit. The 14 activations must also acquire 15 distinct invocation IDs (the crash and its automatic restart one each), so a case copied from another, or one ID reused anywhere, fails.

| Case | Driven by | Accepted when (beyond exit status) |
| --- | --- | --- |
| (i) cold start | first `StartUnit`, then `StopUnit` | first activation since boot; `READY=1` (`running`) from the exact main; endpoint published; store written; Role 2 ran the exact vector with `0<I<X<U`, `0<L<X<U`, exited 0 and retired the endpoint and activation directory |
| (ii) failed start, pre-READY | state directory withheld | never `running`; both roles exit 7 (`ExitCode::Layout`, after entry); no restart |
| (iii) clean stop | `StartUnit`, `StopUnit` | as (i) on a later activation, with a new invocation and a refreshed `I` |
| (iv) crash | `KillUnit main SIGKILL` | `auto-restart` with `signal`/`CLD_KILLED 9`; Role 2 freshness against the running `I`; endpoint retired |
| (v) automatic restart | `Restart=on-failure`, default `RestartMode=normal` | `I` refreshed past the crash and the post-stop; new invocation and main PID; `NRestarts` + 1; READY again |
| (vi) after `daemon-reload` | `Reload` before start and between READY and stop | READY and Role 2 accepted; `I` and the invocation are kept |

Environment vectors: `Manager.SetEnvironment` injects one of `LANG=C`, `LANGUAGE`, `LC_ALL`, `LC_CTYPE`, `TERM`, `COLORTERM`, `NO_COLOR`, an extra entry or `MAINPIDFDID`. The driver starts the unit only when the entry is in `Manager.Environment`. One activation follows, then `UnsetEnvironment` restores the exact baseline. Both roles must refuse with status 3, and the outside record must show **no** post-entry effect: no READY (polled or recorded by PID 1), no endpoint, no activation directory, no store write and no restart. The same record shape passes in the lifecycle cases.

`MAINPID` is different: `systemd 259.5` strips it inside `SetEnvironment` (`sanitize_environment`, `src/core/manager.c`), so the manager environment must stay exactly the baseline and the driver starts nothing. Its verdict is `filtered`. The entry's own `MAINPID` refusal stays covered by `crates/arx-entry/src/tests/environment.rs`. Of the ten entries, only `MAINPID` is in that filter list.

Direct vectors run under a `ptrace` syscall trace, which is the outside observer:

- Role 1 and Role 2 outside their unit context;
- argv near misses;
- Role 3 and Role 4, exact and with near misses;
- reserved test words mixed in;
- an ordinary dispatch.

A refusal must issue only the entry's raw syscalls (`crates/arx-entry/src/linux_raw.rs`), ending in `exit_group(3)`. An ordinary dispatch must show musl startup (`arch_prctl` or `set_tid_address`) after the entry; a body refusal must show both of those markers. Since D2-2 C2 the exact Role 3 and Role 4 vectors run their real bodies standalone, with no launch slot or registration socket, so each must exit exactly 7 (`BODY_REFUSED`) through `exit_group(7)`: never 0, 3, 126 or a panic, and with none of exec, fork or clone, socket traffic, `perf_event_open`, credential changes or filesystem changes in a syscall set the driver did not saturate (fewer than 256 distinct numbers). The ordinary dispatch (`arxd service bogus`) must exit with the usage status 2 through `exit_group(2)`. Exit status 3 alone never passes: `ExitCode::Config` is also 3.

Cases an unmodified `systemd 259.5` cannot produce are covered only by the `crates/arx-entry` offline vectors. The list is in the `evidence.py` docstring.

## Budgets and freeze checklist

Two same-repository PR sizing jobs start cold, each with 600 seconds from
before checkout through sealed readback. They run an unprivileged negative
control for filter inspection across exec and thread creation. They receive
no dispatch credential, stage no QEMU, issue no launchable inputs and
consume no live run. The live owner-only dispatch retains one 780 second
budget including checkout, preparation and both boots. Timing and image
fit require hosted measurements.

Before freeze, compare the logged build-input fingerprints across both
cold jobs and the frozen checkout. A changed input needs fresh sizing.
Measure Proof 2 separately on `test/linux-paired-account-boots`. Stop for
bound and image review above 256 MiB per role. Keep re-pinning separate.

Qualification requires exact-SHA Proof 1 evidence even when path filters
skip it, both live passes, privileged B1 PASS with zero skips and both
independent final reviews. Verify hosted execution of thread and re-exec
inheritance, both manager profiles, capability bounds, nonzero securebits
refusals, stale ABI, crossed generations, interruption and missing receipts
in both upgrade and rollback directions. Also require wrong-peer, replay,
expiry, timeout and membership-only drift negatives. No Sentinel rehearsal.

## Offline tests

Run `python -I -B -m unittest discover -s tools/ci/entry_proof -p 'test_*.py' -v`
and `node --test scripts/ci-workflow.test.mjs`. Synthetic transcripts exercise
the host verdicts. These tests provide no live qualification credit.
