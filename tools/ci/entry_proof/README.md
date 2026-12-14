# Proof 3 entry lifecycle harness

ADR 0101 Proof 3, PR 3. One disposable x86-64 TCG guest on the pinned
`systemd=259.5-0ubuntu3` root starts the **unmodified**
`packaging/linux/arxd.service` and its standard-rights drop-in through PID 1.
It records every lifecycle case from outside the service. The host then decides
each case from those records. Python 3 stdlib only; no installed host paths.

**Scope.** Installed Linux host paths, LH-07 and LH-08 remain **unverified on
real hardware**. This harness activates no live privilege. D2-1 stays at
`0xc1` and TEST stays closed. A PR runs only the offline tests and the
read-only dispatch check, never QEMU.

## Reused frozen pins

`pinned.py` imports `tools/ci/paired_nss` by reference and never modifies it:

- `base_stage.lock` (the systemd 259.5 package set), `_format` and the account overlay;
- `kernel_stage` (the signed kernel and the frozen initramfs);
- `qemu_runtime.lock`;
- `boots.BUDGET_NS` (780 s), `REAP_NS`, `ACCEL = "tcg,thread=single"`, `_Transport`, `_host` and `_verify`;
- `stage._seal`, `_stock` and `_admit_host`, `role_build` (toolchain and static musl recipe) and `live_dispatch`.

## Flow (`live.py`)

1. **Admission.** The budget clock starts before the pinned checkout. Then:
   - the host must be non-root, with zero capabilities and no loader overrides;
   - `dispatch.context()` requires repo `Dytschgo/arxcovo`, public and not a fork, actor and triggering actor `Dytschgo`, `refs/heads/main`, `run_attempt == 1`, and `expected_sha == GITHUB_SHA == GITHUB_WORKFLOW_SHA`;
   - `dispatch.confirm()` requires this run to be the only dispatch of `linux-entry-proof-live.yml` for that SHA, and main to still point at it.
2. **Build and audit** (`binaries.py`).
   - One locked, offline release `x86_64-unknown-linux-musl` build produces `arxd` and `arxcovo-b1`. It uses the pinned static SQLite/musl recipe, and the bound-SQLite inventory check runs on its messages.
   - `readelf` confirms a static PIE.
   - Before sealing, `tools/ci/entry_verify/verify_entry.py` runs with GNU objdump on those exact bytes:
     - `arxd` with `arx_gated_service_run=arx_role_gate_service_run:1`, `arx_gated_stop_cleanup=arx_role_gate_stop_cleanup:2` and `arx_gated_b1_actor=arx_role_gate_b1_actor:4`;
     - `arxcovo-b1` with `arx_b1_role3_entry=arx_role_gate_b1_main:3`.
   - The same `rustc` compiles the std-only driver `driver/entry_driver.rs`.
3. **Root** (`rootfs.py`). Each image is sealed as a read-only memfd, then read back through stock `debugfs`. The root holds:
   - the frozen package set and the account overlay;
   - `etc/systemd/system/arxd.service` and `arxd.service.d/50-arxcovo-standard-rights.conf`, byte for byte, pinned by size and SHA-256 (a unit revision refuses staging);
   - `/usr/local/libexec/arxcovo/{arxd,arxcovo-b1}` (mode 0555);
   - an ordinary standard-rights `/etc/arxcovo/arxd.json` (0600 in a 0700 directory);
   - the split `/usr/sbin`, so that `default_PATH()` gives the pinned `PATH`.

   Nothing enables `arxd.service`. `default.target` requires only the driver's socket and service.
4. **Boot** (`protocol.py`). The argv is the frozen proof 2 one: `-accel tcg,thread=single`, `-nic none`, no `-net` and no `-enable-kvm`, with `virtio-serial-pci` placed before `virtserialport` named `org.arxcovo.entry_proof`. The guest sees `/dev/vport0p1`. `arx-entry-proof.socket` (`ListenSpecial=`) hands that port to the driver service as fd 0. Both success and failure power the guest off.
5. **Exchange.** The guest sends `ARXENTRY1 READY`. The host sends 32 random bytes. The guest echoes them, then sends a u32be length, the summary JSON and `ARXENTRY1 DONE`. The host replies `ACK`. The host then requires a clean EOF and QEMU exit status 0.
6. **Evidence** (`evidence.py`). The summary must be ASCII JSON with no duplicate keys and the exact schema, and must echo the nonce. Every failure label is a fixed host string; no guest byte reaches it.

## Cases and outside evidence

The driver talks to PID 1's private bus (`/run/systemd/private`). Before each activation it calls `ResetFailedUnit`. For every snapshot it reads:

- `ActiveState`, `SubState`, `Result`, `MainPID`, `ControlPID`, `ExecMain*`;
- `InactiveExitTimestampMonotonic`, `InvocationID`, `RestartMode`, `NRestarts`;
- the `ExecStopPost` record (path, argv, pid, monotonic start and exit, code, status).

It also records the `/run/arxcovo/arxd.sock` endpoint, the activation directories and a fingerprint of the state files.

| Case | Driven by | Accepted when (beyond exit status) |
| --- | --- | --- |
| (i) cold start | first `StartUnit`, then `StopUnit` | first activation since boot; `READY=1` (`running`) from the exact main; endpoint published; store written; Role 2 ran the exact vector with `0<I<X<U`, `0<L<X<U`, exited 0 and retired the endpoint and activation directory |
| (ii) failed start, pre-READY | state directory withheld | never `running`; both roles exit 7 (`ExitCode::Layout`, after entry); no restart |
| (iii) clean stop | `StartUnit`, `StopUnit` | as (i) on a later activation, with a new invocation and a refreshed `I` |
| (iv) crash | `KillUnit main SIGKILL` | `auto-restart` with `signal`/`CLD_KILLED 9`; Role 2 freshness against the running `I`; endpoint retired |
| (v) automatic restart | `Restart=on-failure`, default `RestartMode=normal` | `I` refreshed past the crash and the post-stop; new invocation and main PID; `NRestarts` + 1; READY again |
| (vi) after `daemon-reload` | `Reload` before start and between READY and stop | READY and Role 2 accepted; `I` and the invocation are kept |

Environment vectors: `Manager.SetEnvironment` injects one of `LANG=C`, `LANGUAGE`, `LC_ALL`, `LC_CTYPE`, `TERM`, `COLORTERM`, `NO_COLOR`, an extra entry, `MAINPID` or `MAINPIDFDID`. One activation follows, then `UnsetEnvironment` restores the exact baseline. Both roles must refuse with status 3, and the outside record must show **no** post-entry effect: no READY, no endpoint, no activation directory, no store write and no restart. The same record shape passes in the lifecycle cases.

Direct vectors run under a `ptrace` syscall trace, which is the outside observer:

- Role 1 and Role 2 outside their unit context;
- argv near misses;
- Role 3 and Role 4, exact and with near misses;
- reserved test words mixed in;
- an ordinary dispatch.

A refusal must issue only the entry's raw syscalls (`crates/arx-entry/src/linux_raw.rs`), ending in `exit_group(3)`. An accept or an ordinary dispatch must show musl startup (`arch_prctl`, `set_tid_address`) after the entry. Exit status 3 alone never passes: `ExitCode::Config` is also 3.

Cases an unmodified `systemd 259.5` cannot produce are covered only by the `crates/arx-entry` offline vectors. The list is in the `evidence.py` docstring.

## Budget

Everything shares the 780 s `BUDGET_NS`, and the job timeout is 15 minutes. These are estimates, not measurements, because no live run has happened yet:

| Step | Estimate |
| --- | --- |
| Toolchain and header staging | about 1 min |
| One release build of both binaries and the driver | about 5–7 min (the dominant risk) |
| Package download, root and account images, sealing and readback | about 1 min |
| QEMU staging | under 30 s |
| One TCG boot | about 2–3 min |

The boot runs five lifecycle activations, ten environment activations (each refused before READY) and twenty traced exec vectors. Any step that crosses the shared cutoff fails closed with `deadline`.

## Offline tests

Run `python -I -B -m unittest discover -s tools/ci/entry_proof -p 'test_*.py' -v`. They run on Linux, macOS and Windows, in `ci.yml` and in the workflow's PR `contract` job. They cover:

- the workflow admission contract;
- the dispatch guard and failure-label sanitization;
- QEMU argv;
- protocol framing and its negatives (tampered nonce, truncated data, oversized summary, missing DONE, trailing data);
- the evidence schema and every verdict, including missing observer evidence and an unexpected exit code;
- the `verify_entry` gate wiring for both binaries;
- the verbatim unit, root modes and debugfs readback;
- the agreement between the driver source and the host constants.
