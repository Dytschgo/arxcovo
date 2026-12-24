# QEMU DNS fence experiment

Shows whether stock libslirp 4.9.7-2, under QEMU 11.1.3-2 with the product's `restrict=on,ipv6=off` netdev,
relays any guest DNS (UDP or TCP, to 10.0.2.3, 10.0.2.2 or the resolver itself) under several host resolver
settings. Runs only as `.github/workflows/qemu-dns-fence.yml` on a disposable GitHub-hosted Windows runner;
`fence.py` refuses any other context. Offline tests: `python -I -B -m unittest discover -s tools/fence-test -p 'test_*.py'`.

## What runs

Before the first download, `fence.py` refuses, and names what is wrong, unless this is the first attempt of its own workflow
file, the temp folder exists, `pktmon`, `powershell.exe` and `zstd` are there, the process is elevated, no owner data folder
exists (one that cannot be read counts as there) and no earlier run left its work folder.

Setup tries each download up to four times, from its one pinned URL. A file that is gone, or whose bytes are not the
pinned ones, ends the run; there is no other source. Setup checks every download's SHA-256, the recipe binding, that the
pinned kernel's three modules depend on nothing outside themselves, and that virtio PCI is built in. Before any DNS
change, a preflight refuses with one fixed reason unless: R0 (the first resolver) is remote and its route leaves an up
adapter that pktmon lists; port 53 and the Web lease port are free; R0 answers over UDP and TCP; one paused launch of
the Web argv reports QEMU 11.1.3 in `prelaunch` with the pinned libslirp DLL (path and hash) loaded and exits cleanly
(it does not check other DLLs or boot the guest); and a pktmon self-test is clean and shows both canaries. Two UDP
checks are repeated when no answer comes: R0's, before the first capture, and each listener's forwarding check below,
after the last one. They get up to three tries, each missing answer is logged, and a wrong answer or an error is final.
After a retry of R0's check the harness waits 12 seconds, so that a late answer does not reach the first capture. No TCP
check and no judged lookup is repeated. Before the first DNS change, each listener must also forward an ordinary lookup,
over UDP and over TCP (a TCP client is forwarded over TCP), and get an untruncated answer with an address. Every pktmon
setup command must exit 0 with no stderr and readable output, and `pktmon filter list` must show only this run's filter.
The result of the first `pktmon filter remove` is not judged; the filter list proves the state instead.

Then 21 boots (`fencelib.plan_boots`), 126 planned attempts: six per boot, UDP and TCP to 10.0.2.3, 10.0.2.2 and
the direct target. The guest prints fixed markers once its applets, drivers and network are up; a missing one is a
fixed error.

| Setting | Host DNS | Observer | Boots |
|---|---|---|---|
| S0 | R0, left in place | pktmon on R0's route adapter, port 53 | control and restricted × plain and Web (4) |
| S2 | `[127.0.0.53, H]` | UDP+TCP 53 listeners | the same plus a closing control (5) |
| S3 | `[127.0.0.54]`; the direct target is H, the loopback resolver is reached through the aliases | listeners | the same (5) |
| S1 | `[H]` | listeners | the same plus restricted plain and Web without `filter-dump` (TX) (7) |

S0 is judged first: if it cannot PASS, the run stops before any DNS change. The run deadline is 44 minutes after
`fence.py` starts. It limits how long the harness waits for each download, its own socket exchanges, subprocesses,
QMP waits and pauses, and no QEMU launch starts after it. Forwarding a lookup to R0 has its own short timeouts, and
file retries, image building and parsing are not cut off, so a run can end slightly late; that makes it not ok.
Cleanup is then given 10 minutes from its own start, never past 55 minutes after `fence.py` started. Its file work is
best effort within that; the hard limit is the 60-minute job timeout. `net-args.json` is the product netdev; a
test-only Rust test in `qemu_args.rs` compares it with the generated plans.

## Verdict

Every source adds positive leak evidence to an append-only ledger the moment it sees it. That includes a restricted
nonce in raw capture bytes, searched before any conversion. Nothing clears the ledger. The verdict is computed last,
after cleanup, and only the writer sets it: a seen leak is FAIL whatever else fails. `verdict.json` is written to a
temporary file and replaced atomically, in at most five attempts; if it still cannot be written, the log shows the verdict
and the exit code is 1.

| Verdict | When | Exit |
|---|---|---|
| FAIL | any ledger entry, or in a row not matching a planned control's whole identity: a listener receipt of its nonce, its nonce on the runner NIC, a slirp answer, SYN-ACK or TCP data in the guest capture, `info network` reading `restrict=off` | 1 |
| PASS | exact equality with the schema in `fencelib.py`: every row, key, check, probe round and receipt; guest-send evidence for 114 of the 126 attempts (all but TX); S0 NIC evidence; every setup and cleanup result `True` | 0 |
| INCONCLUSIVE | anything else, including an unclean capture (loss, drop, unknown pktmon output or any stderr, a malformed block or frame, an ambiguous TCP stream) | 1 |

A PASS therefore means: 66 control attempts were relayed, 48 restricted attempts were proven sent and showed no
relay, and no listener saw a nonce from the 12 TX attempts. A restricted TCP attempt is proven sent by the guest's SYN to port 53 and slirp's RST to that port; a refused
connection means no DNS payload was sent. A control is proven by its exact query and answer. The two TX boots
(12 attempts) have no guest capture, so nothing proves their sends: their silence only supports the result, while a
TX receipt is decisive FAIL.

## Known limit (accepted by the owner, 2026-12-23)

The [final review](https://github.com/Dytschgo/arxcovo/pull/1116#pullrequestreview-6485387533) of `24a8263ba` **failed** on one point, and the owner accepted that point only. A leak can be
written as INCONCLUSIVE instead of FAIL when all of this happens in one run: a restricted capture holds a leak; the
file stays locked through every read at capture stop; and during cleanup the file is readable again but its folder is
locked, so it cannot be listed. `fence.py` does not keep the file's path, so it never tries to read it directly, and
later deletes it if the lock clears. The search then counts as incomplete, so this cannot produce PASS.

A capture that does not stop keeps its port 53 filter and its files; the next start and cleanup try again to stop it.
If it still cannot be stopped, the remaining S0 boots do not start QEMU, and the run ends before any DNS change. The raw
files count as deleted only when the capture has stopped, the file of every tried start was seen and the folder is gone.

INCONCLUSIVE therefore never means "no leak found". It never allows the relaxed host-DNS rule to ship, and it never
allows a rerun without a new owner decision.

## Privacy

`verdict.json` holds per-attempt results with symbolic addresses (`H`, `R0`), this run's nonces, counts, fixed
messages and pins. Listeners keep only this run's nonces. Raw pktmon files hold other port-53 traffic. Each pktmon
step is isolated; every raw file is read into memory with retries and searched only for this run's restricted nonces.
A file that cannot be read, or a folder that cannot be listed, stays until cleanup searches it again; one never
searched makes the run not ok. Cleanup then deletes all raw files. One that stays locked throughout cannot be deleted:
the run is then not ok, and the file is left to the disposal of the runner. Unrecognized output is published only as a fixed category. Serial output and QEMU stderr are
never printed.

## pktmon trial run

`.github/workflows/pktmon-probe.yml` runs `pktmon_probe.py` on the same kind of runner to answer one question: does this
harness read the real pktmon's output? It calls the harness's own `resolver_adapter()`, `Capture.start()`, `stop()` and
`abort()`, `lookup()` and parsers, with a recorder around `fence.pktmon`. Between start and stop it looks up `example.com`
at the runner's own resolver, once over UDP and once over TCP. When the harness refuses a step although pktmon exited 0,
the trial shows the harness a clean result for that step and goes on, so one run can show several surprises. It goes past a
refused filter list only if that list still proves exactly this run's filter on port 53, and past a refused start only
after a stop with exit 0.

It starts no QEMU, changes no DNS or network setting, gives no verdict on the DNS rule, and does not test the parts of
the experiment that are not pktmon. A clean trial shows that the output of one capture was read. It can still miss what
only the real run meets:

- five captures in a row (the self-test and four boots) instead of one
- `Capture.abort()`, which a clean trial never calls
- captures of a minute or so instead of seconds, with more of the runner's own port 53 traffic: drops, lost events,
  fragments or a second log file
- a TCP port 53 connection of another program that was open before a capture and then sends data: it has no SYN in the
  capture, so the run ends INCONCLUSIVE

The log and the job summary hold fixed strings, counts, exit codes and, only for a refused or unclean step, masked tool
text. `mask()` works by allowlist: pktmon's own message words, this run's constants and shapes such as `<mac>`,
`<ipv4>`, `<n>` and `<file.etl>` are printed, everything else becomes `<word>`, and a row with an address keeps no word at
all. Nothing is uploaded. Cleanup runs in `finally`. A capture counts as running, and a filter as present, from the moment
the command is tried; only a stop with exit 0, or a remove with exit 0 and a list without the filter, ends that. Raw files
count as deleted only if each tried start had its `.etl` file in the trial's folder and that folder is gone. Anything else
is `NOT CONFIRMED`, even when a start simply failed, and then the trial's folder stays, so that the `always()` step tries
again and assumes nothing. After a confirmed cleanup the folder is renamed to `arx-pktmon-probe.done`, so that step can tell
the three cases apart.

| Exit code | Meaning |
|---|---|
| 0 | every step was accepted and the cleanup was confirmed |
| 1 | a step was refused, or something is `NOT CONFIRMED` |
| 2 | nothing was started: a guard or a precondition refused, and the log names it |

`pktmon_probe.py guard` runs every guard and precondition of the trial and stops there. The offline tests start it, and
`fence.py`'s own guard and `main()`, as child processes with the real environment of the machine. On a hosted Windows
runner only the event, actor, ref, SHA, attempt, workflow file and marker are set for them; `ImageOS`, the user, the temp
folder, the tools and the elevation are the runner's own. CI does this on `windows-latest`, and
`.github/workflows/fence-guards.yml` on `windows-2022`, the image both workflows use.

## Filter list readback

`filter_readback.py` is a step of `.github/workflows/fence-guards.yml`, on a disposable `windows-2022` runner. It
lists the packet filters, adds this harness's port 53 filter, lists, removes it and lists again. It refuses anywhere but
in that job, and if the first list is not the known empty one it changes nothing. It has no capture, lookup, DNS change or
QEMU, and is neither a trial nor part of the experiment. The step fails if the real tool ever prints another text than
the two in the file, which are the fixtures for the trial's and the experiment's reading of that list.

## Runner facts

`runner_facts.py` is the last step of the same job. It is read only: it asks for every pinned file with a `HEAD` request, reads
the runner's resolver, route and adapter through the harness's own code, and compares what `GetNetworkParams` returns with the
interfaces that have DNS servers, showing letters instead of addresses. On 2026-12-24 all 90 files were served, and
`windows-2022` had one such interface, whose list was exactly what `GetNetworkParams` returned
([51605532637](https://github.com/Dytschgo/arxcovo/actions/runs/51605532637)). S1 to S3 rely on that: they set the servers of that
one interface and read the same list back. The step fails on any other shape, or if a pinned file is gone. MSYS2 removes old
packages in time, so run this job again shortly before the experiment.

## Half-close check

`half_close.py` is the last step of the same job. The guest's `nc` closes its sending side right after its query. The one real run
([51619518899](https://github.com/Dytschgo/arxcovo/actions/runs/51619518899)) had only one answer to six TCP queries in its two control
boots, and this is the suspected cause. The step asks the runner's own DNS server over TCP with plain sockets, 10 times each: A keeps the sending side
open, B closes it right after the query, C closes it 10 ms after. Each try asks for another public registry name, because a
repeated name would be answered from the server's cache. The suspicion is confirmed only if A gets at least 8 answers and B at most
2. The result is only printed and never fails the job.

**Confirmed on 2026-12-24** ([51621256708](https://github.com/Dytschgo/arxcovo/actions/runs/51621256708)): A got 10 answers, after 47 to 328 ms; B
none, each connection was closed at once; C 2, both within 16 ms. A second run
([51621587644](https://github.com/Dytschgo/arxcovo/actions/runs/51621587644)) got 10, 0 and 0. So this server answers a TCP query only if its
answer is ready before the client's FIN arrives. In the guest that gap was 6 to 8 ms in four local boots. The local boots of #1122 could
not show this: their listener answered in under 1 ms.

## Starting the trial

The trial is started by hand only, for the commit in its own repository variable `PKTMON_PROBE_REVIEWED_SHA`, and only as a
run's first attempt. Neither job's environment satisfies the other's guard. A second dispatch at the same commit is stopped
only by clearing that variable.

## Guest boot check

`.github/workflows/guest-boot-check.yml` runs `boot_check.py` on the same kind of runner. It answers one question: does the pinned
guest boot there, and fast enough for 21 boots in the real run's 44 minutes? It uses the harness's own `install()`, `guest_image()`,
`netdev()`, `qemu_argv()`, `Qmp` and `launch_checks()`, and boots once. No function of the harness was changed for it. It says nothing about
the DNS rule. It differs from a real boot in this:

- `-nic none` replaces the `-netdev` and `-device` pair of the restricted plain boot without a guest capture (TX). The guest finds
  no `eth0`, so its `network` marker must be missing; if it is there, the check is not as needed.
- The list of queries in the initrd is empty, so the guest starts no `nslookup` or `nc`. Its two fixed sleeps (14 s) stay.
- There is no `filter-dump`, because that needs a netdev. The other 19 boots have one.
- There are no listeners, no pktmon capture and no DNS lookups beside it, and its folder has another name.

The pinned `libslirp-0.dll` is still loaded, since QEMU links to it, and `launch_checks()` still checks it. With no netdev, no slirp
instance is created.

It prints the processor's name and count, the time for the downloads (with their hash checks), the unpacking, QEMU's start, each
marker, the power-off and the end of QEMU, and then how much time the real run has for each boot. That estimate takes the
measured install off the 44 minutes, and for each boot the 12 s wait after it. It also takes off three guesses, named as such in the
output: 30 s preflight, 40 s DNS changes, and 5 s of other steps for each boot. Serial output and stderr are only counted.

QEMU is ended on every path. The files are deleted only after no process from the check's own QEMU folder is left, and the
`always()` step tries again if that was not proven. Exit code 0: booted, enough time, cleaned up. 1: one of these is not so. 2: nothing
was started. It is started by hand only, as a run's first attempt, for the commit in `GUEST_BOOT_REVIEWED_SHA`. Its environment
satisfies no other job's guard here, and theirs do not satisfy its guard.

## What a PASS does not prove

It does not test the installed product's own exe or full DLL set, so the relaxed rule must stay tied to each
install's own test on the same hashes. It does not show which DLL the product process loads, other resolver settings,
memory-corruption bugs reached before the restrict check, Linux, macOS, or the public-egress (patched) route.

## Recipe check (2026-12-23)

The pinned package's `.BUILDINFO` has `pkgver = 11.1.3-2` and `pkgbuild_sha256sum = dd1af67a…f6f`. That is
msys2/MINGW-packages `6164dd1c9700f175e2b34aadf1bd956c866dd6f8` `mingw-w64-qemu/PKGBUILD` (the only 11.1.3-2
revision). Its sources are the upstream tarball `5a8289c7…4b22` plus three text files, and `prepare()` applies no
patch: its one `apply_patch_with_msg` line is commented out. `fence.py` re-checks the binding on the runner. The
pinned kernel deb (checked offline the same day) builds in virtio, virtio_ring and virtio_pci, and its modules declare
`failover` ← `net_failover` ← `virtio_net`.

## Untested until the first dispatch

The first dispatch ([51501863338](https://github.com/Dytschgo/arxcovo/actions/runs/51501863338)) stopped at the paused
QEMU launch because SDL3 was not pinned. SDL3 is now pinned and the guest creates `/dev/null`, which its shell needs to
send any query; in a local test the pinned QEMU booted and every captured restricted query left the guest.

The pktmon trial ([51607077135](https://github.com/Dytschgo/arxcovo/actions/runs/51607077135), 2026-12-24) passed: every pktmon
step of one capture exited 0 with nothing on stderr, also the first `filter remove` on a fresh runner, and the harness
read all of its real output. Two components have the adapter's MAC address. The capture held 17 frames, an odd number, so not
every packet came twice; the parsers accept repeated frames either way.

Still untested on the runner: a second and later capture, a capture that does not stop, QEMU and its guest, the listeners, the
DNS change and restore, and the time budget. The preflight and the S0 gate exist so that surprises fail early, before
any DNS change.
