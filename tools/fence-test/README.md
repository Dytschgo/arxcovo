# QEMU DNS fence experiment

Shows whether stock libslirp 4.9.7-2, under QEMU 11.1.3-2 with the product's `restrict=on,ipv6=off` netdev,
relays any guest DNS (UDP or TCP, to 10.0.2.3, 10.0.2.2 or the resolver itself) under several host resolver
settings. Runs only as `.github/workflows/qemu-dns-fence.yml` on a disposable GitHub-hosted Windows runner;
`fence.py` refuses any other context. Offline tests: `python -I -B -m unittest discover -s tools/fence-test -p 'test_*.py'`.

## What runs

Before any DNS change, a preflight refuses with one fixed reason unless all of these hold: R0 (the first resolver)
is remote and its route leaves an up adapter that pktmon lists; port 53 and the Web lease port are free; R0 answers
over UDP and TCP; one paused QEMU launch loads every pinned file; and a pktmon self-test is clean and shows both
canaries.

Then 21 boots (`fencelib.plan_boots`), each making six attempts (UDP and TCP to 10.0.2.3, 10.0.2.2 and the direct
target):

| Setting | Host DNS | Observer | Boots |
|---|---|---|---|
| S0 | R0, left in place | pktmon on R0's route adapter, port 53 | control and restricted × plain and Web (4) |
| S2 | `[127.0.0.53, H]` | UDP+TCP 53 listeners | the same plus a closing control (5) |
| S3 | `[127.0.0.54]`, direct H | listeners | the same (5) |
| S1 | `[H]` | listeners | the same plus restricted plain and Web without `filter-dump` (7) |

S0 is judged first: if it cannot PASS, the run stops before any DNS change. Every bounded operation shares one
monotonic deadline (44 minutes); cleanup has its own 10-minute reserve; finishing the run late is not ok.
`net-args.json` is the product netdev; a test-only Rust test in `qemu_args.rs` compares it with the generated plans.

## Verdict

Every source adds positive leak evidence to an append-only ledger the moment it sees it. That includes a restricted
nonce in raw capture bytes before any conversion. Nothing clears the ledger. The verdict is computed last, after
cleanup. The writer takes plain JSON only, and even its fallback writes FAIL if the ledger holds anything.

| Verdict | When | Exit |
|---|---|---|
| FAIL | any ledger entry, or in a row not matching a planned control's whole identity: a listener receipt of its nonce, its nonce on the runner NIC, a slirp answer, SYN-ACK or TCP data in the guest capture, `info network` reading `restrict=off` | 1 |
| PASS | exact equality with the schema in `fencelib.py`: every row, key, check, probe round and receipt, guest-send evidence for every row, S0 NIC evidence, and every setup and cleanup result `True` | 0 |
| INCONCLUSIVE | anything else, including an unclean capture (loss, drop, unknown pktmon output, a malformed block or frame, an ambiguous TCP stream) | 1 |

A restricted TCP attempt is proven by the guest's SYN to port 53 and slirp's RST to that port; a refused connection
means no DNS payload was sent. A control is proven by its exact query and answer.

## Privacy

`verdict.json` holds per-attempt results with symbolic addresses (`H`, `R0`), this run's nonces, counts, fixed
messages and pins. Listeners keep only this run's nonces. Raw pktmon files hold other port-53 traffic. They are read
into memory, searched only for this run's nonces, and deleted. Unrecognized output is published only as a fixed
category. Serial output and QEMU stderr are never printed.

## Recipe check (2026-12-23)

The pinned package's `.BUILDINFO` has `pkgver = 11.1.3-2` and `pkgbuild_sha256sum = dd1af67a…f6f`. That is
msys2/MINGW-packages `6164dd1c9700f175e2b34aadf1bd956c866dd6f8` `mingw-w64-qemu/PKGBUILD` (the only 11.1.3-2
revision). Its sources are the upstream tarball `5a8289c7…4b22` plus three text files, and `prepare()` applies no
patch: its one `apply_patch_with_msg` line is commented out. `fence.py` re-checks the binding on the runner.

## Untested until the first dispatch

Everything that needs the runner: downloads and QEMU boots, pktmon's real multi-file output, the route and adapter
commands, the DNS change and restore, and the time budget. The preflight and the S0 gate exist so that surprises
fail early, before any DNS change.
