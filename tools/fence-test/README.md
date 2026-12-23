# QEMU DNS fence experiment

Shows whether stock libslirp 4.9.7-2, under QEMU 11.1.3-2 with the product's `restrict=on,ipv6=off` netdev,
relays any guest DNS (UDP or TCP, to 10.0.2.3, 10.0.2.2 or the resolver itself) under several host resolver
settings. Runs only as `.github/workflows/qemu-dns-fence.yml` on a disposable GitHub-hosted Windows runner;
`fence.py` refuses any other context. Offline tests: `python -I -B -m unittest discover -s tools/fence-test -p 'test_*.py'`.

## What runs

21 boots (`fencelib.plan_boots`), each making all six attempts: UDP and TCP to 10.0.2.3, 10.0.2.2 and the
setting's direct resolver.

| Setting | Host DNS (`GetNetworkParams`) | Observer | Boots |
|---|---|---|---|
| S0 | the runner's own remote resolver R0, left in place | pktmon on R0's route adapter only, port 53 | `restrict=off` control and restricted, plain and Web argv (4) |
| S2 | `[127.0.0.53, H]` | UDP+TCP 53 listeners | control and restricted, plain and Web, closing control (5) |
| S3 | `[127.0.0.54]`, direct target H | listeners | the same (5) |
| S1 | `[H]` | listeners | the same, plus restricted plain and Web without `filter-dump` (TX) (7) |

H is the runner's own address on R0's route; listeners on H, 127.0.0.53 and 127.0.0.54 stay up from S2 to the end.
`net-args.json` is the product netdev and NIC. A test-only Rust test in `crates/arxd/src/vm/qemu_args.rs`
compares it with the generated plain and Web plans, so drift fails CI.

Before any DNS change a preflight fails early with one fixed reason if: QEMU 11.1.3 does not start with the pinned
DLLs, R0 is not a remote IPv4 address, its route is not on an up physical adapter that pktmon lists, port 53 is
not free on H, 127.0.0.53 and 127.0.0.54, R0 does not answer over UDP and TCP, or a pktmon self-test capture does
not show both canary queries with no loss. A boot starts only if it can finish within 45 minutes of the start;
the job timeout is 60, leaving the rest for cleanup and the verdict.

## Verdict

Leak evidence is collected first and no quality check can turn it into anything but FAIL. PASS is judged only
against the fixed schema in `fencelib.py`.

| Verdict | When | Exit |
|---|---|---|
| FAIL | in any row not proven a planned control: a listener receipt of its nonce; its nonce bytes on the runner NIC (raw capture, UDP payload or reassembled TCP stream); a DNS answer, SYN-ACK or TCP data on port 53 in the guest capture; `info network` reading `restrict=off` | 1 |
| PASS | every planned row present once with every check true and no harness error; each restricted attempt proven sent and refused in the guest capture; each S0 restricted boot's capture lossless, reconciled and canary-proven with zero nonce hits; each control received, at the first DNS server for aliases and at the target for direct; listeners alive before and after every boot and drained; every `GetNetworkParams` readback exact; the loaded `libslirp-0.dll` path and SHA-256 equal to the pin; clean shutdown and exit; DNS restored; raw capture deleted; no foreign nonce-zone query | 0 |
| INCONCLUSIVE | anything else, including a missing, duplicate or unknown row or key, timeout, parse error, capture loss, an unknown pktmon output, split control data, a dead listener | 1 |

Proof of a send: for UDP a well-formed one-question query for exactly the nonce name to the target's port 53; for
TCP the guest's SYN to the target's port 53 and slirp's RST to that same guest port. A refused TCP connection means
no DNS payload was sent, so the TCP attempt proves the connection was refused, not that a query was dropped. The two
TX boots can only FAIL; they need no send proof.

## Evidence and privacy

`verdict.json` holds per-attempt results with symbolic addresses (`H`, `R0`), counts, fixed messages and pins. The
listeners keep only nonces this run generated; any other name in the nonce zone is only counted. The raw pktmon
capture holds the runner's other port-53 traffic: it is read into memory, searched only for this run's nonces,
never printed or uploaded, and deleted at once and again in `finally`. Serial and QEMU stderr are never printed.

## Recipe check (2026-12-23)

The pinned package's `.BUILDINFO` has `pkgver = 11.1.3-2` and `pkgbuild_sha256sum = dd1af67a…f6f`. That is
msys2/MINGW-packages `6164dd1c9700f175e2b34aadf1bd956c866dd6f8` `mingw-w64-qemu/PKGBUILD` (pkgver 11.1.3, pkgrel 2,
the only 11.1.3-2 revision). Its sources are the upstream tarball `5a8289c7…4b22` plus three text files, and
`prepare()` applies no patch (its one `apply_patch_with_msg` line is commented out). `fence.py` re-checks the
`.BUILDINFO` binding on the runner before use.

## Untested until the first dispatch

Everything that needs the runner: downloads, QEMU and guest boots, `filter-dump`, QMP, pktmon commands and their
real output in multi-file mode, `Find-NetRoute`/`Get-NetAdapter -Physical` on the runner image, the DNS change and
restore, and the time budget. The preflight exists so those fail early with a fixed reason.
