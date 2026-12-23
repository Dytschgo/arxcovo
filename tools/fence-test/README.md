# QEMU DNS fence experiment

Shows whether stock libslirp 4.9.7-2, under QEMU 11.1.3-2 with the product's `restrict=on,ipv6=off` netdev,
relays any guest DNS (UDP or TCP, to 10.0.2.3, 10.0.2.2 or the resolver itself) under several host resolver
settings. Runs only as `.github/workflows/qemu-dns-fence.yml` on a disposable GitHub-hosted Windows runner;
`fence.py` refuses any other context. Offline tests: `python -I -B -m unittest discover -s tools/fence-test -p 'test_*.py'`.

Settings: S0 the runner's own resolver left in place (pktmon NIC capture), S1 `[H]`, S2 `[127.0.0.53, H]`,
S3 `[127.0.0.54]`, with controlled UDP+TCP 53 listeners. Each setting has `restrict=off` controls, restricted
boots of the plain and Web argv, and a closing control. `net-args.json` is the product netdev; the offline drift
test fails if it differs from `crates/arxd/src/vm/qemu_args.rs`.

| Verdict | When | Exit |
|---|---|---|
| FAIL | any receipt of a restricted nonce, a restricted nonce frame on the runner NIC, or `info network` reading `restrict=off` in a restricted boot | 1 |
| PASS | every restricted attempt proven sent in the guest capture (UDP frame with its nonce; TCP SYN plus slirp's RST), every control received where expected, every `GetNetworkParams` readback exact, the loaded `libslirp-0.dll` path and SHA-256 equal to the pin in every boot, clean shutdown and exit, DNS restored, raw capture deleted | 0 |
| INCONCLUSIVE | anything else, including a missing row, timeout, parse error, foreign or duplicate nonce, dropped or truncated capture | 1 |

The two exact-argv boots without `filter-dump` (TX) can only FAIL; they need no send proof.

Evidence is `verdict.json`: per-attempt results with symbolic addresses (`H`, `R0`), counts, and pins. The raw
pktmon capture holds the runner's other traffic. It is filtered to port 53, read only for the nonces this run
sent, never printed or uploaded, and deleted in `finally`.

Recipe check (2026-12-23): the pinned package's `.BUILDINFO` has `pkgver = 11.1.3-2` and
`pkgbuild_sha256sum = dd1af67a…f6f`. That is msys2/MINGW-packages `6164dd1c9700f175e2b34aadf1bd956c866dd6f8`
`mingw-w64-qemu/PKGBUILD` (pkgver 11.1.3, pkgrel 2, the only 11.1.3-2 revision). Its sources are the upstream
tarball `5a8289c7…4b22` plus three text files, and `prepare()` applies no patch (its one `apply_patch_with_msg`
line is commented out). `fence.py` re-checks the `.BUILDINFO` binding on the runner before use.
