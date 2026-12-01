# Open-minimal native fixture

`request.json` is the exact request the arxd native mailbox wrote.
`manifest.json` is the v3 manifest that the native test serialized and
`ReceiverEnrollment::open_minimal_manifest` accepted. Both come from the
Windows test
`python_open_minimal_rehearsal_passes_the_native_verifier_and_receipt`
(`crates/arxd/src/vm/windows/qualification/sink/tests/observer_minimal_roundtrip.rs`,
which lands with the native qualifier PR #490 because it needs that PR's types).
`profile.json` is the fixture network profile written by
`rehearse_open_minimal.py init`. The signer is a throwaway test key whose
private half was deleted with the test's temporary directory.
`rehearse_open_minimal.py` replaces the signer with a fresh throwaway key and
recomputes the `arx-docker-fixture-v5` binding. `test_open_minimal.py` checks
that Python reproduces these bytes and the native binding.

To regenerate on Windows, run the native test once with the fixture
directory set. Use task scratch on D: as described in `docs/dev-scratch.md`:

```powershell
$env:ARX_OBSERVER_OPENSSL = 'C:\Program Files\Git\usr\bin\openssl.exe'
$env:ARX_WRITE_OPEN_MINIMAL_FIXTURE = (Resolve-Path tools/acceptance/fixtures/open-minimal).Path
cargo test -p arxd --lib -j 2 -- python_open_minimal_rehearsal_passes_the_native_verifier_and_receipt
```

All addresses come from documentation, test and public-resolver ranges. No
owner data is included.
