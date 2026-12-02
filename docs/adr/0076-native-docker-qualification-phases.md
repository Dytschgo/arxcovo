# 0076 Native Docker qualification phases

Status: proposed (2026-11-27). Extends [ADR 0075](0075-authenticate-docker-receiver-capture.md).

## Decision

The owner-local Windows x64 qualifier can run the public receiver fixture,
restricted Compose installer, detached verification and installed HTTPS
endpoint. The signed receiver request carries the attributed fixture port
for the LAN inbound case. Each boot uses a disposable pair entered under
the run's charge journal. The installer uses the held stock helper to create a blank disk.
Detached and endpoint boots each copy the installer output while the source
pair is held without write sharing. The patched bundle uses the same paired
firmware bytes as the stock installer.

New charge journals start with `ARXDOCKER2`. The run, evidence binding,
allocation and ordered phase intents retain their original layout. Once the
workspace release proof is checked, the collector appends and syncs a
provisional record binding that prefix to the workspace identity and the
custody proof flags. It then samples cancellation and both clocks. Both
clocks must agree and be strictly inside the trial and release deadlines.
Only a timely sample permits a synced witness to the provisional record.
The witness includes the sample, clock anchors and cutoffs. Both terminal
records have fixed lengths and SHA-256 digests.

Replay retains the charge if the witness is missing, torn or invalid. A
complete, valid witness proves release even if the collector crashed after
the sync. If the writer reported an I/O error, the live collector retains
the charge and withholds the seal. Replay can still prove release if the
same I/O left a complete, valid witness on disk. The new reader preserves
the terminal `released` marker semantics of `ARXDOCKER1` journals. After
downgrade, the prior binary refuses to claim a workspace containing an
`ARXDOCKER2` journal because the workspace is nonempty.

The collector's finishing sample decides trial freshness for cleanup and
seal eligibility. Equality closes the cutoff on either clock. The sink
rechecks independent publication constraints such as live input custody,
boot identity and RAM waiver validity. A refusal leaves the trial timing
and charge state intact and adds `publication_refused` to the incomplete
summary.

The drain checks the trial deadline against the original issue sample.
Its separate release budget is measured from the start of the drain.
Before committing the marker, the sink reopens, pins, and compares each
stored row with the verified bundle. Failed readback lists the affected
rows under `unwritten` in the incomplete summary and returns an output
failure.

The Docker dossier binds the selected same-boot M4 TEST seal in its measured
dependencies. Inherited stages cite that seal explicitly. Their original
measurements and timestamps stay in the TEST dossier. The verifier checks
the same seal in each inherited row against the profile supplied at
selection. The Docker phases supply their own checked process, QMP, serial,
network and release observations. Earlier Docker dossiers without the M4
seal binding require a fresh qualification.

The fixture's route watch must stay current through paused checks, receiver
arming and QMP dispatch. During the intentional drift trial, the patched
backend and enrolled independent observer test the change. The qualifier
continues to check reserves and child custody. Only a validated signed
capture, a retired watch and settled fixture allow a replacement watch.
The replacement must see the original enrolled topology and stays armed
through the remaining phases and marker publication.

The static runtime stays behind its admission fence until native lifecycle,
private routing and opt-in publication can use the verified boot. The
qualifier's temporary workspace grants no authority over static VM media
or backups.

## Verification

The collector tests exercise the sealed reader, paired copies, Windows
loopback TLS, receiver signatures and refusal paths using fixtures. Native
VM boot, Docker, public-only networking, Windows custody, persistence and
live Cloudflare publishing are **unverified on real hardware**.
