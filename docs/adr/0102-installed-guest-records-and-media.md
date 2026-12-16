# 0102 Installed Linux TEST guest records and media

Proposed for Step 5 B02, 2026-12-16. Extends ADR 0100. The observer integration
and the hardware path remain **unverified on real hardware**.

## Authority and lifetime

At P3 the existing accepted peer witness, P1 writer and exact store bind a
service ledger. The enrolled principal and owner IDs have to agree. The
service selects the VM and boot from its original call and resolves the
scoped VM, Start outbox and boot intent, current unreleased run, prepared
clone, charge and sealed golden in private state. The installed claim is the
allocation scope. Its preparation operation is a separate key. Legacy
allocation identities are valid only outside installed VM associations.

The service holds generation and release authorization across record
collection, storage work and the bounded descriptor write. A weak reference
to the published runtime keeps a provisional or retired session closed.
Start and Stop also require the original registered grant for that boot,
kind and activation. Inside release authorization, nested store access
uses a nonblocking connection attempt to avoid reversing lock order.

## External observations

The stage, database and writer cannot attest owner activity, current cgroup
accounting or completed network probes on their own. This draft proposes a
service-owned observation record in the stage-pinned state directory. A
trusted observer must publish a complete, single-link, mode 0400 regular
file named `linux-test-guest.v1` by atomic replacement. The reader accepts
at most 4096 bytes using the existing guest record codec. In order it reads
version 1, stage digest, accepted scope identity, writer grant, replay query,
boot epoch, monotonic capture time, hierarchy, peak, validity, endpoints,
activity source, seed verity measurement, host and storage samples, optional
idle evidence and optional network receipt. The maximum capture age is five
seconds. Per-evidence checks still apply. The actor cannot select a path or
replace any of these values in a request.

**Open dependency.** This repository has no installed writer for this
proposed record. An absent or stale record closes binding and dependent
media. A missing idle observation or network receipt closes that individual
check. The seed must have a matching fs-verity measurement. The current
preparation copy alone does not establish that measurement. The integration
test supplies external observations and measurements only in its fixture.
No shipping, child, networking or KVM qualification follows from the tests.

## Storage

Restart admission reopens the released pair under the prior boot proof.
Once the new boot has a durable reservation, helper operation 14 transfers
the writable pair and read-only seed from that same prepared slot. The
supervisor checks the reservation and slot before and after transfer.
The helper closes its copies before its completion receipt. No database
transaction spans helper IPC.

Both guest media and disposal use a synchronous rendezvous with the worker.
A caller that times out before acceptance cannot leave a runnable request.
After acceptance, authorization stays held through completion. Disposal
uses the existing expiry owner, closure and settlement checks. The outer
reply can only confirm the durable receipt. Lost or disputed custody retains
the charge.
