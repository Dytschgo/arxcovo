# ADR 0085: Select the aggregate backing cap per qualification

Status: Accepted under the owner decision in ADR 0084.

## Decision

For a fresh G3 layout, set `aggregate_backing_cap_bytes` to `289910292480`
in the full TEST enrollment and in the runtime profile's `test_qualification`
object. Use that same runtime selection in the pinned Docker profile and the
foreground daemon configuration. The only accepted values are 214748364800
(200 GiB, also the default when omitted) and 289910292480 (270 GiB).

Preflight checks the allocation of the held fixed VHDXs for the trial, recipe,
and production volumes. The checked sum includes any extra aggregate reservation.
Each volume still has a 200 GiB virtual-size ceiling and its own extent and
free-space checks. The production ledger still uses its separately configured
`disk_ceiling_bytes`. The capacity probe checks the selected aggregate ceiling
and separately proves refusal of writes that cross the 50 GiB free floor on D:.

## Evidence compatibility

The 200 GiB selection uses the existing contract 4 encoding and release
projection. The 270 GiB selection emits contract 5, with the cap in each record
and seal binding and in the hashed dependency projection. A new reader accepts
contract 4 only for a 200 GiB selection. An old reader refuses contract 5.
TEST and Docker readback verify the binding against the independently selected
cap. Docker also pins the selected TEST seal. Readers refuse cap disagreements.
Changing the selected cap requires a fresh qualification under matching
enrollment and runtime configuration.

The fresh staging process accounts for co-resident frozen allocations and other
outer-volume writes separately. If measured allocations require more than the
approved G3 ceiling, record the measured need in a follow-up to ADR 0084.
The G3 VHDX and qualification paths are **unverified on real hardware**.
