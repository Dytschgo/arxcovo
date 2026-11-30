# ADR 0089: Use a route lease for isolated G3 drift

Status: Proposed.

## Decision

Create the dedicated IPv4 host route in ActiveStore with a finite
Windows valid lifetime and route advertisement disabled. Allow Windows
to expire the route. Keep the existing baseline and drift-route
selection checks. The protected Apply marker records the reviewed plan,
kernel boot ID, creation tick, lease expiry and a digest of the returned
row scoped to the unique launch. Apply and recovery use the same
Administrators-owned route lock.

Route recovery checks for the original boot, the exact protected
creation marker and a current baseline with the prefix absent. A
recovery receipt consumes the Apply evidence. The publication marker
requires a successful observation and baseline readback with the full
reserved publication interval remaining on the qualifier's tick clock.
The request and exact timing bytes are separately pinned and cross-checked.

## Why

Windows route deletion matches the destination prefix, interface and next
hop. A separate read of the row cannot stop a replacement with the same
tuple from arriving before deletion. The lease also expires if the
launcher is interrupted before recording creation. [Windows delete API](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-deleteipforwardentry2),
[Windows route lifetime](https://learn.microsoft.com/en-us/powershell/module/nettcpip/new-netroute#-validlifetime).

## Consequence

An observed or aborted run can wait out the remainder of the lease.
The receiver must be dedicated for that entire period. A failed or
recovered run requires a fresh capture window. Provider readback,
Windows route expiry and actual elevated operation are **unverified on
real hardware**.
