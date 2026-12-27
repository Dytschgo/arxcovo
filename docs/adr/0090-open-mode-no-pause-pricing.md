# ADR 0090 — Price a no-pause backend for owner static VMs in open mode

**Status** — Proposed – pricing only, pending owner decision

**Date** — 2026-12-02

## Commissioning baseline

Commission under C-A, as the owner approved on 2026-12-02. Collect about
one week of read-only measurements. C-B is deferred. This proposal estimates
follow-up work and leaves that commissioning decision in force.
[ADR 0087](0087-open-egress-for-owner-static-vms.md), [amendment 2 (#493)](https://github.com/Dytschgo/arxcovo/pull/493)

Today, any Windows IPv4 route, unicast-address or interface notification
latches the QEMU/libslirp fault. The backend refuses traffic, closes
guest-initiated TCP and UDP flows on its next poll, including any enrolled
host-port flow, and requests a VM pause. The poll also checks uplink health
and faults on a poll error. A checked process restart supplies a new
backend. The separate arxd C-A watch retires the held selection, so a restart
also needs fresh qualification. A host reboot ends both the QEMU process and
the boot-bound selection. C-B would preserve the selection across narrowly
eligible tailnet peer route changes on the same Windows boot. Recovery under
C-B would still require a checked stop or custody recovery and a fresh start.
[Backend contract](../../tools/qemu/README.md), [amendment 2, section C](https://github.com/Dytschgo/arxcovo/blob/dd1c0f9ae40e95f9c9351ebc6daea09fd659e9cc/docs/adr/0087-open-egress-for-owner-static-vms.md#c-production-retirement-for-an-open-minimal-selection)

## Security boundary

- **What open permits today.** An owner static Compose VM can initiate
  public IPv4 TCP and UDP and reach site destinations on the enrolled uplink,
  including private LANs, CGNAT addresses and the router. An on-uplink
  management service needs an explicit deny if the owner wants it isolated.
  The approved open-minimal profile narrows the live evidence matrix.
- **What still applies in every variant.** Keep the packet and protocol
  fences, explicit inventory, host-address and hairpin denies, broadcast
  and synthetic-subnet denies, and inbound listener restrictions. Keep the
  one optional TCP loopback registry exception behind held listener
  ownership. Ordinary sockets still use the enrolled source and
  `IP_UNICAST_IF`. The unconstrained peer route must resolve to the enrolled
  interface index and LUID. Keep those checks at the existing connect,
  asynchronous TCP probe/write and UDP send points, and refuse unknown routes.
- **What the current fault and pause protect.** The latch cuts off new
  outbound work as soon as a notification is observed. Closure removes old
  sockets regardless of their next send. Pausing also stops guest execution
  while the route and assumed host-address inventory may have changed.
  A per-flow check alone cannot prove that an established flow stops, or
  that the effective route stayed the same between Windows lookup and socket
  I/O. A pause also cannot recall packets already queued before the fault.
- **What can change behind a stable interface.** A route can lead to another
  network or receiver through the same uplink. Removing an off-uplink tailnet
  peer route can send a previously refused CGNAT destination to a site or ISP
  endpoint via the uplink. The enrolled inventory, gateway and router evidence
  still matter. Windows readback cannot see routing beyond the PC. The price
  below assumes those off-host assumptions hold. A requirement for continuous
  packet-level proof across the lookup/I/O race would need a separate price.
- **Evidence that a pause used to supply.** The open-minimal drift trace
  requires a paused guest, a latched and quiesced backend and one correlated
  refusal per held retry. A running guest removes that checkpoint condition.
  Any replacement must prove closure and refusal at the actual gate. Guest
  errors, quiet captures and a synthetic route query cannot substitute for
  the signed attempt and receiver evidence.
  [ADR 0087, amendment 2](https://github.com/Dytschgo/arxcovo/pull/493),
  [backend observation (#523)](https://github.com/Dytschgo/arxcovo/pull/523)

## Variants

All three would bind the backend behaviour explicitly to the owner static
Compose VM's held runtime selection, starting with open-minimal evidence for
`open`. Admission would verify that behaviour together with the reviewed
executable, held policy and mode, inventory and topology pins, original boot
and validity window, active topology watch, and existing origin and
registry custody. Refuse missing, mismatched or stale evidence. The same
reviewed executable would serve the candidate's fixture and runtime paths.
Keep fixture instrumentation private and fixture-only. Existing strict
selections continue to use their own qualified pins. Stock TEST, restricted
Web networking and the v1 public-only pin retain their existing contract.

### A. Keep the guest running and fence egress

On a notification, immediately fence guest outbound operations and invalidate
the current route generation. Close all existing guest-initiated TCP and UDP
flows, including the optional registry flow. While egress is fenced, the VM
continues running. Reopen only fresh sockets after a complete, current
same-boot sample proves that the route changes meet the approved eligibility
rule and preserve the enrolled gateway, source, adapter, host-address deny
coverage and protected paths. Refuse the affected off-uplink peers at each
applicable socket operation. A notification racing the sample wins.

For pricing, limit in-process recovery to route-only changes with a complete
event record and verifiable dependencies. Allow unrelated route churn and
per-peer changes that preserve the protected routes. If an affected peer
moves off-uplink, deny it. A changed on-uplink next hop for a retained path
requires fresh qualification. An address or interface change,
uplink loss, link flap affecting the enrollment, unknown event, failed sample
or monitor loss turns the temporary fence into a latched network fault.
Retire the selection and keep egress closed pending checked stop and fresh
qualification. A reboot always requires a fresh qualifying boot. arxd must
distinguish a network-fenced running guest from a healthy one. The workload
can keep running locally while outbound requests fail.

Keeping the guest live removes the execution freeze during hard drift.
Unknown paths fail closed after detection, and old sockets close before the
new generation can send. Between a kernel change and notification, or
between lookup and I/O, the backend still relies on Windows socket binding.
The proposal gives no atomic guarantee over packets already queued by the
host. This is the broadest no-pause option and the largest evidence change.

### B. Skip the pause for eligible tailnet peer changes only

Use the C-B per-event and full-sample rule in both the backend and arxd.
Accept only complete on-link peer `/32` adds or deletes on the seal-pinned
Tailscale interface, with both index and LUID matched. Apply all of #493's
protected target and dependency exclusions. A modification, an ambiguous
event or any address, interface or tracked-link change takes the strict
fault, flow closure, pause and retirement path. Keep the deliberate G3
off-uplink route lease on that strict path.

Fence outbound sends while classifying an eligible update. Close affected
or indeterminate TCP and UDP flows before reopening the gate. An unaffected
flow may survive only if its socket and peer route can be validated under
the new generation. If the evidence is insufficient, take the strict path.
The narrow exception preserves the selection on the same boot. A newly
off-uplink peer is refused. If a deletion changes the best route to the
uplink, open mode can reach a different endpoint at that address. Verify
that the enrolled uplink has no alternate path back to the protected VPN.
The owner would have to accept the fallback or explicitly deny the affected
addresses. Reconnects, default-route changes, readdressing, link flaps and
reboots can still interrupt the VM and require requalification.

### C. Pause and resume after checked revalidation

Keep the immediate latch, all-flow closure and VM pause. Add production
monitoring of the held QEMU child and an automatic resume path limited to
events that the production selection watch has independently proven
eligible on the same boot. Price the same eligibility envelope as B.
Recheck the runtime pins, inventory, route, backend quiescence, pause cause
and generation before clearing the network fault and sending one checked
resume for that generation. Fence sends until the resume transition is
verified. A new event, cancellation, expiry, uncertain custody, owner or
unrelated pause, or failed handshake keeps the VM fenced and takes the
existing recovery path. A retired C-A selection cannot authorize resume.
The fixture keeps its separate shutdown-only continuation.

This retains the execution freeze and has the lowest continuous-egress
exposure of the three. It still interrupts the guest and breaks established
outbound connections. The new risk is a stale or wrong-run resume, or
reopening the gate against a topology that changed during revalidation.
It buys back the owner restart step for eligible events.

## Qualification and cost

Keep the existing positive controls, signed rows, independent receiver
counts, route-lease restoration, custody settlement and restricted TEST
comparison. Preserve the exact pause-bearing evidence for strict selections.
Bind new runtime behaviour to its own executable and evidence contract.
Refuse a strict dossier presented for a candidate, even if the policy
bytes match. Requalify open-minimal on the new pin and full open and v2
public-only before using either with that pin. The v1 public-only E1a pin
can stay in service. The incremental owner time below assumes one port-free
candidate, ready receivers, and a valid compatible same-boot TEST dossier.
A changed TEST pin, boot or expired validity requires a fresh TEST run.
A port-bearing run has its own matching evidence.

- **A** would replace the pause predicate for the new behaviour with
  process-bound evidence of the changed route generation, socket closure,
  an active fail-closed gate, real tagged TCP/UDP refusals and a guest
  liveness witness. Require independent zero arrivals on the alternate
  path and working controls before and after. Include demonstrated
  recovery on eligible changes and persistent fencing on hard drift.
  Version the affected signed evidence contract and use a separate
  running-guest teardown path. Keep fixture deadlines and failure fencing.
- **B** would rerun the existing strict G3 drift row on the new executable
  and add a separate eligible-event rehearsal with a live guest, independent
  observation of TCP and UDP, refusal on the off-uplink path, and controls
  on an unaffected flow. Test both add and delete, including the allowed
  uplink fallback or the explicit deny if enrolled. Bind this evidence to
  the behaviour selected at admission.
- **C** would rerun the existing strict G3 drift row and add a separate
  production recovery rehearsal. Prove close → pause → validated resume,
  followed by fresh allowed traffic and continued off-uplink refusal.
  Check repeated drift, expired authorization, a foreign or manually paused
  child, and failed custody. Require zero unexpected resumes and no traffic
  while fenced.

Sizes are incremental lines including tests and excluding generated files.
Use one independent review per PR plus the rechecks estimated below.
Each backend change needs a security review, Windows verification and a
reviewed reproducible build and receipt. The estimates assume work lands
after the existing commissioning PRs.

| Variant | Builder PRs and acceptance focus | Reviews | Incremental owner time |
| --- | --- | --- | --- |
| A | 3 PRs. Backend generation, socket fence and rebuild (L, ~1,200–2,000 lines). Runtime admission, retirement and status (L, ~750–1,250). G3 contract, trace/import and rehearsal (L, ~1,000–1,650). | 3 initial + 2–3 rechecks | ~90–150 min for one candidate session. |
| B | 3 PRs. Backend classification, selective closure and rebuild (L, ~750–1,200). Shared eligibility and selection admission, including C-B watch work if still deferred (M, ~450–750). Candidate qualification and retained strict G3 regression (M, ~500–850). | 3 initial + 1–2 rechecks | ~45–80 min for the rerun and targeted live cases. |
| C | 3 PRs. Backend generation and recovery handshake plus rebuild (L, ~700–1,100). Held-child monitoring, selection watch and guarded resume (L, ~850–1,350). Strict G3 regression and recovery rehearsal (M, ~450–750). | 3 initial + 2–3 rechecks | ~60–105 min for the rerun and recovery cases. |

These are planning estimates for owner setup and live operator time. Owner
decision review and extra sessions are separate. Carry forward #493's
~135 owner minutes for C-A commissioning, including its seven UAC clicks,
and its contingency for capture and recovery. Before booking any follow-up,
confirm which profiles and port variants the owner will actually use and
whether the same-boot TEST evidence remains valid. The candidate live paths
are **unverified on real hardware**.

### Risk to the reviewed work

- **A has high overlap.** #523's post-pause gate and quiescence checks and
  #525's pause-dependent fixture finalization need candidate-specific paths.
  Reuse the trace transport, typed probe dispatch, schedule and custody
  machinery. Re-review the integration and any changed signed evidence
  semantics. Rewriting the commissioning branches now would put their
  existing reviews and rehearsals at risk.
- **B has low to medium overlap.** A new backend pin and patch interactions
  call for a focused #523 boundary review and a strict-path G3 regression.
  #525's strict shutdown sequence remains applicable. Isolate and qualify
  the extra eligible-event trial separately.
- **C has medium overlap.** Backend fault handling and held-child QMP work
  share seams with both drafts. Keep production resume authorization out
  of #523's trace release and #525's fixture shutdown permission. Review
  both boundaries and prove the fixture cannot reach production resume.
  [Backend observation (#523)](https://github.com/Dytschgo/arxcovo/pull/523),
  [fixture serial channel (#525)](https://github.com/Dytschgo/arxcovo/pull/525)

## What to measure under C-A

Group route, address, interface and tracked-link changes into episodes with
a monotonic timestamp and a boot boundary. Count episodes that would retire
under C-A, the original denied-destination rule and C-B. Also count which
running-VM episodes B would avoid pausing, which C could resume safely, and
which A would leave running with egress fenced. Classify peer add/delete,
reconnect or link flap, address change, default-route or gateway change,
unknown or missed observation, and reboot separately. Treat ambiguity as
ineligible. Keep raw rows and identities on the host. Export only aggregate
counts, durations and classification coverage.

Use available lifecycle and workload evidence to record VM exposure hours,
confirmed pauses, outage duration, checked stop/restart time and owner
minutes lost to requalification. Keep actual observations separate from
counterfactuals. Route notification counts alone cannot establish a pause
or a user-visible interruption. Record time to a corroborated stable
topology and any change to a protected dependency. Evidence gaps remain
unknown. A quiet week with little running-VM exposure leaves the decision
open. Collect passively during normal use without changing routes or
forcing failures.

## Recommendation and open questions

**Recommendation.** Finish C-A commissioning. Revisit B first if the week
shows at least two independent workload-impacting episodes, at least 80%
of affected episodes are strictly eligible, and the expected reduction in
outage or requalification meets the owner's budget. These are proposed
decision thresholds. If the owner cares chiefly about fewer qualifications
and can tolerate the pause plus restart, price the measured gain of #493's
C-B alone against B's extra build and live evidence. If brief pauses are
acceptable and recovery time dominates, consider C. Consider A only if the
workload must keep executing during hard drift and can operate safely with
outbound traffic fenced. Any unexplained route classification or missing
capture stays outside the exception until it can be proved.

- What outage and owner-time budgets justify a backend rebuild and a live
  requalification? How many VM-hours make the measurement representative?
- Is fallback from a removed tailnet peer route to an uplink endpoint
  acceptable, and which management or workload destinations need explicit
  denies?
- Which live profiles and port variants would the owner commission? Can an
  independent observer distinguish closure, guest liveness and route
  restoration with the available capture and clocks?
- For hard drift, can the workload tolerate local execution with egress
  fenced, and how should that state and its recovery cost be reported?

[Docker qualification](../docker-qualification.md),
[G3 staging run sheet](../g3-staging-run-sheet.md),
[isolated route lease (ADR 0089)](0089-g3-route-drift-lease.md).
