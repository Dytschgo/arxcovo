# ADR 0084: Owner decisions on ratchet gates G2 and G3

Status: Accepted (owner decision, 2026-11-29, relayed through babysitter oversight).

## Context

[ADR 0082](0082-ratchet-go.md) started the ratchet. Its Phase 0 gates G2 (installed service on this PC) and G3 (the owner's main static VM) hit three blockers that only the owner could decide:

- **The installed Windows service cannot be G2 as written.** The SCM service accepts only local SAM accounts (`S-1-5-21-…`), so it refuses this PC's Entra ID login (`crates/arxd/src/service/native_windows.rs` around line 149). Its `ServiceApplication::serve` also sets `dashboard: None` (`crates/arxd/src/service/application.rs` around line 339). The dashboard and `current_user` execution exist only in the foreground `arxd --config` daemon.
- **G3 needs more disk than the 200 GiB aggregate cap.** A fresh G3 qualification layout needs fixed 1, 134 and 134 GiB volumes. Docker qualification alone needs 133 GiB on the recipe volume.
- **The first service on the main VM was unspecified.**

## Decision

1. **G2, option A (interim).** A per-user logon Scheduled Task that runs the foreground `arxd --config` dashboard counts as the installed service for G2. **The 48-hour soak is waived.** A healthy start plus a smoke check closes interim G2: the task runs as the owner, non-elevated, and the dashboard answers on loopback. The install must still meet the custody and attribution requirements from the Phase 0 reviews: a protected install tree, no name collisions, and the exact task and process identity.
2. **G2, option B (build).** The owner also wants a real Windows service built. It serves the loopback dashboard and keeps owner execution in a separate, verified, non-elevated worker under the owner's login. This is main coding under the normal routing and independent review. Testing it while the owner is logged on is sufficient. Every logged-off path is labelled **unverified on real hardware**. This changes the service boundary in [ADR 0009](0009-service-lifecycle-and-dedicated-execution.md) and [ADR 0029](0029-owner-selectable-windows-execution-account.md). The owner's approval here covers that change. The detailed design lands with its PRs.
3. **G3 disk cap.** The owner approved the disk G3 needs ("You can have the GBs you need"). The planning figure is **270 GiB** for the new G3 qualification volumes (1 + 134 + 134 GiB fixed VHDXs). The frozen M4 volumes keep their existing cap. If the measured need is higher, the coordinator records the actual figure in this ADR's follow-up instead of asking again. The other reserves are unchanged: 50 GiB free on D:, 16 GiB owner RAM, and half the effective CPU.
4. **First service on the main VM.** The owner's game Calm Life is the first service on the main static VM (default name `arx-main-web`), to prove that services actually run. The other defaults stand: publishing off, and one on-demand backup followed by an offline restore drill.

## Consequences

- G2 can close in two steps. The interim closes on a healthy logon-task start and a smoke check. The real service follows as a separate engineering track.
- G3 engineering gaps 1 (explicit approved cap in the qualification and runtime contract) and 3 (fresh staging pack) are unblocked. Gap 4 (offline restore verifier) closed in #430. Gap 2 (keeping the TEST proof valid after DNS restoration) proceeds only if its read-only preflight shows it is needed.
- The in-person qualification session (one Windows boot, owner present) is still required for G3. The coordinator does not book it. The coordinator tells oversight when everything else for G3 is ready.
- Agents locate the Calm Life source and Compose setup only through the owner. They do not scan the owner's drives, and they never touch LabManager.
- The deferred owner-host paths in [ADR 0079](0079-defer-m4-owner-host-acceptance.md) stay **unverified on real hardware** until those runs happen.
