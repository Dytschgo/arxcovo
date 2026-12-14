# Linux hosts

The first milestone is an Ubuntu TEST VM that Claude Code can create and boot through the installed `arxd` on Sentinel. The milestone is complete when the same local MCP route observes the VM stopped, verifies fresh guest readiness after restarting the same VM, and records cleanup of every test-owned resource. See [ADR 0092](adr/0092-linux-test-vm-hosts.md).

## Starting point

This inventory is from main `93019ac0e4945ebc356c5d9a3ecf60ab7ad2bd16`.

| Already present | Work to reach Sentinel |
| --- | --- |
| [QEMU boot recipes](../crates/arxd/src/vm/qemu_args.rs) and [QMP client](../crates/arxd/src/vm/qmp.rs) | The native argv uses WHPX and Windows serial plumbing. Add a Linux KVM launch path with a private transport and held child ownership. [The existing optional Linux smoke](../crates/arxd/tests/vm_qemu_live.rs) uses diskless TCG. |
| [Ubuntu NoCloud and TEST seeds](../crates/arxd/src/vm/template/ubuntu.rs) and [template lifecycle](../crates/arxd/src/vm/template/lifecycle.rs) | Reuse pinned Ubuntu inputs and the template stages. Supply Linux installer and clone custody, an explicit guest readiness witness, and recovery on interrupted builds. |
| [Native runtime admission](../crates/arxd/src/vm/runtime.rs) and [MCP VM tools](../crates/arxd/src/mcp/vm.rs) | Native launch is Windows x64 today. Introduce Linux capability and lifecycle implementations while preserving Windows and keeping macOS a later backend. |
| [Linux owner service profile](adr/0091-linux-owner-account-service-profile.md) and [installed application](../crates/arxd/src/service/application.rs) | Linux refuses `owner.vm_config` and has no owner-execution backend. Add explicitly enrolled TEST dispatch through the installed local MCP boundary. Keep general host execution unavailable. |
| [Sentinel readiness runbook (LH-06)](sentinel-test-vm-readiness.md) and [Path A sudo](adr/0088-homelab-agent-sudo-via-secret-cards.md) | Separate [owner observations from installed path and permission checks](sentinel-test-vm-readiness.md#installed-paths-before-lh-07). Record the intended child identity's KVM access, specific package and asset pins, target filesystem capacity and disk cap, isolation, and safe update and recovery steps for the accepted install. |

## Ticket map

Every builder and separate reviewer uses Codex Sol high at the default tier. The coordinator owns integration, merges, and owner coordination. Ticket estimates below are active effort for the initial implementation slices. Integration and qualification add work. Use the phase estimate below for the full journey.

| Ticket | Blocked by | Verified outcome | Builder | Estimate |
| --- | --- | --- | --- | --- |
| **LH-01 Hosted starting slice** | None | Ubuntu TEST media and stage behavior is exercised by deterministic fixtures under the existing Linux Rust job. Both read-only design spikes identify reusable code and the remaining gaps. | Codex Sol high | 3–6 h, moderate uncertainty |
| **LH-02 KVM capability and held launch** | LH-01 launcher spike | A bounded Linux launch probe and paused QMP start use KVM under the configured non-root execution context. Capability, transport, timeout, and cleanup refusals are tested without requiring KVM in normal CI. The first slice adds bounded QMP accelerator evidence. | Codex Sol high | 6–14 h for the initial probe and protocol slice. The reviewed pause-only qualifier also needs owner identity, custody, containment and release proof. |
| **LH-03 Bounded TEST storage** | LH-01 storage findings | A caller can reserve one disposable workspace on a verified bounded filesystem or hard quota, with separate aggregate accounting and an outer free-space floor. Concurrent claims, a full or rebound mount, and partial allocation fail closed. The golden stays read-only and recovery only touches attributable TEST resources. | Codex Sol high | 5–12 h, high |
| **LH-04 Pinned Ubuntu template and clone** | LH-02, LH-03 for native integration | A pinned Ubuntu TEST recipe produces its NoCloud seed, completes installer stages, reopens the immutable golden, and prepares a bounded clone. Portable fixture work can start with LH-01. | Codex Sol high | 7–15 h, high |
| **LH-05 Installed local MCP VM dispatch** | LH-01 service spike for the boundary, LH-02 and LH-03 for activation | A local authenticated owner request goes from the installed daemon to scoped TEST VM operations. Require strict wire validation before enabling TEST dispatch on the existing authenticated socket. A fake backend proves request durability, status, cancellation and refusals, then the Linux implementation plugs in. The fake-backend work can start once the service boundary is reviewed. | Codex Sol high | 8–16 h, high |
| **LH-06 [Sentinel runbook and readiness](sentinel-test-vm-readiness.md)** | None for the runbook, LH-02 and LH-03 for final preflight criteria | A non-root preflight reports capability, packages, service identity, and mount and reserve readiness. The reviewed runbook pins artifacts, defines rollback and root-card blocks if needed, and specifies how LH-07 and LH-08 will collect boot and teardown evidence. Preliminary work is read-only. | Codex Sol high, coordinator and owner for authorized steps | 3–6 h plus any owner availability, moderate |
| **LH-07 First boot on Sentinel** | LH-04, LH-05, LH-06 | A CI-green commit and reviewed install/runbook reach an Ubuntu TEST VM guest-readiness response through the actual Claude Code to installed-`arxd` route. Prove KVM in that process and record a redacted boot receipt. | Codex Sol high on Sentinel, coordinator verifies evidence | 2–5 h active plus owner availability, high |
| **LH-08 Complete control and cleanup** | LH-07 | Claude Code inspects the TEST VM, observes it reach the stopped state, and verifies fresh guest readiness after restarting that same VM. A separate cleanup receipt records child release, test-owned allocations, and closure or recovery of durable claims. | Codex Sol high on Sentinel, separate review of evidence | 2–4 h, moderate |
| **LH-09 Per-guest TPM** | LH-02 and LH-03 for design, scheduled after LH-08 | For a later TPM-requiring TEST guest, prove `swtpm` startup, per-guest private state and socket ownership, and paired process teardown. A Windows guest needs explicit media and an additional acceptance case. | Codex Sol high | 4–10 h for the adapter and synthetic checks, high |

LH-02 and LH-03 supply the native prerequisites for LH-04 and LH-05 and the final preflight criteria for LH-06. LH-04, LH-05 and LH-06 can proceed in parallel and all gate LH-07. LH-07 collects the first boot receipt and LH-08 collects restart and cleanup evidence. Overlap the service fake, seed fixture and runbook work while the native pieces are built. After the two design spikes, plan on **3–6 engineer-days** for a reviewed pause-only qualifier and **10–22 engineer-days** through installed TEST activation and recovery. First installed boot falls in the activation phase. These are low-confidence effort ranges, excluding review queues and owner or hardware scheduling. Allow a half-day to two authorized hardware sessions once the host and media are ready. Re-estimate after preflight confirms KVM access under the exact child identity, writer exclusion, and effective CPU and disk limits. LH-08 is still required before claiming the full journey. LH-09 stays off the first-boot critical path.

## Acceptance record

Use the [redacted preflight form](sentinel-test-vm-readiness.md#redacted-preflight-evidence-template)
for steps 1 and 2. Keep the [first boot, restart and cleanup receipts](sentinel-test-vm-readiness.md#installed-acceptance-receipts)
separate for steps 3 and 4.
See the [operator evidence guide](linux-test-operator-evidence.md) for qualification and recovery.

1. Pin a tested build and assets. Record the service identity, workload class, expected disk cap and reserve, and a safe rollback target. The Windows v1 test pin stays in place.
2. Confirm the approved data mount and the actual service child's KVM access without starting guest workloads. If configuration or packages need root, stop for the Path A procedure in ADR 0092. There is no Sentinel access or root card in the kickoff.
3. From Claude Code using the installed local MCP route, verify the admitted TEST tools and create a fresh Ubuntu TEST VM. Record an observed KVM capability and a guest-readiness response as separate evidence. An agent process start or QMP handshake alone does not satisfy guest readiness.
4. From the same Claude Code route, observe the VM stopped, then restart the same VM and require a fresh guest-readiness response tied to that boot. Record cleanup of resources created by the acceptance run separately. Record timings, exact commit, sanitized status and receipt fields, exit codes, and resource checks. Keep publishing off and retain any resource with unconfirmed custody for diagnosis.

The [ADR 0100 Step 5 whole-path review checklist](linux-test-step5-checklist.md) tracks what must pass before the Step 6 package carries LH-07 and LH-08 to Sentinel.

The installed service's KVM path, full lifecycle, and disk enforcement are **unverified on real hardware**. Hosted Linux fixtures exercise portable behavior and do not count as Sentinel acceptance. Keep the Ratchet active, with at most three concurrent Cargo builds, the established owner reserve, and D: scratch on the PC. Linux takes the next available build slot ahead of mutation experiments when capacity is tight.
