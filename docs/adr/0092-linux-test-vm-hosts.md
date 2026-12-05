# ADR 0092: Linux hosts for TEST VMs

Status: Accepted scope. On 2026-12-05 the owner approved [Roadmap item 1](../ROADMAP.md), Linux hosts, to run alongside the Ratchet. The first acceptance host is Sentinel. This is a post-v1 feature with its own acceptance record.

## Context

Sentinel has an installed `arxd` service on the [Linux owner-account profile](0091-linux-owner-account-service-profile.md). The stop and start check was recorded separately. The profile still reports owner command execution unavailable and rejects VM enrollment. The current native VM launcher and qualification target Windows x64 and WHPX. Portable parts already exist for Ubuntu NoCloud seeds, artifact recipes, QMP, and guest messages. Hosted TCG and synthetic fixtures can verify parts of the flow before a hardware run.

## Decision

The first deliverable is an Ubuntu TEST VM on Sentinel. Claude Code uses the local MCP client to reach the installed `arxd`. The service admits a typed TEST request, builds or selects a pinned Ubuntu golden, creates a writable clone, and uses QEMU/KVM to reach guest readiness. The same client must observe that TEST VM stopped and verify fresh guest readiness after restarting it. The acceptance run records cleanup of its own disposable resources separately.

- Use the owner's existing non-root Linux login for VM execution under the installed-service boundary. The supervisor retains the restricted role defined by ADR 0091. Enroll TEST VM dispatch explicitly and make it fail closed when owner identity, assets, KVM, budgets, or recovery evidence are missing. General-purpose host command execution stays outside this milestone. Its unavailable status remains distinct from VM readiness.
- Reuse the existing VM lifecycle, durable request and audit records, artifact custody, and guest protocol where they fit. Keep native capability evidence, child process ownership, transports, and disk and memory accounting behind the host implementation. A native backend can supply these operations without exposing QEMU flags or process handles through MCP. The shared API must leave room for QEMU/HVF on macOS and the separate Virtualization.framework guest backend. This ADR authorizes Linux only.
- Linux uses a typed KVM launch path with live evidence of hardware acceleration. Keep TCG confined to hosted or local fixtures. Keep media, firmware, guest binaries, and tool versions pinned. Use an owner-approved Ubuntu source and an isolated TEST clone with publishing disabled. Verify disk bounds and ownership before launch, keep the golden read-only, and account for interrupted operations before reusing a slot.
- Plan a separate `swtpm` slice for Linux-hosted guests that need a TPM. For the first Ubuntu TEST journey, TPM emulation is unnecessary. Any later Windows-on-Linux journey needs its own reviewed media, TPM-state custody, cleanup, and hardware acceptance. It carries no credit from the Ubuntu boot.
- Preserve the current v1 acceptance pin and configuration. Broader Linux static hosting, overlay, migration, other roadmap items, and macOS support keep their own scope and acceptance. Existing static VMs and backups stay outside this track.

## Hardware and root gates

Start with read-only preflight. Verify the target identity, OS and architecture, KVM visibility, installed service state, available resources, data mount, and package inventory without collecting private values. Prove actual KVM access under the intended service child identity before counting the accelerator path as available.

Sentinel root steps outside an approved and installed [ADR 0093](0093-sentinel-scoped-passwordless-sudo.md) status grant need their own reviewed, hash-pinned Path A blocks under [ADR 0088](0088-homelab-agent-sudo-via-secret-cards.md). Tell the babysitter and send the Sentinel thread link when a card is created. The owner types `Authorized` in that thread. Use one card at a time, clear sudo afterward, and stop on failure. Route any `pacman -Syu` to the owner first. The feature decision does not authorize a standing grant or a system upgrade.

The owner later selected a narrow Sentinel exception for routine service control. [ADR 0093](0093-sentinel-scoped-passwordless-sudo.md) specifies the deployment proposal. Until it is approved and installed, follow Path A for all root operations.

## Risks and verification

- Device access can differ between an interactive login and the service's child. Require evidence from the actual execution context. A failed access check leaves TEST admission closed.
- Mount changes, sparse allocation, concurrent reservations, or interrupted writes can defeat a free-space precheck. Require bounded, mount-bound accounting and recovery evidence before opening the launcher. Preserve the operator's disk, RAM, and CPU reserve.
- A process can start while its transport or guest is still unavailable. Require bounded launch, QMP and guest-readiness checks, clean stop, and a typed recovery state when evidence is missing. Account for child and runtime files before opening another session.
- Linux, Windows, and macOS can use different native control and storage mechanisms. Preserve exact existing Windows plan and qualification behavior. Use portable fixtures and hosted Linux tests for shared behavior, and require a separate reviewer and green platform checks for each PR.

KVM access, cloud-init guest readiness, the installed-service VM path, disk enforcement, and the Claude Code Sentinel journey are **unverified on real hardware**. The [Linux hosts ticket map](../linux-hosts-plan.md) records the dependencies and acceptance evidence.
