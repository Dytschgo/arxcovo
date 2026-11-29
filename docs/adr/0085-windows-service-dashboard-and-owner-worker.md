# ADR 0085: Windows service dashboard and verified owner worker

Status: Accepted for implementation (owner approval of G2 option B in [ADR 0084](0084-owner-gate-decisions-2026-11-29.md)). Each PR below still needs its own independent review. Every logged-off path is **unverified on real hardware**. Testing while the owner is logged on is the owner's stated bar.

Refines [ADR 0009](0009-service-lifecycle-and-dedicated-execution.md) and [ADR 0029](0029-owner-selectable-windows-execution-account.md) for one new profile. Builds on the dashboard contracts in [ADR 0061](0061-dashboard-owner-sessions.md) and [ADR 0062](0062-owner-dashboard-command-streams.md).

## Context

G2 option B asks for a real Windows service that serves the loopback dashboard and keeps owner execution in a separate, verified, non-elevated worker under the owner's login. Today:

- The SCM service runs as LocalSystem (`service/owner_scm.rs`) and serves only the MCP named pipe. `ServiceApplication::serve` sets `dashboard: None`.
- Its config requires a local SAM client and a distinct SAM build account (`service/config.rs`, `service/native_windows.rs`). This PC's login is an Entra ID account (`S-1-12-1-…`), which that check refuses.
- The dashboard and `current_user` execution exist only in the foreground `arxd --config` daemon, which runs as the owner.

The Phase 0 review (P1) states the requirements: an explicit dashboard profile with validated UI, credential and state custody, and a loopback-only bind; SCM readiness only after both endpoints are ready; a privileged supervisor kept apart from owner work; an owner worker under the verified login's non-elevated Medium token with its loaded profile; identity- and PID-bound IPC; owner execution unavailable without the owner's session; and no VM, secret or command execution under LocalSystem, with the SAM check unchanged for everyone else.

## Decision

### Process topology

Two processes, one binary.

1. **Service (supervisor).** `arxd service run` under SCM as LocalSystem, as today. It hosts the MCP named pipe, the loopback dashboard and the worker broker. It **never** runs VM, secret, DPAPI or command execution itself. Its own work is inventory, activity, the dashboard's read views, and supervising the worker.
2. **Owner worker.** `arxd owner-worker`, started by the service in the owner's logon session with the owner's own token (below). It runs the existing ADR 0029 `current_user` executor and the owner's VM and qualification operations. It holds no listener. It talks only to the service over one inherited pipe.

The service forwards an owner request to the worker only after verifying the worker. When the worker is absent, that request fails with a typed unavailable reason. It never falls back to running the request as LocalSystem.

### Identities and tokens

- The profile names one **owner** by SID. An owner command captures the SID from its caller's own non-elevated token, in the owner's session, as `client-config new` does today.
- Accepted owner SIDs are user SIDs in the local or domain form (`S-1-5-21-…`) or the Entra ID form (`S-1-12-1-…`). Service, virtual, well-known and group SIDs are refused.
- The owner is verified from a **live token**, not from SAM. The service gets the token with `WTSQueryUserToken` for a session whose user SID equals the configured owner. It requires all of: TokenUser equal to the owner SID; Medium mandatory level; `TokenElevationTypeLimited` or `TokenElevationTypeDefault` with no enabled Administrators group; not restricted or AppContainer; and a loaded user profile, which a logged-on session implies. Any mismatch keeps owner execution unavailable with a typed reason.
- The existing SAM check for the dedicated-account route stays exactly as it is. The owner check is a separate, profile-only path. It is never a global loosening.
- In this profile the MCP pipe's client identity may equal the owner. The distinct client/build rule exists to keep a dedicated build account apart from its client. This profile has no build account, because the worker replaces it.

### Worker launch and IPC

- The service tracks sessions through `SERVICE_CONTROL_SESSIONCHANGE` and an initial `WTSEnumerateSessionsW` scan. It runs at most one worker. If the owner has several sessions, it prefers the active console session, then the lowest session ID. When the worker's session logs off, the service stops that worker. If another owner session exists, it starts a new worker there.
- Launch uses `CreateProcessAsUserW` with the verified token. The service passes `CreateEnvironmentBlock` for that token, `CREATE_NO_WINDOW`, and a `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` that inherits only the client end of one pipe. The worker runs in a service-owned Job object with kill-on-close. The executable is the pinned service binary.
- **IPC authentication.** The pipe is created by the service and inherited by the child, so it has no squattable name, and remote clients are rejected. The service holds the child's process handle for the worker's whole life, so the PID cannot be reused. Before any request it checks that `GetNamedPipeClientProcessId` equals that PID, re-verifies the token of the process it opened by handle, and checks a 256-bit one-use nonce sent over the inherited pipe. Frames are length-prefixed and bounded, with a fixed request set and strict JSON. The worker trusts only that inherited handle, and it refuses to start without it.
- The worker can lie only with owner rights. The service never acts on worker-supplied paths, commands or handles with SYSTEM rights. It treats worker responses as data and validates them like tool results.

### Dashboard state and credential custody

- **Config.** `arxd-service/1` gains an optional `dashboard` object with exactly one field, `listen`. It must be a loopback address with a nonzero port, and only Windows accepts it. Unknown fields are refused, so the UI tree, TLS and VM state cannot be configured. An absent profile serializes exactly as before.
- **UI tree.** The tree is fixed at `Layout::dashboard_dist()`, which is `…\Program Files\Arxcovo\dashboard`, beside `arxd.exe`. The service observes it under the binary-integrity policy and holds the handle while serving. The existing asset loader then reads it with no-follow handles and bounds.
- **Credential state.** The state is fixed at `Layout::dashboard_state()`, which is `…\ProgramData\Arxcovo\state\dashboard`. The service observes it under the private-directory policy: owner SYSTEM, a protected DACL, and grants only to SYSTEM and Administrators. It holds the ADR 0061 Argon2id record and lock. Sessions stay in memory, so a restart signs everyone out. Because this state belongs to the service, the dashboard works before the owner logs on. An elevated owner command (PR 6) provisions the password. Until then a missing record fails startup.
- **VM catalog.** The service does not open the owner's VM state. VM views come through the worker (PR 5). Until then they are absent.
- **TLS.** TLS is out of this profile. Plain HTTP on loopback only, as in ADR 0061.

### Readiness, failure and drain

- SCM reports `RUNNING` only after the MCP pipe is bound, the dashboard socket is bound, and its router is built with the assets loaded and the password record verified. Any of these failing before readiness stops the service with a typed code: endpoint 6, config 3 or layout 7. It never reports `RUNNING`.
- Worker readiness is **not** part of SCM readiness, because the owner may be logged off. The service reports the worker state in capability and activity.
- If the dashboard listener ends while running, that is an endpoint failure (code 6). It goes through the normal drain and stop audit, and SCM failure actions (PR 6) restart the service.
- On stop, the service stops accepting on both endpoints, joins the dashboard connections and streams, and drains the MCP handlers and executor within the existing 10-second Host budget. It then writes the stop audit. From PR 3 the worker drain sends shutdown, waits within a bound, and then closes the Job.

### Owner logged off

The service and the dashboard keep running. Sign-in works with the service-owned password. Read views, meaning activity, host and inventory, keep working. Owner command streams, execution tools and VM operations return a typed `owner_session_absent` reason. Nothing is queued to run later. All of this is **unverified on real hardware**.

### Entra ID scope

Supported: one owner whose sign-in is an Entra ID account on this Entra-joined PC, as well as local and domain accounts. The token check is authoritative. `LookupAccountSidW` is used only to show a name, and its failure is not fatal. Not supported: several owners, guest or B2B accounts, and switching between different owners. A different user's session never gets a worker.

### Threat model

| Actor | Protection | Residual |
|---|---|---|
| Network attacker | Loopback-only bind, enforced in config and again by the listener; the Host and Origin checks block DNS rebinding | None known |
| Another local non-admin user | Must sign in (Argon2id with throttling); cannot read the password record (SYSTEM/Administrators DACL) or change the UI tree (integrity policy); no worker runs for that user | Could bind the fixed port first and phish the password. The service then fails visibly with code 6. TLS pinning is a ROADMAP option. |
| Malware running as the owner | Has the owner's rights already. It cannot reach SYSTEM through the service: nothing worker-supplied is executed or opened as SYSTEM | Can forge worker results within owner rights |
| Worker impersonation or PID reuse | Inherited unnamed pipe, held process handle, PID and token re-check, one-use nonce | None known |
| Token confusion | Live WTS token for the configured SID only; Medium level, not elevated, not restricted; the dedicated SAM route is unchanged | None known |
| Local administrator | Trusted, as in ADR 0009 | |

### PR sequence

Each PR covers one concern with meaningful tests. None installs or starts a service on a developer PC.

1. **Service-hosted loopback dashboard (this PR).** Adds this ADR, the `dashboard` config profile, the fixed UI and credential layout paths with native observation, and the dashboard listener in SCM bind, serve and drain. Readiness waits for both endpoints. Owner execution stays unavailable: no executor reaches the router, so owner command streams refuse.
2. **Owner-session config profile.** Adds the `owner` SID (`S-1-5-21-…` or `S-1-12-1-…`), with no build account in this profile and client allowed to equal owner. A token-based owner check is used only here. The capability reports `owner_session_absent`. The SAM checks for the existing profile are unchanged.
3. **Worker launcher and verified IPC.** Adds session tracking, the token checks, `CreateProcessAsUserW` with the handle list and Job, the inherited pipe with PID, token and nonce verification, and `arxd owner-worker` with only hello, ping and shutdown. Adds heartbeat, restart backoff and drain. Forwards no execution yet.
4. **Owner execution through the worker.** MCP execution tools and dashboard command streams dispatch to the worker, which runs the ADR 0029 executor under the owner's token. Without a worker they return `owner_session_absent`.
5. **VM, qualification and DPAPI through the worker.** Adds the VM catalog views and VM MCP tools, which use the worker's loaded profile for current-user DPAPI.
6. **Install and provisioning surfaces.** Adds `service configure` flags for the dashboard and owner profile, installs the UI tree with integrity ACLs, creates `state\dashboard`, adds an elevated `arxd service dashboard-password`, SCM failure actions and session-change acceptance, and updates docs/service-install.md. Until this lands, owner configure writes no `dashboard` object. The profile can be set only by an administrator editing the protected config.
7. **G2 acceptance runbook and logged-on smoke on this PC** (owner present). Covers boot, readiness, sign-out and sign-in, restart, clean stop, and IPC and token refusal. Logged-off paths stay **unverified on real hardware**.

## Consequences

- G2 option B has a reviewable route. Interim G2 (option A) is unaffected.
- The service gains a TCP listener. Its config refuses anything but loopback, and the existing listener refuses again.
- LocalSystem never becomes an execution identity, as ADR 0029 requires. Owner work happens only in a verified worker.
- An Entra ID owner is supported through the token check, with no change to the SAM check that the dedicated route relies on.
- This PC's real service install, the logged-off behaviour and Entra token handling stay **unverified on real hardware** until PR 7's owner-present run.
