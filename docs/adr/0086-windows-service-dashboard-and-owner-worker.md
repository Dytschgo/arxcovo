# ADR 0086: Windows service dashboard and verified owner worker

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
2. **Owner worker.** `arxd owner-worker`, started by the service in the owner's logon session with the owner's own token (below). It runs the existing ADR 0029 `current_user` executor and the owner's VM and qualification operations. It holds no listener. It talks only to the service over one per-launch named pipe (below).

The service forwards an owner request to the worker only after verifying the worker. When the worker is absent, that request fails with a typed unavailable reason. It never falls back to running the request as LocalSystem.

### Identities and tokens

- The profile names one **owner** by SID. An owner command captures the SID from its caller's own non-elevated token, in the owner's session, as `client-config new` does today.
- Accepted owner SIDs are user SIDs in the local or domain form (`S-1-5-21-…`) or the Entra ID form (`S-1-12-1-…`). Service, virtual, well-known and group SIDs are refused.
- The owner is verified from a **live token**, not from SAM. The service gets the token with `WTSQueryUserToken` for a session whose user SID equals the configured owner. It requires all of: TokenUser equal to the owner SID; Medium mandatory level; `TokenElevationTypeLimited` or `TokenElevationTypeDefault` with no enabled Administrators group; not restricted or AppContainer; and a loaded user profile, which a logged-on session implies. Any mismatch keeps owner execution unavailable with a typed reason.
- The existing SAM check for the dedicated-account route stays exactly as it is. The owner check is a separate, profile-only path. It is never a global loosening.
- In this profile the MCP pipe's client identity may equal the owner. The distinct client/build rule exists to keep a dedicated build account apart from its client. This profile has no build account, because the worker replaces it.

### Worker launch and IPC

- The service tracks sessions through `SERVICE_CONTROL_SESSIONCHANGE` and an initial `WTSEnumerateSessionsW` scan. It runs at most one worker. If the owner has several sessions, it prefers the active console session, then the lowest session ID. When the worker's session logs off, the service stops that worker. If another owner session exists, it starts a new worker there.
- Launch uses `CreateProcessAsUserW` with the verified token, `CREATE_SUSPENDED`, `CREATE_NO_WINDOW`, `CreateEnvironmentBlock` for that token, and `bInheritHandles = FALSE`. Windows does not support handle inheritance across sessions, and the session-0 service always launches into another session, so **no handle is passed to the worker**. The service assigns the suspended child to a service-owned Job object with kill-on-close and only then resumes its thread. The executable is the pinned service binary, with fixed startup arguments.
- **IPC transport.** For each launch the service creates one named pipe, `\\.\pipe\arxcovo-owner-<128-bit random hex>`, before it starts the child. It is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, a maximum of one instance, and an explicit security descriptor: owner SYSTEM; a protected DACL that grants SYSTEM full access and grants read and write, but not `FILE_CREATE_PIPE_INSTANCE`, only to the **logon SID** of the verified owner token; and a Medium mandatory label. No other user, session or logon can open it, and no client can create a competing instance. If the name already exists, creation fails, and the service picks a new random name. It never connects to a pipe it did not create.
- **Rendezvous.** The pipe name and a 256-bit one-use launch nonce reach the worker as fixed startup arguments of the suspended process. Same-user processes can read these. That is acceptable only because the nonce is not the identity proof. It only binds a connection to one launch and prevents replay, and the residual is the "malware running as the owner" row below.
- **Server-side identity check (authoritative).** After `ConnectNamedPipe` and before reading any request, the service requires all of the following, and otherwise disconnects, records a typed refusal, and kills that launch's Job:
  1. `GetNamedPipeClientProcessId` equals the PID of the process handle returned by `CreateProcessAsUserW`. The service holds that handle for the worker's whole life, so the PID cannot be reused. `GetNamedPipeClientSessionId` equals the worker's session.
  2. `ImpersonateNamedPipeClient`, then `OpenThreadToken` and `RevertToSelf`. The client token must have TokenUser equal to the owner SID, the same logon SID and `AuthenticationId` (the **logon generation**) as the token the service launched with, Medium integrity, and must not be elevated, restricted or AppContainer. The worker opens the pipe with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`. That lets the service query the token but never act as the owner with it.
  3. The first frame is `hello` carrying the launch nonce. The service compares it in constant time and consumes it. A second connection, a replayed nonce or a stale generation is refused. Reconnecting always needs a new launch with a new pipe and a new nonce.
- **Worker-side check.** The worker refuses to run without both startup arguments. It opens only the named pipe. Before sending `hello`, it requires that `GetNamedPipeServerProcessId` equals the service PID that SCM reports (`QueryServiceStatusEx`). That check is defense in depth, because the random name and `FIRST_PIPE_INSTANCE` already stop squatting.
- **Frames.** Frames are length-prefixed and bounded. They carry a fixed request set as strict JSON. The pipe stays connected for the worker's life. Losing it is the same as the worker exiting.
- **Capabilities.** Every owner capability is bound to one verified worker generation: session ID, `AuthenticationId`, worker PID and launch counter. Logoff, a session change, worker exit, a pipe disconnect and service restart all revoke it. Nothing is queued for a later generation, and nothing falls back to SYSTEM.
- The worker can lie only with owner rights. The service never acts on worker-supplied paths, commands or handles with SYSTEM rights. It treats worker responses as data and validates them like tool results.

### Dashboard state and credential custody

- **Config.** `arxd-service/1` gains an optional `dashboard` object with exactly one field, `listen`. It must be a literal loopback address (`127.0.0.1`…, or `[::1]`) with a nonzero port, and only Windows accepts it. Unknown fields are refused, so the UI tree, TLS and VM state cannot be configured. An absent profile serializes exactly as before.
- **Browser authority.** The service answers only to the literal address of the socket it bound, `http://127.0.0.1:<port>` or `http://[::1]:<port>`. Host and Origin must match that literal exactly. It does not answer to `localhost`. A browser may resolve `localhost` to either address family, and a listener on the family the service does not hold could answer the same URL while the service reports `RUNNING`. A literal address reaches only the socket the service holds. The foreground daemon keeps `localhost` (ADR 0061). Binding the same address and port twice is refused by the OS, so that endpoint fails startup with code 6. Hardening that bind with `SO_EXCLUSIVEADDRUSE` is a PR 6 requirement (below).
- **UI tree.** The tree is fixed at `Layout::dashboard_dist()`, which is `…\Program Files\Arxcovo\dashboard`, beside `arxd.exe`. The root's ACL does not vouch for its descendants, so before readiness the service opens **every** directory and file in the tree without following reparse points and checks each on its own handle. Each object must have a trusted owner and a DACL with no write, delete or ownership grant to anyone untrusted, which is the binary-integrity policy. Files must have one link. Every ancestor edge is checked too. Each file's bytes are read from the same handle that passed the check. The result is an in-memory snapshot, bounded like the foreground loader (8 MiB a file, 32 MiB in total, 256 files, 512 entries, depth 8, one name and type allow-list). The dashboard serves only that snapshot and never reopens the tree by path. Any failing object fails startup: permissions 4 for an ownership or ACL failure, and layout 7 for structure, names or bounds. The root handle stays held while serving.
- **Credential state.** The state is fixed at `Layout::dashboard_state()`, which is `…\ProgramData\Arxcovo\state\dashboard`. The service observes it under the private-directory policy: owner SYSTEM, a protected DACL, and grants only to SYSTEM and Administrators. It holds the ADR 0061 Argon2id record and lock. Sessions stay in memory, so a restart signs everyone out. Because this state belongs to the service, the dashboard works before the owner logs on. An elevated owner command (PR 6) provisions the password. Until then a missing record fails startup.
- **VM catalog.** The service does not open the owner's VM state. VM views come through the worker (PR 5). Until then they are absent.
- **TLS.** TLS is out of this profile. Plain HTTP on loopback only, as in ADR 0061.

### Readiness, failure and drain

- SCM reports `RUNNING` only after the MCP pipe is bound, the dashboard socket is bound, and its router is built with the assets loaded and the password record verified. Any of these failing before readiness stops the service with a typed code: endpoint 6 (bind), config 3 (password record or router), permissions 4 (an ownership or ACL failure in the UI tree or credential state) or layout 7 (missing paths, reparse points, names, types or bounds). It never reports `RUNNING`.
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
| Network attacker | Loopback-only bind, enforced in config and again by the listener; the Host and Origin checks, against the literal bound address, block DNS rebinding | None known |
| Another local non-admin user | Must sign in (Argon2id with throttling); cannot read the password record (SYSTEM/Administrators DACL) or change any served UI object (integrity checked per object, snapshot served from memory); cannot answer the advertised literal origin while the service holds that socket; no worker runs for that user, and the worker pipe admits only the owner's logon SID | Could bind the fixed port first and phish the password. The service then fails visibly with code 6. TLS pinning is a ROADMAP option. Could serve a page on another 127.0.0.1 port that the owner visits. Cookies do not isolate by port, so it could receive the session cookie. See the later-PR requirements. Login throttling is a shared availability limit. |
| Malware running as the owner | Has the owner's rights already. It cannot reach SYSTEM through the service: nothing worker-supplied is executed or opened as SYSTEM | Can forge worker results within owner rights |
| Worker impersonation or PID reuse | Per-launch random pipe name with `FIRST_PIPE_INSTANCE` and a DACL for only the owner's logon SID; held process handle; client PID and session check; client token check by impersonation at identification level (user, logon SID, `AuthenticationId`, Medium, not elevated); one-use launch nonce | Same-user code that reads the startup arguments can race the worker to connect. The PID check refuses it. The result is a refused launch (availability), never an accepted impostor. |
| Token confusion | Live WTS token for the configured SID only; Medium level, not elevated, not restricted; the dedicated SAM route is unchanged | None known |
| Local administrator | Trusted, as in ADR 0009 | |

### PR sequence

Each PR covers one concern with meaningful tests. None installs or starts a service on a developer PC.

1. **Service-hosted loopback dashboard (this PR).** Adds this ADR, the `dashboard` config profile, the fixed UI and credential layout paths with native observation, the per-object verified UI snapshot, the literal-address browser authority, and the dashboard listener in SCM bind, serve and drain. Readiness waits for both endpoints. Owner execution stays unavailable: no executor reaches the router, so owner command streams refuse.
2. **Owner-session config profile.** Adds the `owner` SID (`S-1-5-21-…` or `S-1-12-1-…`), with no build account in this profile and client allowed to equal owner. A token-based owner check is used only here. The capability reports `owner_session_absent`. The SAM checks for the existing profile are unchanged.
3. **Worker launcher and verified IPC.** Adds session tracking, the token checks, a suspended `CreateProcessAsUserW` without handle inheritance, the Job attached before resume, the per-launch named pipe with its DACL, the server-side PID, session, token, generation and nonce checks, the worker-side server PID check, and `arxd owner-worker` with only hello, ping and shutdown. Adds heartbeat, restart backoff and drain. Forwards no execution yet.
4. **Owner execution through the worker.** MCP execution tools and dashboard command streams dispatch to the worker, which runs the ADR 0029 executor under the owner's token. Without a worker they return `owner_session_absent`.
5. **VM, qualification and DPAPI through the worker.** Adds the VM catalog views and VM MCP tools, which use the worker's loaded profile for current-user DPAPI.
6. **Install and provisioning surfaces.** Adds `service configure` flags for the dashboard and owner profile, installs the UI tree with integrity ACLs, creates `state\dashboard`, adds an elevated `arxd service dashboard-password`, SCM failure actions and session-change acceptance, and updates docs/service-install.md. Until this lands, owner configure writes no `dashboard` object. The profile can be set only by an administrator editing the protected config.
7. **G2 acceptance runbook and logged-on smoke on this PC** (owner present). Covers boot, readiness, sign-out and sign-in, restart, clean stop, and IPC and token refusal. Logged-off paths stay **unverified on real hardware**.

### PR 2 config shape (as built)

- `arxd-service/1` gains an optional `owner` object with exactly one field, `identity`, which holds the owner SID. `build_account` becomes optional. A config holds exactly one of `build_account` (the dedicated profile) and `owner` (this profile). Both or neither is refused as a config error. A present key must hold a value: an explicit `null` for either key is refused by both parser entry points, never read as an absent key. Unknown fields stay refused. A dedicated config serializes exactly as before and has no `owner` key.
- The owner profile is Windows only. Its `rights` must be `standard`, because the worker is non-elevated. `granted_batch_right` must be false, because there is no build account to grant it to. `cluster` stays refused on Windows. `dashboard` is optional.
- Accepted owner SIDs are `S-1-5-21-` with three domain sub-authorities and a RID of at least 1000, or `S-1-12-1-` with four sub-authorities. RIDs below 1000 refuse the well-known accounts and groups, such as Administrator (500), Guest (501) and Domain Users (513). Service, virtual and well-known SIDs never match either form.
- A group SID can share a user's shape, for example a local group with RID 1000 or above or an Entra group. The config parser does not look up the SID type, because `LookupAccountSidW` is display-only here and its failure is not fatal. Live tokens refuse such a SID instead: the configure-time caller check below and PR 3's session token check both require it to be a token's `TokenUser`, which a group never is. Until PR 6, only an administrator editing the protected config can bypass the configure-time check. ADR 0009 trusts administrators.
- The client may equal the owner. In that case no SAM lookup is made, and the owner checks cover the client. Any other client must still pass the unchanged SAM check. Service startup and the full parser make no SAM call for the owner.
- `ServiceConfig::from_owner_request` builds this profile. It requires the owner SID to equal the `TokenUser` of the configuring process's own live token (`NativeOwnerTokens`), and it reads that token only after the platform and SID-shape checks pass. No CLI calls it yet. PR 6 adds the configure flags. The existing dedicated `service configure` refuses to write an owner profile or to replace one. Switching profiles requires uninstall, as changing the build pin already does.
- Owner execution stays unavailable. In this profile, `execution_preflight` returns `owner_session_absent` before any account observation. The executor holds no build pin, so its own preflight refuses with the same reason, and nothing falls back to the service identity. Capability reports `owner_session_absent`, which is stored as the existing `unavailable` reason. The SQLite reason vocabulary is unchanged.
- PR 3 reads the owner SID from `ServiceConfig::owner_identity()`. The worker executable is the pinned `Layout::binary()`. The workspace, environment and limits stay in the profile for PR 4.

## Requirements for later PRs

These come from the independent review of PR 1 (#448) and bind the PRs they name.

- **PRs 2–3 (owner profile, worker launch).** Keep SAM validation scoped to the dedicated-account profile. Verify the exact configured user SID, a Medium non-elevated token, the session ID and the logon generation (`AuthenticationId`) against the retained child. Check profile availability explicitly. Start the pinned executable with controlled startup arguments, attach the kill-on-close Job before the child runs, and pass no SYSTEM authority or handle. Use the one-use launch nonce alongside the kernel peer identity above, never instead of it. Reject the wrong peer, a stale generation, replay, an unverified worker and an unavailable owner session. Exercise a real cross-session launch and each of these refusals before adding request dispatch.
- **PRs 4–5 (owner execution, VM/DPAPI).** Bind owner capabilities to a verified worker generation and revoke them across logoff, session change, worker exit and service restart. Queue no owner work and never fall back to SYSTEM. Keep worker responses bounded, schema-checked and inert to the supervisor. Exercise worker absence during active work, and UI and MCP refusal after a worker disconnect, while inventory and activity stay available. Use the worker's verified profile for VM and current-user DPAPI operations.
- **Before owner execution is reachable from the dashboard, or a deployment to mutually untrusted local accounts.** Resolve cookie scope and the remaining local impersonation risk. The session cookie is host-only, but browsers do not isolate cookies by port, so a local listener on another port of the same loopback address can receive it. Prove that a process on another port cannot obtain a session usable for owner operations. For example, require the per-session CSRF secret, which only the dashboard origin holds, on every owner operation and stream mint, or bind sessions to a secret that is never sent as a cookie. Document local login throttling as a shared availability limit.
- **PR 6 (install and provisioning).** Implement service-specific password provisioning. The foreground writer creates files owned by its caller, and its lock refuses a SYSTEM-owned root when an elevated owner runs it. Provision an atomic SYSTEM-owned record and lock with explicit trusted ACLs. Verify that the runtime can open them, and that a Medium token can neither read nor replace them. Install the UI tree so that every object passes the per-object integrity check. Bind the dashboard socket with `SO_EXCLUSIVEADDRUSE`, and verify on the installed service that another account cannot bind the same address and port.
- **PR 7 (owner-present smoke).** Verify process and endpoint ownership before using credentials. Record every logged-off path that remains **unverified on real hardware**.

The independent review of PR 2 (#454) adds these.

- **PR 3.** Verify the exact configured `TokenUser` and the worker generation before launch, so a group-shaped owner SID that passed the parser is refused there. Test group-shaped owner SIDs, stale sessions and generations, the wrong peer, replay, restart and an absent owner.
- **PRs 4–5.** Revoke the owner capability on worker disconnect, logoff and service restart. Return the specific `owner_session_absent` refusal to dashboard callers as well as MCP, instead of the generic HTTP 503 `unavailable`. Attribute owner execution correctly in audit records; refused attempts are still labelled `dedicated_account` today. Prove dashboard session isolation, as required above, before enabling owner execution from the dashboard.
- **PRs 6–7.** Keep the configure-time live caller-token check on every owner write, and keep the config protected. Verify SYSTEM-owned credential and install ACLs and the exclusive socket bind. Attribute the SCM process and the literal endpoint before entering credentials, then run the logged-on smoke. Installed SCM, cross-session launch and logged-off behaviour remain **unverified on real hardware**.

## Consequences

- G2 option B has a reviewable route. Interim G2 (option A) is unaffected.
- The service gains a TCP listener. Its config refuses anything but loopback, and the existing listener refuses again.
- LocalSystem never becomes an execution identity, as ADR 0029 requires. Owner work happens only in a verified worker.
- An Entra ID owner is supported through the token check, with no change to the SAM check that the dedicated route relies on.
- This PC's real service install, the logged-off behaviour and Entra token handling stay **unverified on real hardware** until PR 7's owner-present run.
