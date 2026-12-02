# G2 Windows service acceptance on the owner's PC

[ADR 0086](adr/0086-windows-service-dashboard-and-owner-worker.md) PR 7
covers the installed Windows service, its loopback dashboard, and its
verified owner worker. [ADR 0084](adr/0084-owner-gate-decisions-2026-11-29.md)
waived the [Phase 0](RATCHET.md#phase-0-gates-all-must-be-true-before-any-hill-climbing)
48-hour soak for **interim** G2 and accepts the option B smoke while the
owner is signed in. This runbook records observations for that smoke.
Installed paths and every logged-off path are **unverified on real hardware**.

## Owner time

Budget **16 minutes in person**, including **1 minute for two UAC clicks**,
and **0 minutes of owner remote work**. These are scheduled minutes. Windows
reboot, dashboard throttling, or a missing prerequisite can lengthen the
elapsed time. The agent stages all inputs, runs the tests, and handles evidence
at Medium in advance or between owner steps.

| In-person minutes | Owner action |
| --- | --- |
| 0–4 | First UAC consent (30 seconds), provision the password at the hidden prompt, then sign in, sign out, and sign back in to the attributed dashboard. |
| 4–9 | Restart Windows, sign back into the same account, and allow for delayed automatic start. |
| 9–10 | Sign out of Windows and sign back in. |
| 10–16 | Second UAC consent (30 seconds), rotate the password at the hidden prompt, check old and new dashboard sign-ins, then sign in after restoration for the audit. Includes the 40-second clean-stop observation and at least 48 seconds of recovery sampling if selected. |

The agent allocates 15 minutes of remote Medium work after staging, aside
from any optional test build. Agree the final disposition before the first
click. The default is to restore the test service to Running after the clean
stop check. A stop or uninstall uses the reviewed owner CLI and leaves
retained state for inspection. See [Uninstall](service-install.md#uninstall).
Leave the interim logon task, Lab Manager, all VMs, network configuration,
and the frozen M4 paths alone. If a trial installation, listener, or
ProgramData tree already exists, stop and return it to the coordinator.

## Medium preparation

1. **Agent, Medium.** Pin the reviewed source commit, Windows release
   binary, dashboard distribution manifest, and this runbook. If the
   coordinator provides the optional reviewed VM fixture, stage it as
   `D:\Temp\arx-g2-pr7\release\vm-fixture.json` and keep its reviewed
   SHA-256 for the Install launch. Stage the
   pinned binary and dashboard under
   `D:\Temp\arx-g2-pr7\release\arxd.exe` and
   `D:\Temp\arx-g2-pr7\release\dashboard`. Put the reviewed manifest in
   `D:\Temp\arx-g2-pr7\release\dashboard-manifest.json` as one UTF-8 JSON
   object mapping slash-separated relative file names to lowercase SHA-256
   digests. Verify the reviewed manifest against every file and reject unexpected entries, reparse points or
   nonordinary files. Stage any separately reviewed native test executable
   here too. Any local Rust build follows
   [D: scratch](dev-scratch.md), runs
   `pwsh -NoProfile -File D:\Temp\arx-coordinator\build-gate.ps1`
   first, and uses `-j 2`. Set up the authorized owner workspace and private
   client directory as in the [Windows install guide](service-install.md#windows).
   Use a new client file. Do not install or elevate during preparation.

2. **Agent, Medium.** In a checked-out copy of the reviewed runbook, use
   machine-wide PowerShell 7.4+ and Python 3.11+. Replace the three pin
   placeholders with the reviewed lowercase hashes. Create and check the
   observer directory beforehand. Its DACL should permit writes only to this owner, SYSTEM
   and Administrators. Keep the same `$g2` values after both Windows
   session transitions.

   ```powershell
   $root = 'D:\Temp\arx-g2-pr7'
   $env:TMP = "$root\tmp"
   $env:TEMP = $env:TMP
   $env:CARGO_TARGET_DIR = "$root\target"
   $env:CARGO_HOME = "$root\cargo-home"
   $env:ARX_OBSERVER_ROOT = "$root\observer"
   New-Item -ItemType Directory -Force -Path $env:TMP,$env:ARX_OBSERVER_ROOT | Out-Null
   . .\tools\acceptance\g2\evidence.ps1
   Assert-G2OrdinaryPath $env:ARX_OBSERVER_ROOT
   $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
   icacls.exe $env:ARX_OBSERVER_ROOT /inheritance:r /grant:r "*${owner}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
   if ($LASTEXITCODE) { throw 'G2 observer ACL setup failed' }
   $acl = Get-Acl -LiteralPath $env:ARX_OBSERVER_ROOT
   $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
   if (-not $acl.AreAccessRulesProtected -or $rules.Count -ne 3 -or
       $owner -notin $rules.IdentityReference.Value -or 'S-1-5-18' -notin $rules.IdentityReference.Value -or
       'S-1-5-32-544' -notin $rules.IdentityReference.Value -or @($rules | Where-Object {
           $_.AccessControlType -ne 'Allow' -or $_.FileSystemRights -ne 'FullControl' -or
           $_.InheritanceFlags -ne 'ContainerInherit, ObjectInherit' -or $_.PropagationFlags -ne 'None'
       }).Count) { throw 'G2 observer ACL readback failed' }
   $g2 = @{
       RunId = '<12 lowercase hex digits, unique to this run>'
       SourceCommit = '<40 lowercase hex digits>'
       BinarySha256 = '<64 lowercase hex digits>'
       UiManifestSha256 = '<64 lowercase hex digits>'
       BatchSha256 = '38b31b6dfbfa9ebd95623e26e0b8e158e48e46ddd46698dfa38739be6cdbe30f'
       Port = 47613
   }
   & .\tools\acceptance\g2\collect.ps1 -Action Capture -Phase Preflight @g2
   ```

   Expect `G2_CAPTURED Preflight`. The collector refuses an occupied
   endpoint or an existing install. Keep its run directory private. It
   reads the SCM registration and the wire status of the literal listener
   at Medium integrity. The HTTP probes use no credentials, cookies,
   redirects, or proxy. Only enter credentials after the independent
   process and endpoint attribution in the next section.

3. **Agent, Medium.** Validate the pinned binary SHA-256 before running it.
   Generate an acceptance MCP client file as the owner, capturing the
   registration line locally. The staged command emits a registration
   hash and creates a private file holding a token. Keep both local.

   ```powershell
   $release = "$root\release\arxd.exe"
   $client = Join-Path $env:USERPROFILE '.arxcovo\g2-client.json'
   if ((Get-FileHash -LiteralPath $release).Hash.ToLowerInvariant() -cne $g2.BinarySha256) {
       throw 'G2 release pin mismatch'
   }
   $registration = & $release client-config new --principal claude-code --out $client
   if ($LASTEXITCODE -or $registration -cnotmatch '^claude-code=[0-9a-f]{64}$') { throw 'G2 client setup failed' }
   $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
   ```

   Use a private local note for the PowerShell variables that must be
   restored after logoff. Do not include the client file in any evidence.

## Owner-approved elevation batches

The Medium agent launches the checked-in [owner batch](../tools/acceptance/g2/owner-batch.ps1)
through [launch-owner.ps1](../tools/acceptance/g2/launch-owner.ps1).
The launcher uses the existing [#477/#483/#484 bootstrap](g3-staging-run-sheet.md#click-only-owner-and-restore)
with `-NoProfile -NonInteractive`. The elevated bootstrap hashes the
held script bytes with `Read-BundleScript` and runs the verified bytes
in memory. The owner clicks **Yes** and types only in the native hidden
password prompts and the browser or Windows sign-in screens.

Prepare `$workspace` and `$toolPath` locally before UAC. The two calls
use identical binary, dashboard and batch pins. Restore these same
variables in the Medium console after reboot and after sign-out.

```powershell
$launch = @{
    RunId = $g2.RunId
    BatchSha256 = $g2.BatchSha256
    BinarySha256 = $g2.BinarySha256
    UiManifestSha256 = $g2.UiManifestSha256
}
$arxd = 'C:\Program Files\Arxcovo\arxd.exe'
$run = Join-Path $env:ARX_OBSERVER_ROOT $g2.RunId
function Send-G2Signal([string]$Name) {
    New-Item -ItemType File -Path (Join-Path $run "$Name.ready") | Out-Null
}

# First UAC click, before reboot.
& .\tools\acceptance\g2\launch-owner.ps1 -Action Install @launch -Workspace $workspace -ToolPath $toolPath -Registration $registration

# Second UAC click, after Boot and SignedIn are captured.
& .\tools\acceptance\g2\launch-owner.ps1 -Action Rotate @launch -Recovery
```

When using the optional reviewed fixture, append
`-VmFixtureSha256 $vmFixtureSha256` to the Install launch. Set the variable
to the reviewed lowercase digest and compare it with `Get-FileHash` on the
staged input before launch. Before installing, the elevated batch hashes
the held input and copies from that same handle. It hashes the protected
copy through its own handle and configures the worker to open that copy.
Keep the copy in place for as long as the trial configuration references it.
Add that configure flag to the Medium refusal command below as well.
The second batch uses `-Recovery`
for the disposable trial.
Omit it if the coordinator defers that case and record the result as
Unverified.

Each launch reports `G2_OWNER_BATCH_LAUNCHED`. The elevated console
reports `G2_WAIT <name>` between fixed operations. After its associated
check succeeds, the Medium agent creates the named empty signal file.
The batch accepts no commands or file contents from the observer. A wait
expires after three minutes. Stop at any failed prerequisite and record
the result. Never signal through a failed credential or attribution
check. The batches save fixed markers, native exit statuses and the final
exit code or error in `owner-install.log` and `owner-rotate.log` in
`C:\Program Files\Arxcovo-g2-<RunId>`. Install creates this directory and
Rotate checks it again before writing. Administrators own the protected
directory and logs. The optional fixture copy belongs to the worker's
account as required by its loader. Its protected ACL gives the Medium
owner read access and denies permission to change the ACL. The Medium
owner can also read the logs.
After each console exits, require the matching collector command to report
exit 0 before proceeding. Success requires the full ordered marker sequence
for the fixture or recovery mode recorded by the batch.

```powershell
& .\tools\acceptance\g2\collect.ps1 -Action ReadOwnerBatch -OwnerAction Install @g2
& .\tools\acceptance\g2\collect.ps1 -Action ReadOwnerBatch -OwnerAction Rotate @g2
```

A missing, incomplete or untrusted log fails collection. A new attempt
requires a new run ID.


### First batch and started smoke

| Step | Who and exact command | Required evidence |
| --- | --- | --- |
| Install and configure | **Owner-approved Install batch.** Launch the Install command above. The script creates and ACL-protects a fresh install, verifies the dashboard files, and calls `service install` and `service configure`. | Install and configure exit 0. `sc.exe qc arxd` shows demand start. Any pre-existing install or foreign registration stops the batch. |
| Live-token refusal | **Owner-approved Install batch.** The script repeats configure with a valid-shaped mismatched SID and compares the config hash. **Agent, Medium.** Run the configure refusal command below. | `G2_CONFIGURE_TOKEN_REFUSED` means the elevated mismatch returned exit 3, `arxd: service-identity`, and the protected config hash is unchanged. The Medium command returns exit 4 and `arxd: service-owner-required`. |
| Provision and ACLs | **Owner-approved Install batch.** The script runs `service dashboard-password`, then reads back config, credential, and per-object dashboard ACLs and hashes. **Owner.** Enter the password at the hidden prompt. | `G2_PROVISIONING_VERIFIED` confirms SYSTEM ownership and protected config and credential state, lock and record grants to SYSTEM and Administrators only, and trusted ACLs, single links and reviewed hashes for the UI. |
| Medium credential refusal | **Agent, Medium 5.1.** At `G2_WAIT initial-denial`, run the `FileStream` and `CreateNew` block in [installed ACLs and caller token](service-install.md#pr-7-owner-present-checks). Back in the Medium 7.4+ console run `Send-G2Signal 'initial-denial'`. | Each attempt is Access Denied while SCM is stopped. A sharing violation or missing record fails. |
| Start and attribute | **Owner-approved Install batch.** The signal releases `service start` and supervisor attribution. **Agent, Medium.** After `G2_SUPERVISOR_ATTRIBUTED`, run `sc.exe queryex arxd`, `Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort 47613 -State Listen`, and `& .\tools\acceptance\g2\collect.ps1 -Action Capture -Phase Started @g2`. | SCM Running, pinned SYSTEM executable in session 0, literal listener PID matches SCM. Started evidence shows HTTP 200/401 and one worker in the owner session. |
| Second-account bind | **Agent, in an already available second standard account.** Run the `ReuseAddress` socket block from [endpoint and worker identity](service-install.md#pr-7-owner-present-checks) on `127.0.0.1:47613`. | WinSock 10013 or 10048 and socket disposed. Record Unverified if the second account is unavailable. |

Run the Medium refusal check while the first batch is waiting for
`initial-denial`. Append the fixture argument here only if Install
selected it.

```powershell
$configure = @('service','configure','--owner-sid',$sid,'--client-account',$sid,'--rights','standard',
    '--workspace',$workspace,'--env',('PATH=' + $toolPath),'--agent',$registration,
    '--dashboard-listen','127.0.0.1:47613')
# If Install used -VmFixtureSha256:
# $configure += @('--owner-vm-config', "C:\Program Files\Arxcovo-g2-$($g2.RunId)\vm-fixture.json")
& $arxd @configure
$LASTEXITCODE
```

After the browser and MCP checks below, run `Send-G2Signal 'initial-complete'`
at Medium. Read the Install log and require exit 0 before reboot.

- **Agent, Medium.** Run the bounded MCP probe at Started, Boot, SignedIn,
  Restarted and Restored. It uses the existing acceptance relay's transport
  and the pinned installed `arxd mcp-stdio` bridge. The probe prints only
  `G2_MCP_PASS owner_dispatch_unverified` on success. If the capability is
  absent or differs, it ends before sending a command request.

  ```powershell
  python -I -B .\tools\acceptance\g2\mcp_probe.py $client $g2.BinarySha256
  ```

  The probe calls these tools on fresh authenticated transport:

  ```json
  {"name":"list_hosts","arguments":{}}
  {"name":"list_activity","arguments":{"limit":20}}
  {"name":"run_command","arguments":{"tool":"cargo","args":["--version"],"timeout_s":2}}
  ```

  Require inventory and readable activity, and `execution.mode: current_user`,
  `available: false`, `reason: owner_dispatch_unverified` on the local host.
  This reason must also be returned by the command call. There must be no
  successful command, queued work, or SYSTEM fallback. Stop if the host
  advertises execution as available. When a reviewed VM config fixture is
  enrolled, use the read-only `list_vms` tool with `{}` and require the
  same refusal. Keep only the fixed results.
- **Owner, browser.** Open `http://127.0.0.1:47613/` only after attribution.
  Sign in, open Hosts and Activity, sign out, and sign back in. Use the
  browser Network inspector locally to confirm `POST /api/v1/session`
  returns 200 and `DELETE /api/v1/session` returns 204 with a subsequent
  anonymous `GET /api/v1/session` returning 401. The second sign-in returns
  200 and displays both read views. Do not export network logs.
- **Agent, Medium browser on the attributed origin.** In that signed-in
  session, use the console block below. It reads the session and host ID
  in memory, issues the same terminal mint request as the UI, and emits
  only status and a comparison result. Require HTTP 503 and `true`.

  ```javascript
  await (async () => {
    const session = await (await fetch('/api/v1/session')).json()
    const {hosts} = await (await fetch('/api/v1/hosts')).json()
    const id = encodeURIComponent(hosts[0].id)
    const reply = await fetch('/api/v1/hosts/' + id + '/terminal', {
      method: 'POST', headers: {'X-Arx-CSRF': session.csrfToken}
    })
    const body = await reply.json()
    return [reply.status, body.error?.code === 'owner_dashboard_isolation_unverified']
  })()
  ```

## Boot, Windows session change, restart, and clean stop

| Step | Who and exact command | Required evidence |
| --- | --- | --- |
| Boot | **Owner.** In the normal console, `shutdown.exe /r /t 0`, then sign in. **Agent, Medium.** Restore the same `$g2`, wait for the configured delayed-auto start, and run `sc.exe qc arxd`, `sc.exe queryex arxd`, then `& .\tools\acceptance\g2\collect.ps1 -Action Capture -Phase Boot @g2`. | Delayed automatic start and Running after Windows reboot, both endpoints usable, and verified worker via fresh `list_hosts`. The boot fingerprint changes. This post-login snapshot does not prove pre-login readiness or endpoint ordering. |
| Windows sign-out/in | **Owner.** `shutdown.exe /l` in the normal console, then sign back into the same account. **Agent, Medium.** `& .\tools\acceptance\g2\collect.ps1 -Action Capture -Phase SignedIn @g2`; repeat MCP `list_hosts`. | Same SCM process, different worker process lifetime, old worker gone, handshake verified again. Capture compares PID plus process creation time. It cannot prove logoff timing or the raw AuthenticationId. Static VMs are session-bound (ADR 0086 option A): the worker Job ends them at owner logoff and `arx-main-web` serves only while the owner is signed in. No VM is part of this test. |
| SCM recovery policy | **Owner-approved Rotate batch.** The script runs `sc.exe qfailure arxd` and `sc.exe qfailureflag arxd`. **Agent, Medium.** Read the fixed service settings in the elevated console locally. | Restart after 5 s, then 30 s, no third action, reset period 86400 s, failure-actions flag enabled. The reboot applies the flag. |
| Restart and rotation | **Agent, Medium.** At `G2_WAIT pre-rotation-session`, the owner signs in at the attributed origin. Run `Send-G2Signal 'pre-rotation-session'`. The Rotate batch stops SCM and prompts for the new password. At `G2_WAIT rotation-denial`, repeat the stopped 5.1 credential probe, then run `Send-G2Signal 'rotation-denial'`. After `G2_SUPERVISOR_ATTRIBUTED`, run `& .\tools\acceptance\g2\collect.ps1 -Action Capture -Phase Restarted @g2` and repeat the MCP probe. After the owner checks both passwords, run `Send-G2Signal 'rotation-complete'`. | The previous process lifetimes are gone. In the browser session left open before SCM restart, `GET /api/v1/session` returns 401. Old password returns 401, new password returns 200. Try the old password once to preserve the shared throttle. The new session still sees the dashboard and MCP fences. |
| Clean stop | **Agent, Medium.** At `G2_WAIT clean-stop`, run `sc.exe queryex arxd`, `sc.exe qc arxd`, and `& .\tools\acceptance\g2\collect.ps1 -Action Capture -Phase Stopped @g2`. Repeat `sc.exe queryex arxd` after 40 seconds, then run `Send-G2Signal 'clean-stop'`. | Stopped, demand start, both status codes zero, previous service and worker absent, no TCP listener or queued recovery. MCP bridge can no longer initialize. Confirm the durable stop audit after restoration. |
| Restore | **Owner-approved Rotate batch.** The script performs the selected recovery probe and restores SCM to Running. **Agent, Medium.** At `G2_WAIT restored`, run `& .\tools\acceptance\g2\collect.ps1 -Action Capture -Phase Restored @g2` and repeat MCP. After the audit read below, run `Send-G2Signal 'restored'`. After the elevated console exits, run `& .\tools\acceptance\g2\collect.ps1 -Action ReadOwnerBatch -OwnerAction Rotate @g2`. | Running with literal listener ownership and one verified worker. The collector reports exit 0. |

**Agent, Medium browser.** After the owner signs into the restored and
attributed endpoint, open `/api/v1/activity?tool=service_stop&limit=10`
on the same literal origin. Match a `system` `service_stop` entry with
`outcome: succeeded` and a finish timestamp from the clean stop window.
Record just the match result, with no raw rows. MCP activity is scoped to
the caller and cannot establish this system audit row.

Run the access probes against a **stopped** service. Rotate verifies the
stopped state around both observation windows. If `rotation-denial` or
`clean-stop` is missed or invalid, the same elevated batch attempts
restart and verifies the supervisor and listener. The log records the
interruption and whether restoration was verified. A missed wait still
fails the smoke. The restoration attempt uses the second UAC click and
can extend the elapsed time past the 16-minute success-path budget.
If restoration itself fails, record the failure for the coordinator.

## Endpoint recovery and IPC refusal evidence

**Agent, Medium preparation.** Use the unchanged native and policy test
harnesses at the reviewed source. Use a pinned prebuilt lib-test executable,
or after the build gate obtain its executable with
`cargo test -p arxd --lib --no-run -j 2`. From the actual Medium owner
console use the following filters on that executable (`$testExe`).
Keep only summary pass/fail and the explicit skip state.

```powershell
& $testExe service::owner_worker::native::tests::same_session_launch_verifies_the_worker_and_each_refusal --exact --nocapture
& $testExe service::owner_worker::native::tests::pipe_descriptor_grants_the_logon_sid_data_rights_only --exact
& $testExe service::owner_worker::tests::kernel_peer_and_nonce_refusals_kill_the_launch --exact
& $testExe service::owner_worker::tests::a_consumed_nonce_refuses_any_second_hello --exact
& $testExe service::owner_worker::tests::session_token_policy_refuses_each_unqualified_token --exact
& $testExe service::owner_worker::tests::client_token_policy_requires_identification_and_the_launch_generation --exact
```

Require one actual test per filter, exit 0, and no `SKIPPED same-session
launch`. The real same-session harness exercises wrong PID/peer,
wrong nonce/server PID and group-shaped owner refusal. The descriptor
and fixture tests cover logon-only rights, wrong session and logon,
stale generation, replay, and unsuitable tokens. These tests supply
native and fixture evidence for the named check only. Do not connect
to the deployed worker's private pipe, extract launch arguments, or
infer installed refusals from fixture results.

**Owner-approved Rotate batch, disposable trial service only.** When the
Medium launcher runs with `-Recovery`, the `clean-stop` signal releases
the exclusive loopback-bind probe. The script calls `arxd service start`
behind the temporary bind and reads `Win32_Service` every two seconds
for 24 samples. It then disposes the socket, reads bounded SCM events
(7024, 7031, 7036), and restores the trial service. Review the local
`G2_RECOVERY_SAMPLE` lines and event timestamps before signalling
`restored`. Retain only the typed result.

Require endpoint code 6 on failed start, zero Running observations, a 5 s
and 30 s recovery action and no third restart. Compare the timestamps and
failure events locally. Sampling is corroboration; if records cannot
establish the sequence, mark the relevant proof Unverified. Dispose the
socket and restore even if the test fails. In the successful run the
collector proves that readiness is present **when sampled**. The recovery
case tests the code-6 pre-readiness failure. A trace proving the order of
both binds relative to SCM Running remains Unverified unless independently
captured. The clean stop case is distinct from automatic recovery.

## Evidence and handback

**Agent, Medium.** On the same run ID and pin set, record only fixed results.
Use the same form below for each check. A note in the runbook or a test
that did not run cannot produce a Pass.

```powershell
& .\tools\acceptance\g2\collect.ps1 -Action Record -Check configure-token -Result Pass @g2
& .\tools\acceptance\g2\collect.ps1 -Action Record -Check logged-off-operations -Result Unverified @g2
& .\tools\acceptance\g2\collect.ps1 -Action Seal @g2
Get-FileHash -LiteralPath "$env:ARX_OBSERVER_ROOT\$($g2.RunId)\g2-evidence.json"
```

Expect `G2_RECORDED <check> <result>`, then `G2_SEALED sha256=<digest>`
matching `Get-FileHash`. Deliver only `g2-evidence.json` and that outer
digest. Sealing requires both trusted batch logs to report exit 0 and
includes their fixed markers and exit statuses. The bundle has source,
binary, batch and UI-manifest pins, OS and UTC
timestamps, lifecycle comparisons, explicit missing records, and a SHA-256
for each exact base64-encoded record. Use a new run ID for a rerun. The
bundle distinguishes observations from manual results and contains neither
raw command output nor identity, configuration, credential, launch nonce,
cookie, or CSRF values. It is a custody record for coordinator review.

| Record keys | Evidence required |
| --- | --- |
| `configure-token`, `installed-acls`, `medium-credential-denial`, `attributed-process`, `second-account-bind` | Both callers refused as expected, matching bytes and ACLs before start and after rotation, Medium access denied, live process plus literal address verified, and a second-account bind refused, respectively. |
| `mcp-refusals`, `dashboard-session`, `dashboard-refusal`, `rotation` | The fixed capability and refusal codes, browser session round trip, terminal 503, and old/new credential and session behavior, respectively. |
| `recovery-policy`, `endpoint-recovery`, `ready-before-running`, `stop-audit` | SCM policy, observed collision recovery, readiness order trace, and durable successful stop audit, respectively. |
| `native-ipc`, `fixture-ipc`, `windows-logoff` | Native harness ran without skips, named fixtures passed, and actual Windows sign-out/in was observed, respectively. |
| `logged-off-operations`, `cross-session-refusals`, `static-vm-logoff`, `dashboard-isolation`, `vm-config-no-open`, `vm-dpapi` | Record Unverified for this smoke unless independently observed. The VM-config check needs a reviewed file-open trace against the enrolled fixture while the supervisor starts. The remaining checks need direct proof of logged-off operations, installed negative IPC cases across logons, real VM cleanup, cross-port isolation including CSRF, and owner-profile VM/DPAPI custody. |

A verified owner worker plus inventory and credential custody evidence
informs the independent review of a future dispatch-arming change. Keep
`owner_dispatch_unverified` and `owner_dashboard_isolation_unverified`
in force. Later review still needs the
[ADR 0086 prerequisites](adr/0086-windows-service-dashboard-and-owner-worker.md#requirements-for-later-prs),
including installed cross-session negatives, live token and profile
validation, active-operation revocation and cleanup, VM/DPAPI custody,
operation-scoped cancellation, and dashboard isolation before either gate
changes. Every deferred logged-off path remains **unverified on real hardware**.
