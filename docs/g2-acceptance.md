# G2 Windows service acceptance on the owner's PC

[ADR 0086](adr/0086-windows-service-dashboard-and-owner-worker.md) PR 7
covers the installed Windows service, its loopback dashboard, and its
verified owner worker. [ADR 0084](adr/0084-owner-gate-decisions-2026-11-29.md)
waived the [Phase 0](RATCHET.md#phase-0-gates-all-must-be-true-before-any-hill-climbing)
48-hour soak for **interim** G2 and accepts the option B smoke while the
owner is signed in. This runbook records observations for that smoke.
Installed paths and every logged-off path are **unverified on real hardware**.

## Owner time

Budget **12 minutes in person**, including **1 minute for two UAC clicks**,
and **0 minutes of owner remote work**. These are scheduled minutes. Windows
reboot, dashboard throttling, or a missing prerequisite can lengthen the
elapsed time. The agent stages all inputs, runs the tests, and handles evidence
at Medium in advance or between owner steps.

| In-person minutes | Owner action |
| --- | --- |
| 0–4 | First UAC consent (30 seconds), provision the password at the hidden prompt, then sign in, sign out, and sign back in to the attributed dashboard. |
| 4–7 | Restart Windows and sign back into the same Windows account. |
| 7–8 | Sign out of Windows and sign back in. |
| 8–12 | Second UAC consent (30 seconds), rotate the password at the hidden prompt, then check old and new dashboard sign-ins and sign in once after restoration for the audit read. |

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
   binary, dashboard distribution manifest, and this runbook. Stage the
   pinned binary and dashboard under
   `D:\Temp\arx-g2-pr7\release\arxd.exe` and
   `D:\Temp\arx-g2-pr7\release\dashboard`. Verify the reviewed manifest
   against every file and reject unexpected entries, reparse points or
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
   $g2 = @{
       RunId = '<12 lowercase hex digits, unique to this run>'
       SourceCommit = '<40 lowercase hex digits>'
       BinarySha256 = '<64 lowercase hex digits>'
       UiManifestSha256 = '<64 lowercase hex digits>'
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

The Medium agent prepares each batch ahead of the session. As in the
[#477/#483/#484 click-only launch path](g3-staging-run-sheet.md#click-only-owner-and-restore),
the Medium console launches machine-wide PowerShell with UAC, and the
owner clicks **Yes** in the secure desktop. Reuse the launcher bootstrap
below for the two reviewed G2 batches. The commands run from the supplied
in-memory payload, with profiles disabled and no private password in the
arguments. The owner types only into hidden password prompts and advances
the marked pause when the Medium agent signals. Retain no transcript.

```powershell
. .\scripts\g3-stage\elevation-bootstrap.ps1
function Open-G2OwnerBatch([scriptblock]$Batch, [hashtable]$Pins) {
    $pwsh = Join-Path $PSHOME 'pwsh.exe'
    Assert-G3ElevationHost $pwsh
    $arguments = @(New-BundleChildArguments $Batch $Pins | Where-Object { $_ -ne '-NonInteractive' })
    $null = Start-G3RunAs $pwsh $arguments $PSHOME
}
```

Use the following blocks to assemble the exact batches from the
[Windows service dashboard install recipe](service-install.md#windows-service-dashboard-and-owner-session-profile-adr-0086).
Save the two reviewed command sequences as inline scriptblocks `$first`
and `$second`, each beginning with this preamble. Use the private workspace
and exact tool PATH checked in preparation. The body is sent in memory
and is independent of the checkout after UAC.

```powershell
param($pins)
$env:TMP = $env:TEMP = 'D:\Temp\arx-g2-pr7\tmp'
$env:CARGO_TARGET_DIR = 'D:\Temp\arx-g2-pr7\target'
$env:ARX_OBSERVER_ROOT = 'D:\Temp\arx-g2-pr7\observer'
$arxd = 'C:\Program Files\Arxcovo\arxd.exe'
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if ($sid -cne $pins.sid) { throw 'ERR_BUNDLE_G2_CALLER' }
$workspace = $pins.workspace
$toolPath = $pins.tool_path
$registration = $pins.registration
$release = 'D:\Temp\arx-g2-pr7\release\arxd.exe'
Assert-BundleBootstrapPath $release
if ((Get-FileHash -LiteralPath $release).Hash.ToLowerInvariant() -cne $pins.binary) {
    throw 'ERR_BUNDLE_G2_RELEASE'
}
Import-Module -Name (Join-Path $PSHOME 'Modules\CimCmdlets\CimCmdlets.psd1')
```

From Medium, invoke the approved commands as follows. Repeat the installed
binary hash comparison before the first native command of the second batch.
Any setup verification failure ends the batch before start.

```powershell
$pins = @{
    sid = $sid; workspace = $workspace; tool_path = $toolPath
    registration = $registration; binary = $g2.BinarySha256
}
Open-G2OwnerBatch -Batch $first -Pins $pins  # at 0 minutes
# After reboot and Windows sign-out/sign-in, restore the same reviewed values.
Open-G2OwnerBatch -Batch $second -Pins $pins # at 8 minutes
```

### First batch and started smoke

| Step | Who and command | Required evidence |
| --- | --- | --- |
| Install | **Owner-approved batch.** Run the Program Files placement commands in [Windows step 4](service-install.md#windows) beginning with `New-Item` and `icacls`. Use `Copy-Item -LiteralPath 'D:\Temp\arx-g2-pr7\release\arxd.exe' -Destination $arxd`. Verify `(Get-FileHash -LiteralPath $arxd).Hash.ToLowerInvariant()` equals the reviewed pin. Then stage the reviewed dashboard and run `& $arxd service install` using the dashboard staging block. | Fresh protected install. Install succeeds, SCM remains stopped and demand-start. Any unexpected existing directory or foreign registration stops the run. |
| Configure | **Owner-approved batch.** `& $arxd service configure --owner-sid $sid --client-account $sid --rights standard --workspace $workspace --env "PATH=$toolPath" --agent $registration --dashboard-listen 127.0.0.1:47613`. Omit the VM config in this smoke unless the coordinator supplies an isolated reviewed owner fixture. With that fixture, add `--owner-vm-config $fixture` to the same argument vector. | Exit 0. No VM is started or touched. |
| Live-token refusal | **Owner-approved batch.** Record `$before = (Get-FileHash -LiteralPath "$env:ProgramData\Arxcovo\config\arxd.json").Hash`. Repeat the preceding configure command with `--owner-sid 'S-1-12-1-1555555555-1666666666-1777777777-1888888888'`; keep the other flags, including the optional fixture, identical. Rerun `Get-FileHash` on the same path. **Agent, Medium.** Run the original configure command without elevation. | Elevated mismatch prints `arxd: service-identity`, exit 3, and config hash is unchanged. Medium caller prints `arxd: service-owner-required`, exit 4. Retain only the two results and hash equality. |
| Provision and ACLs | **Owner-approved batch.** `& $arxd service dashboard-password`. Owner enters the new test password at the hidden prompt. Run `Get-Acl -LiteralPath $path` on the config, credential directory, lock and record, and for every UI object as in [the installed ACL checks](service-install.md#pr-7-owner-present-checks). Use `fsutil.exe hardlink list $path` on each UI file, and `Get-FileHash -LiteralPath $path` to compare relative names and bytes with the reviewed manifest. | SYSTEM-owned protected config and credential state. The lock and record have only SYSTEM and Administrators Full Control. UI per-object ownership, writes, link count and hashes meet the install recipe. No raw ACL or private data goes in the bundle. |
| Medium credential refusal | **Agent, Medium 5.1.** While SCM is still stopped, run the `FileStream` and `CreateNew` block in [installed ACLs and caller token](service-install.md#pr-7-owner-present-checks). **Owner-approved batch** pauses on `Read-Host 'Continue after Medium refusals'`. | Each attempted open or creation is access denied. A sharing violation or missing record fails. |
| Start and attribute | **Owner-approved batch.** `& $arxd service start`; `sc.exe queryex arxd`; `$p = Get-CimInstance Win32_Process -Filter "ProcessId = $scmPid"`; `Invoke-CimMethod -InputObject $p -MethodName GetOwnerSid`. Use the PID from `queryex`, and compare `$p.ExecutablePath` with `$arxd`. **Agent, Medium.** `Get-NetTCPConnection -LocalAddress 127.0.0.1 -LocalPort 47613 -State Listen`; `& .\tools\acceptance\g2\collect.ps1 -Action Capture -Phase Started @g2`. | SCM Running; live executable is pinned, in session 0 with SID `S-1-5-18`; exact listener owner PID equals SCM PID. The snapshot shows root 200, anonymous session 401 and one child in the observer's logon session. The PID relationship is corroboration; the MCP capability below proves successful handshake and the worker's SCM query. |
| Second-account bind | **Agent, in an already available second standard account.** Run the `ReuseAddress` socket block from [endpoint and worker identity](service-install.md#pr-7-owner-present-checks) for `127.0.0.1:47613`. | WinSock 10013 or 10048 and socket disposed. If the second account is unavailable, mark this check Unverified. No new account creation or password transfer is needed. |

End the first elevated batch before reboot. The Medium agent collects the
following while the owner is signed in.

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
| SCM recovery policy | **Agent, Medium.** `sc.exe qfailure arxd`; `sc.exe qfailureflag arxd`. If the query is refused at Medium, run those same reads in the owner batch. | Restart after 5 s, then 30 s, no third action, reset period 86400 s, failure-actions flag enabled. The reboot applies the flag. |
| Restart and rotation | **Owner-approved second batch.** Attribute the post-boot instance as for Started, then `Read-Host 'Continue after owner dashboard sign-in'`. Once the owner has an active browser session, run `& $arxd service stop`; `& $arxd service dashboard-password`; repeat the ACL and stopped Medium credential probes; `& $arxd service start`. **Agent, Medium.** `& .\tools\acceptance\g2\collect.ps1 -Action Capture -Phase Restarted @g2`; repeat endpoint attribution before the owner tries credentials. | Old supervisor and worker lifetimes gone; new instances, endpoint attribution and fresh MCP handshake. In the same browser session left open before SCM restart, `GET /api/v1/session` is 401. Old password returns 401, new password returns 200. Test the old password once to preserve the shared throttle. New session still sees the dashboard and MCP fences. |
| Clean stop | **Owner-approved second batch.** `& $arxd service stop`; pause for the observation. **Agent, Medium.** `sc.exe queryex arxd`; `sc.exe qc arxd`; `& .\tools\acceptance\g2\collect.ps1 -Action Capture -Phase Stopped @g2`. Repeat `sc.exe queryex arxd` after 40 seconds. | Stopped, demand start, both status codes zero, previous service and worker absent, no TCP listener or queued recovery. MCP bridge can no longer initialize. Confirm the durable stop audit after restoration. |
| Restore | **Owner-approved second batch.** `& $arxd service start`. **Agent, Medium.** `& .\tools\acceptance\g2\collect.ps1 -Action Capture -Phase Restored @g2`; repeat MCP read and fence checks. | Running with literal listener ownership and one verified worker. Do not re-enable the interim task or alter any other process as part of cleanup. |

**Agent, Medium browser.** After the owner signs into the restored and
attributed endpoint, open `/api/v1/activity?tool=service_stop&limit=10`
on the same literal origin. Match a `system` `service_stop` entry with
`outcome: succeeded` and a finish timestamp from the clean stop window.
Record just the match result, with no raw rows. MCP activity is scoped to
the caller and cannot establish this system audit row.

Run the access probes against a **stopped** service. Check the fixed CLI
exit status immediately after every native command in each batch. In a
failed batch, use the pre-agreed disposition through the fixed owner CLI
and record a Fail or Unverified when an observation cannot be completed.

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

**Owner-approved second batch, disposable trial service only.** Between
clean stop and restoration, the owner may have the reviewed batch exercise
the scheduled recovery behavior described in
[readiness, session changes and recovery](service-install.md#pr-7-owner-present-checks).
Hold an exclusive local bind while SCM tries to start the stopped trial.
Use the literal endpoint only. This reserves a socket temporarily and leaves
network configuration alone.

```powershell
$since = Get-Date
$sock = [Net.Sockets.Socket]::new('InterNetwork', 'Stream', 'Tcp')
try {
    $sock.ExclusiveAddressUse = $true
    $sock.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Loopback, 47613))
    $sock.Listen(1)
    & $arxd service start
    # This start is expected to fail. Keep the collision held across recovery.
    1..24 | ForEach-Object {
        Start-Sleep -Seconds 2
        & "$([Environment]::SystemDirectory)\sc.exe" queryex arxd
    }
} finally { $sock.Dispose() }
Get-WinEvent -FilterHashtable @{
    LogName = 'System'; ProviderName = 'Service Control Manager'
    Id = 7024, 7031, 7036; StartTime = $since
} | Where-Object { $_.Properties[0].Value -eq 'arxd' } |
    Select-Object -First 30 TimeCreated, Id, Message
```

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
digest. The bundle has source, binary and UI-manifest pins, OS and UTC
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
