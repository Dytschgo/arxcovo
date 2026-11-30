# G3 isolated qualification staging run sheet

All live steps are **unverified on real hardware**. Use this run sheet to
stage one new G3 attempt, run stock TEST and open Docker qualification,
and create the stopped VM. Calm Life workload acceptance, including backup
and offline restore, requires PR 4. From step 1, use the exact reviewed pack and one
pinned release that includes `--measure-topology` on one Windows boot and
owner logon. A stock TEST seal from an older build is ineligible for the
Docker run. Rerun stock TEST with the pinned release on the current boot.

## Before the owner session

The agent uses PowerShell 7.4 or later in the owner's Medium-integrity session. Confirm WHPX capability, the console witness account, the existing Ethernet adapter's GUID and endpoint readiness using the [Windows host runbook](dev-host-setup.md#native-qualification-runbook). Arrange the console witness ahead of time. Stock QEMU must already have a separately reviewed administrator-controlled copy at the fresh `D:\ArxcovoG3Stock-<attempt>` path. Follow the [G3 elevation commands](dev-host-setup.md#g3-host-preparation-and-elevation) for any missing host prerequisite or protected bundle.

Build `arxd.exe`, `arx-vm-qualify.exe` and the Windows x64 and Ubuntu amd64 guest agents from one clean reviewed main commit containing this pack and [ADR 0085](adr/0085-g3-qualification-backing-cap.md). Use the repo toolchain, `Cargo.lock` and locked release builds. The Ubuntu artifact must be compatible with the Ubuntu 24.04.3 guest and include the static origin TLS handshake. Record toolchain, target, build command, length and SHA-256 for each binary and its recipe inputs. Keep source, build, media, observer and scratch provenance with the private inventory. Set `TMP`, `TEMP`, `CARGO_TARGET_DIR`, `CARGO_HOME` and observer scratch under the attempt's D: scratch root, including for readback. Confirm the effective paths and C: free space before compiling. [Scratch setup](dev-scratch.md)

Choose a random 16-character lowercase hex attempt ID and three unused E:–Z: letters. The pack derives the only provisioning targets from those inputs. It assigns fixed 1 / 134 / 134 GiB VHDXs to trial, recipe and production. Their actual combined allocation must fit the approved 270 GiB cap (289,910,292,480 bytes). Reserve 50 GiB of caller-available D: space plus the separately measured outstanding external writes, including the policy-v2 QEMU copy, Docker evidence, backup and restore. Account for frozen and other co-resident data through the actual D: free-space reading. The launch gate requires 24 GiB of free RAM, including the 16 GiB owner reserve, at least 10 GiB of free commit, more than 20 GB on C: and at least half of effective logical CPUs reserved for the owner.

Keep the private source plan and source TEST inputs in the new owner-private `D:\Temp\arx-g3-<attempt>` directory. Use strict UTF-8 JSON. Review the exact bytes and record the two digests privately.

| Closed layout member | Value |
|---|---|
| `version`, `attempt`, `owner_sid` | `1`, the fresh ID, and the current owner's SID measured in the local session |
| `release_commit` | Full lowercase Git SHA of the single release |
| `aggregate_backing_cap_bytes` | `289910292480`. This selects **contract 5** |
| `drive_letters` | Exactly `trial`, `recipe`, `production`, each a distinct free uppercase letter |
| `external_reserve_bytes` | Measured remaining D: write budget with allocation overhead and at least 1 GiB for the maximum backup and independent restore payloads combined |
| `adapter_guid`, `dns_witness_ipv4` | Enrolled Ethernet adapter GUID in hyphenated form without braces and the canonical local IPv4 witness |
| `test_inputs_sha256` | Reviewed digest of the private TEST inputs below |
| `scripts` | Reviewed lowercase SHA-256 for each exact basename `g3-stage.ps1`, `g3-common.ps1`, `storage-native.ps1`, `new-volumes.ps1`, `dns-window.ps1`, `run-test.ps1` |

The TEST inputs object has exactly `release`, `network`, `windows_setup_vars`, `windows_recipe`, `ubuntu_guest`, `witness_session` and `stock_bundle`. Use the release's [Windows recipe and witness schema](dev-host-setup.md#native-qualification-runbook). Each file pin is `{path,size,sha256}`. Use the attempt's `release` directory for the binaries, `inputs` for media and drivers, and the separate protected stock root above. The first-party paths end in `release\arxd.exe` and `release\arx-vm-qualify.exe`. Supply the authenticated Ubuntu ISO and extracted casper kernel/initrd, all three witness addresses, reviewed BootNext VARS, approved Windows image metadata, driver medium with the three INF/CAT/SYS rows and receipt, Windows provisioner size/digest, and the witness session's local user and domain. The DNS witness matches the private layout. The generated enrollment adds the volume/backing identities, current-user profile, owner and cap. Keep login names, SIDs, addresses, raw command lines, capture data and private configs in local custody.

## Execution and recovery

| Step | Who | Action and expected output | Rollback or recovery |
|---|---|---|---|
| 1 | Agent, Medium | Run `Prepare` from the reviewed checkout with the private plan pins. It exclusively creates `D:\ArxcovoData\g3\<attempt>` and its protected, disjoint leaves. It copies the scripts and input manifest and prints one hash-pinned owner command. Then copy the pinned release binaries and input assets as described below. `private\commands.json` holds the other exact commands. | A reused name, ACL drift, reparse point or hash mismatch refuses. Preserve any partial attempt and investigate locally before allocating under a fresh ID. |
| 2 | Agent launches, owner clicks **Yes** on UAC once | The agent runs `g3-launch.ps1 -Action Owner` with the line printed by `Prepare` (see [Click-only owner elevation](#click-only-owner-elevation)). The owner only approves the UAC prompt and types nothing. The elevated command checks namespaces and free letters, creates only the three new fixed backings, verifies physical extents and allocation, formats the matching new partitions, and checks the linked Medium token's access. `G3_VOLUMES_READY` follows atomic publication of the private volume receipt and appears in the launch marker log. Leave the elevated window open. | A cap overrun before attach attempts rollback of only the newly created, unattached file by its exact identity. Other partial outputs stay out of enrollment. Leave existing volumes, VMs and settings alone. Have the owner reconcile only the exact new objects using the private allocation/identity evidence. |
| 3 | Agent, Medium | Run the generated `Stage` command. It rechecks the volume receipt and actual allocation, creates the isolated paused and Docker recipe directories, and uses the release qualifier's `--init-g3-store` to run its own store migrations and close the ledger. Require protected DB and lock, no sidecars, exact release/enrollment pins, green read-only preflight and `G3_AGENT_READY`. Retain the redacted receipt. | A failure consumes the staging claim. Preserve the partial store and volume receipt for reconciliation. The owner command's ready wait times out after 30 minutes, before DNS entry. |
| 4 | Same elevated session, no owner action | The same command consumes the ready record, checks reserves and process absence, and opens the **Ethernet IPv4** DNS window. Require `G3_DNS_ENTERED` with the 180-minute expiry and the generated `dns-open.json`. The fresh `ArxcovoG3Dns-<attempt>` SYSTEM task binds the verified helper, exact receipt and expiry, with a boot trigger and five-minute repetition after expiry. | The helper saves the original DHCP or static IPv4 configuration before mutation. It verifies the recovery task before changing DNS and rolls back on an entry error. The private admin/SYSTEM receipt remains available if rollback is uncertain. |
| 5 | Agent, Medium. Owner at the console | Run the generated `Test` command from the interactive owner console. Require a readable, enabled, matching watchdog and at least 150 minutes remaining at admission and before resume. The wrapper claims the exact new TEST evidence directory, rehashes the held qualifier, matches its suspended NT image and resumes it in its own console process group. Follow all six witness prompts, including lock, witness switch and return, then the full idle interval. Accept only a zero exit with `STEP4_WRAPPER_PASS` before the monotonic cutoff and a kernel exit time at or before expiry minus five minutes. | On cancellation, refusal, timeout or a lost wrapper, the evidence remains ineligible. Physical Ctrl+C only interrupts the wrapper once the qualifier resumes. Ctrl+Break can reach the qualifier. The wrapper only attempts to end a never-resumed suspended child. Avoid terminating any resumed process. |
| 6 | Agent, Medium | If necessary run `Status`. It matches the exact image path and argument vector for this enrollment and evidence directory. `Active` includes a matching suspended child. `Inconclusive` means absence is unproven. If the wrapper stopped before it wrote the return marker, run `Recover` after the exact process is absent. `Recover` records a consumed attempt without a PASS. | Wait for the exact process or let the watchdog restore DNS at expiry. For a confirmed never-resumed child whose exit the wrapper could not confirm, inspect its exact image and evidence command privately. Leave unrelated QEMU and VM processes alone. |
| 7 | Same elevated session, no owner action | The first command restores after the end marker and a second exact absence check under the run lock. Require `G3_DNS_SETTLED` and `private\dns-restored.json`. After watchdog restoration the same helper verifies the durable baseline against the live resolver state, with the active backup and task settled. | If the agent's watch reports `ERR_G3_LAUNCH_LOST`, run `Status` and `Recover` at Medium first, then `g3-launch.ps1 -Action Restore` (one owner UAC click). It launches the generated `Restore` command with the same owner and pins. If restoration is unclear, stop before Docker and reconcile the exact watchdog and resolver baseline. A failed TEST needs a fresh attempt after existing charges and allocations are resolved. |

After `Prepare`, the agent copies each pinned binary, media file and driver from the private inventory into its declared path under `release` or `inputs`, before the owner starts step 2. Create any required subdirectories under `inputs` and copy into fresh paths. For the release executables, use `New-G3File` from the reviewed G3 helpers to create each destination with its final ACL, then stream the source bytes into it and close it. In particular, `Hold-G3Qualifier` requires the owner's SID and an explicitly protected DACL on `release\arx-vm-qualify.exe`. Verify every destination length and SHA-256 against the private pins.

### Click-only owner elevation

Steps 2, 4 and 7 run in one elevated process that the agent starts and
the owner approves with a single UAC click. The owner never types into an
admin window. TEST stays at Medium in the owner's console with its
witness prompts unchanged. Live use is **unverified on real hardware**.

[`g3-launch.ps1`](../scripts/g3-stage/g3-launch.ps1) runs at Medium and
refuses an elevated token. It reads the private `layout.json`, checks it
against `-LayoutSha256`, hash-checks the attempt's copy of `g3-stage.ps1`
against the layout pin, and regenerates the `Owner` line with that file's
own generator. A line that differs by one byte refuses with
`ERR_G3_LAUNCH_COMMAND`. `Restore` and the `Status` gate are regenerated
the same way and must also equal the stored `commands.json` entries.

The UAC prompt names **Windows Command Processor**. The launcher starts
`%SystemRoot%\System32\cmd.exe /d` with `-Verb RunAs`. Because cmd.exe is
native code, it can clear the .NET startup-hook, profiler and diagnostics
variables (`DOTNET_STARTUP_HOOKS`, `CORECLR_*`, `COR_*` and others) before
any managed code starts. `/d` skips the per-user AutoRun command. These
variables come from the user's registry environment, so cmd.exe is the
only place to clear them before managed code runs. cmd.exe then starts
the trusted `pwsh.exe` under `C:\Program Files\PowerShell\` with
`-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned` and a
short `-EncodedCommand`. That stage calls no cmdlets. It hash-checks the
held bytes of `scratch\launch\<launch>.wrapper.ps1` and runs them. The
wrapper refuses if any cleared variable is still set or diagnostics are
on. It sets `PSModulePath` to `$PSHOME\Modules` and
`System32\WindowsPowerShell\v1.0\Modules`, sets `PATH` to System32,
`Wbem`, Windows PowerShell and `$PSHOME`, and changes to `$PSHOME`.
Module autoload therefore cannot reach a user-writable directory. The
wrapper then runs the exact generated line, embedded as a quoted literal,
preserving its pins, token checks, markers and DNS watchdog. Because the
session is non-interactive, any prompt fails instead of waiting. The
wrapper refuses a UAC approval more than 10 minutes late on the
`GetTickCount64` clock (`ERR_G3_LAUNCH_STALE`).

The wrapper creates `D:\ArxcovoData\g3\<attempt>\scratch\launch\<launch>.markers`
exclusively. The file is owned by Administrators, has a protected DACL
with full control for SYSTEM and Administrators only, and gives the
owner read access. A Medium process cannot create a file owned by
Administrators, so `Watch` refuses evidence with any other owner or any
write grant to another principal (`ERR_G3_EVIDENCE`). The first line
records the wrapper's process ID, start time and launch ID. Then come
only the `G3_*` lines from the command (`G3_VOLUMES_READY`,
`G3_DNS_ENTERED expiry=…`, `G3_DNS_RESTORE_<status>`, `G3_DNS_SETTLED`),
then `G3_LAUNCH_EXIT OK` or the `ERR_` code. Progress text with private
paths stays in the elevated window.

Owner and Restore share an elevated class lock, `scratch\launch\g3-owner.lock`.
The wrapper holds it with no sharing for its whole life. A second
Owner-class session refuses with `ERR_G3_LAUNCH_BUSY` before running
anything. The Medium launcher also holds `launcher.lock` from its checks
until the wrapper starts, which covers a pending UAC prompt. The `Owner`
command keeps itself alive between markers. It waits up to 30 minutes
for `G3_AGENT_READY` and up to 190 minutes for the TEST end marker, with
no console input. `Watch` returns when the marker appears. It fails with
the logged `ERR_` code if the session exits without it,
`ERR_G3_LAUNCH_LOST` if that exact process (the recorded ID and start
time) is gone without an exit line, and `ERR_G3_LAUNCH_TIMEOUT`
otherwise. An unreadable process state counts as still running.

The agent runs these lines in its Medium console, after `Prepare` and the
release and input copies:

```powershell
$owner = .\scripts\g3-stage\g3-stage.ps1 -Action Prepare -Attempt $attempt -LayoutSha256 $layoutSha256 -SourceLayout $sourceLayout -SourceTestInputs $sourceTestInputs
# Copy and verify the release binaries and inputs here.
.\scripts\g3-stage\g3-launch.ps1 -Action Owner -Attempt $attempt -LayoutSha256 $layoutSha256 -ExpectedCommand $owner
# Prints G3_LAUNCH_PENDING launch=<id> before the UAC prompt, then G3_LAUNCH_STARTED launch=<id>.
$launch = '<id printed above>'
$watch = @{ Attempt = $attempt; LayoutSha256 = $layoutSha256; Launch = $launch }
.\scripts\g3-stage\g3-launch.ps1 -Action Watch @watch -Marker G3_VOLUMES_READY -TimeoutSeconds 7200
# Step 3: run the generated Stage command and require G3_AGENT_READY.
.\scripts\g3-stage\g3-launch.ps1 -Action Watch @watch -Marker G3_DNS_ENTERED -TimeoutSeconds 2100
# Step 5: run the generated Test command at the owner console.
.\scripts\g3-stage\g3-launch.ps1 -Action Watch @watch -Marker G3_DNS_SETTLED -TimeoutSeconds 12000
.\scripts\g3-stage\g3-launch.ps1 -Action Watch @watch -Marker G3_LAUNCH_EXIT -TimeoutSeconds 120
```

A denied or dismissed UAC prompt returns `ERR_G3_UAC_DENIED` and leaves
no elevated process. `ERR_G3_LAUNCH_FAILED` and `ERR_G3_LAUNCH_NO_START`
also mean nothing ran the command. Retry `-Action Owner` only after
checking that `private\owner.claim` is absent. If it exists, the attempt
is consumed. If a watch reports `ERR_G3_LAUNCH_LOST` after
`G3_DNS_ENTERED`, recover with one more click:

```powershell
# Run the generated Status and Recover commands from private\commands.json first.
.\scripts\g3-stage\g3-launch.ps1 -Action Restore -Attempt $attempt -LayoutSha256 $layoutSha256
$watch.Launch = '<id printed by the Restore launch>'
.\scripts\g3-stage\g3-launch.ps1 -Action Watch @watch -Marker G3_DNS_SETTLED -TimeoutSeconds 1800
```

`Restore` refuses while any earlier Owner or Restore launch has no
authenticated exit and its recorded process ID and start time still
match a live process, or when that is unproven (`ERR_G3_LAUNCH_ACTIVE`,
`ERR_G3_LAUNCH_INCONCLUSIVE`). It also refuses before `Recover` has written
`test-ended.json` (`ERR_G3_RECOVER_FIRST`), and unless the regenerated
`Status` reports `Absent` at Medium (`ERR_G3_TEST_EXIT_UNCONFIRMED`). In
the elevated session, the Restore wrapper must also take the Owner-class
lock. The kernel releases that lock only when the earlier Owner process
has ended.

Launch the agent's other commands (`Stage`, `Test`, `Status`, `Recover`)
in clean Medium consoles from `private\commands.json`. Inside `Test`, the
pinned qualifier receives `--full-test`, the absolute enrollment path and
the absolute path to a freshly created
`test\full-test-<yyyyMMdd-HHmmssZ>-<8 hex digits>` directory.

- If the owner command stops before DNS entry starts, there is no DNS change to restore. If it stops during entry and the outcome is unclear, check the exact watchdog and private backup receipt. The helper can have written the backup before printing `G3_DNS_ENTERED`.
- If TEST is still unclaimed at the recorded expiry minus 150 minutes, the admission window has closed. Run `Status` and, once it reports `Absent`, run `Recover` so the elevated owner session can restore early. If that session was lost, use the click-only `Restore` launch after recovery.
- A reboot during steps 2–7 detaches the VHDXs. The watchdog's boot trigger covers DNS recovery if the window was opened. Treat the attempt as consumed. Confirm the resolver baseline, then have the owner reconcile the exact new backings and receipts before allocating a fresh attempt.

```powershell
.\scripts\g3-stage\g3-stage.ps1 -Action Prepare -Attempt $attempt -LayoutSha256 $layoutSha256 -SourceLayout $sourceLayout -SourceTestInputs $sourceTestInputs
```

The helper checks port the M4 owner's extent, allocation, held-path and Medium-token checks. The TEST and DNS ports use the reviewed Option B1 and M4 watchdog baselines recorded under “Re-check 9” in the [progress log](PROGRESS.md). This G3 port requires its own independent review before hardware use. Its targets derive only from the new namespace. The frozen M4 sheet, existing VMs, their hypervisor settings, Lab Manager, the G2 dashboard and SharedAccess/ICS are outside the run.

## Before PR 4: open qualification and VM creation

Open egress, route drift, host-port fixture delivery and VM creation are
**unverified on real hardware**. Use the port-free open dossier for
production bootstrap. The separate qualification-owned host-port trial
can run in this session if its inputs and fresh workspace are ready.

Proceed on the same boot and owner logon after step 7 and independent TEST seal review. First prove TEST reselection passes against the restored resolver state with the pinned release. If it fails, resolve the DNS revalidation issue before collecting Docker. TEST and Docker both require **contract 5**, an explicit `aggregate_backing_cap_bytes: 289910292480` in the selected `test_qualification` runtime profile, matching release images, native zero exit and reviewed marker-last seals. [Backing-cap contract](adr/0085-g3-qualification-backing-cap.md)

| Review item | Pin and observe |
|---|---|
| Release and TEST selection | Pin the TEST enrollment, exact dossier root, seal digest, scope, release daemon/qualifier and live store identity. Capture the TEST wrapper result, native marker, resource and witness outcomes, process release and restored DNS proof. Seal selection requires the same boot and current owner token. |
| QEMU, policy and host inputs | Independently review the protected `11.1.3-arx-egress-3` copy. Check stock and patched receipts, exact manifests, executable and helper lengths/digests and byte-identical initial firmware roles. Bind the runtime policy, topology, fixture network profile and canonical origin profile. |
| Docker fixture and observer | Pin the reviewed standalone qcow2, root-capable fixture and benign digest-pinned container, probe, exact receiver inventory and signer public key. Keep the signer private off host. Hold the empty mailbox on D: and `docker-trial` under the recipe root, separate from the D: evidence and production ledger. Record valid signed arm/capture files, matching request bytes, positive TCP/UDP/DNS controls, zero forbidden arrivals, IPv6/ICMP refusal and closure of established flows after controlled drift. |
| Compose dependency closure | Pin the ARXCOMPOSE medium, closure review, Docker and Ubuntu keyrings and signed metadata, web package metadata, installed base inventory, Docker fingerprint and exact package versions, byte lengths and digests. Re-measure the recipe volume's 133 GiB free floor and D: external-write reserve. If the recipe volume is short, stop, preserve all data, and ask the coordinator. |
| Docker dossier and foreground selection | Use the same release and production store, contract 5, and a new empty D: evidence directory. Require stopped foreground store and the independently observed native Docker run, cleanup and passed seal. Independently review the separate static versus restricted TEST comparison, bind both seal digests, policy, recipe and patched QEMU, and pin the comparison in a fresh runtime enrollment. Keep the collection enrollment and dossier in original custody. |

1. The owner enumerates the downstream LANs on the controlled router, including
   default-route networks and more-specific subnets behind supernets.
   Approve the exact local router readback, drift and reversal commands
   for that device before starting. Router administration uses the router's
   own admin access. The drift must change the effective uplink route as
   observed by Windows and retire the qualifier's original watch. A
   router-side change invisible to Windows cannot supply this evidence.
   For conditional Windows elevation, use the click-only
   [route-drift launch](dev-host-setup.md#conditional-windows-route-drift-uac).
   Redo enrollment and qualification whenever the router changes.
2. Follow the [protected patched-bundle commands](docker-qualification.md#prepare-a-separately-protected-bundle-copy)
   (**owner UAC** for the copy and ACL block), then the
   [open enrollment](docker-qualification.md#open-mode-enrollment).
   Use the post-PR 3 Compose recipe digest and its regenerated signed
   closure review. Recheck same-boot TEST selection after DNS restoration.
   Measure the topology from the non-elevated owner shell using the
   verified `$qualifier` from the pinned release. Elevated and impersonated
   tokens are refused. Use the exact enrolled `$policy` and
   `$fixtureNetworkProfile` files and a fresh absolute `$topologyOut` path
   in an existing owner-private directory below the D: drive root. Use no
   `..`, `\\?\` prefix or junction parent.

   ```powershell
   & $qualifier --measure-topology $policy $fixtureNetworkProfile $topologyOut
   ```

   On zero exit, copy the printed `sha256=` digest and `size=` byte count to
   `topology.sha256` and `topology.size` in the private Docker enrollment.
   Set `topology.path` to `$topologyOut`. Full Docker qualification
   re-measures the live topology and compares it with that file.
3. Run the [hash-checked `--full-docker` command](docker-qualification.md#run-and-review)
   at Medium with the port-free enrollment and a fresh evidence root. Run
   the [observer and guest commands](docker-qualification.md#open-fixture-tooling)
   in the signed mailbox protocol. Require zero qualifier exit and a
   reviewed, settled seal. Generate and pin the v2 receipt. Before a
   second Docker run for host-port evidence, confirm the first workspace
   has settled and recheck the 133 GiB free-space floor on the recipe
   volume. If space is short, stop and ask the coordinator. Keep all
   evidence, workspaces and other files in place. Once the floor is met,
   repeat the topology measurement and Docker run with the host-port
   policy and its own pins and fresh roots.
4. Start the non-elevated foreground with the
   [port-free dossier and MCP bootstrap calls](static-vm-acceptance.md#select-the-qualified-egress-mode).
   Create the stopped `arx-main-web` VM. Keep publishing off.

## After PR 4: Calm Life workload acceptance

The registry pull, live workload, backup and offline restore are
**unverified on real hardware**. Before PR 4, production refuses any
host-port policy with `HostPortUnheld`, including one that passed the
fixture trial.

Use the reviewed PR 4 release and registry setup commands. Check the
complete TEST and host-port Docker qualification chain against that
release and its current boot and logon. Rerun qualification when the
earlier release pins or boot differ. Enroll the host-port dossier for
`open` and use the [Calm Life release draft](static-vm-acceptance.md#g3-calm-life-release-draft).

For the direct origin TLS probe send exactly one `CF-Connecting-IP`
header, use the enrolled HTTP Host and receipt SNI, and check the pinned
CA and marker with no proxy or redirect. Record the healthy service,
default-unpublished status, settled on-demand backup and separate
[verified offline restore](static-vm-acceptance.md#verify-one-settled-backup-offline-for-g3).
Keep source files, destination and main VM disjoint.
