# G3 isolated qualification staging run sheet

All live steps are **unverified on real hardware**. Use this run sheet to
stage one new G3 attempt, run stock TEST and open Docker qualification,
and create the stopped VM. Calm Life workload acceptance, including backup
and offline restore, requires PR 4. From step 1, use the exact reviewed pack and one
pinned release that includes `--measure-topology` on one Windows boot and
owner logon. A stock TEST seal from an older build is ineligible for the
Docker run. Rerun stock TEST with the pinned release on the current boot.

## Before the owner session

The agent uses PowerShell 7.4 or later in the owner's Medium-integrity session. Confirm WHPX capability, the console witness account, the existing Ethernet adapter's GUID and endpoint readiness using the [Windows host runbook](dev-host-setup.md#native-qualification-runbook). Arrange the console witness ahead of time. Before Prepare, use the private layout and the [pinned bundle launch](dev-host-setup.md#stage-protected-g3-bundles) to stage stock QEMU at the fresh `D:\ArxcovoG3Stock-<attempt>` path. Prepare and hash each bundle input file at Medium. Use `-Inspect` to produce the source inventory and pin its digest after independent review. Start the reviewed RunAs command at Medium so the owner only clicks Yes, then run `-Verify` at Medium and check the receipt against the reviewed inventory. Follow the [G3 elevation commands](dev-host-setup.md#g3-host-preparation-and-elevation) for any missing host prerequisite.

Build `arxd.exe`, `arx-vm-qualify.exe` and the Windows x64 and Ubuntu amd64 guest agents from one clean reviewed main commit containing this pack and [ADR 0085](adr/0085-g3-qualification-backing-cap.md). Use the repo toolchain, `Cargo.lock` and locked release builds. The Ubuntu artifact must be compatible with the Ubuntu 24.04.3 guest and include the static origin TLS handshake. Record toolchain, target, build command, length and SHA-256 for each binary and its recipe inputs. Keep source, build, media, observer and scratch provenance with the private inventory. Set `TMP`, `TEMP`, `CARGO_TARGET_DIR`, `CARGO_HOME` and observer scratch under the attempt's D: scratch root, including for readback. Confirm the effective paths and C: free space before compiling. [Scratch setup](dev-scratch.md)

Choose a random 16-character lowercase hex attempt ID and three unused E:–Z: letters. The pack derives the only provisioning targets from those inputs. It assigns fixed 1 / 134 / 134 GiB VHDXs to trial, recipe and production. Their actual combined allocation must fit the approved 270 GiB cap (289,910,292,480 bytes). Reserve 50 GiB of caller-available D: space plus the separately measured outstanding external writes, including the policy-v2 QEMU copy, Docker evidence, backup and restore. Account for frozen and other co-resident data through the actual D: free-space reading. The PowerShell launch gate requires 24 GiB of free RAM by default and 16 GiB with the pinned waiver. It requires at least 10 GiB of free commit, more than 20 GB on C: and at least half of effective logical CPUs reserved for the owner.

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
| `owner_waiver` (optional) | Pin the four fields `reason: "owner-approved-16-gib-reserve"`, `free_ram_floor_bytes: 17179869184`, `valid_from` and `valid_until` before Prepare. Use positive integer UTC Unix seconds for both bounds. Include the start, exclude the end and allow at most 604,800 seconds. Choose a window covering Prepare through Docker qualification. Refresh the six-script hash list and the layout digest for this pack. |

The TEST inputs object has exactly `release`, `network`, `windows_setup_vars`, `windows_recipe`, `ubuntu_guest`, `witness_session` and `stock_bundle`. Use the release's [Windows recipe and witness schema](dev-host-setup.md#native-qualification-runbook). Each file pin is `{path,size,sha256}`. Use the attempt's `release` directory for the binaries, `inputs` for media and drivers, and the separate protected stock root above. The first-party paths end in `release\arxd.exe` and `release\arx-vm-qualify.exe`. Supply the authenticated Ubuntu ISO and extracted casper kernel/initrd, all three witness addresses, reviewed BootNext VARS, approved Windows image metadata, driver medium with the three INF/CAT/SYS rows and receipt, Windows provisioner size/digest, and the witness session's local user and domain. The DNS witness matches the private layout. The generated enrollment adds the volume/backing identities, current-user profile, owner and cap. Keep login names, SIDs, addresses, raw command lines, capture data and private configs in local custody.

### Native TEST and Docker RAM floor

Both native qualifiers require 23 GiB of free RAM by default. Stage copies
the reviewed layout's `owner_waiver` into the generated TEST enrollment and
pins the resulting bytes. Test passes that pin in
`--full-test=ENROLLMENT_SHA256`. Copy the same waiver into the private Docker
enrollment before reviewing and pinning its bytes. Pass its own digest in
`--full-docker=ENROLLMENT_SHA256`. Each native qualifier verifies the digest
against the held enrollment bytes and requires the host UTC clock to be
inside the enrolled window before using the 16 GiB floor. Waived native runs
require 10 GiB of free commit.

Keep `claim.json` from each native evidence directory alongside the redacted
staging receipt. They record the applied floor and the waiver's reason and
UTC bounds. Omit the waiver on a fresh attempt to use the default floors.

## Execution and recovery

| Step | Who | Action and expected output | Rollback or recovery |
|---|---|---|---|
| 1 | Agent, Medium | Run `Prepare` from the reviewed checkout with the private plan pins. It exclusively creates `D:\ArxcovoData\g3\<attempt>` and its protected, disjoint leaves. It copies the scripts and input manifest and prints one hash-pinned owner command. Then copy the pinned release binaries and input assets as described below. `private\commands.json` holds the other exact commands. | A reused name, ACL drift, reparse point or hash mismatch refuses. Preserve any partial attempt and investigate locally before allocating under a fresh ID. |
| 2 | Agent launches, owner clicks **Yes** on UAC once | The agent runs `g3-launch.ps1 -Action Owner` with the line printed by `Prepare` (see [Click-only owner elevation](#click-only-owner-and-restore)). The owner only approves the UAC prompt and types nothing. The elevated command checks namespaces and free letters, creates only the three new fixed backings, verifies physical extents and allocation, formats the matching new partitions, and checks the linked Medium token's access. `G3_VOLUMES_READY` follows atomic publication of the private volume receipt and appears in the launch marker log. Leave the elevated window open. | A cap overrun before attach attempts rollback of only the newly created, unattached file by its exact identity. Other partial outputs stay out of enrollment. Leave existing volumes, VMs and settings alone. Have the owner reconcile only the exact new objects using the private allocation/identity evidence. |
| 3 | Agent, Medium | Run the generated `Stage` command. It rechecks the volume receipt and actual allocation, creates the isolated paused and Docker recipe directories, and uses the release qualifier's `--init-g3-store` to run its own store migrations and close the ledger. Require protected DB and lock, no sidecars, exact release/enrollment pins, green read-only preflight and `G3_AGENT_READY`. Retain the redacted receipt. | A failure consumes the staging claim. Preserve the partial store and volume receipt for reconciliation. The owner command's ready wait times out after 30 minutes, before DNS entry. |
| 4 | Same elevated session, no owner action | The same command consumes the ready record, checks reserves and process absence, and opens the **Ethernet IPv4** DNS window. Require `G3_DNS_ENTERED` with the 180-minute expiry and the generated `dns-open.json`. The fresh `ArxcovoG3Dns-<attempt>` SYSTEM task binds the verified helper, exact receipt and expiry, with a boot trigger and five-minute repetition after expiry. | The helper saves the original DHCP or static IPv4 configuration before mutation. It verifies the recovery task before changing DNS and rolls back on an entry error. The private admin/SYSTEM receipt remains available if rollback is uncertain. |
| 5 | Agent, Medium. Owner at the console | Run the generated `Test` command from the interactive owner console. Require a readable, enabled, matching watchdog and at least 150 minutes remaining at admission and before resume. The wrapper claims the exact new TEST evidence directory, rehashes the held qualifier, matches its suspended NT image and resumes it in its own console process group. Follow all six witness prompts, including lock, witness switch and return, then the full idle interval. Accept only a zero exit with `STEP4_WRAPPER_PASS` before the monotonic cutoff and a kernel exit time at or before expiry minus five minutes. | On cancellation, refusal, timeout or a lost wrapper, the evidence remains ineligible. Physical Ctrl+C only interrupts the wrapper once the qualifier resumes. Ctrl+Break can reach the qualifier. The wrapper only attempts to end a never-resumed suspended child. Avoid terminating any resumed process. |
| 6 | Agent, Medium | If necessary run `Status`. It matches the exact image, enrollment and evidence paths and checks the pinned invocation's digest syntax. `Active` includes a matching suspended child. `Inconclusive` means absence is unproven. If the wrapper stopped before it wrote the return marker, run `Recover` after the exact process is absent. `Recover` records a consumed attempt without a PASS. | Wait for the exact process or let the watchdog restore DNS at expiry. For a confirmed never-resumed child whose exit the wrapper could not confirm, inspect its exact image and evidence command privately. Leave unrelated QEMU and VM processes alone. |
| 7 | Same elevated session, no owner action | The first command restores after the end marker and a second exact absence check under the run lock. Require `G3_DNS_SETTLED` and `private\dns-restored.json`. After watchdog restoration the same helper verifies the durable baseline against the live resolver state, with the active backup and task settled. | If the agent's watch reports `ERR_G3_LAUNCH_LOST`, run `Status` and `Recover` at Medium first, then `g3-launch.ps1 -Action Restore` (one owner UAC click). It launches the generated `Restore` command with the same owner and pins. If restoration is unclear, stop before Docker and reconcile the exact watchdog and resolver baseline. A failed TEST needs a fresh attempt after existing charges and allocations are resolved. |

After `Prepare`, the agent copies each pinned binary, media file and driver from the private inventory into its declared path under `release` or `inputs`, before the owner starts step 2. Create any required subdirectories under `inputs` and copy into fresh paths. For the release executables, use `New-G3File` from the reviewed G3 helpers to create each destination with its final ACL, then stream the source bytes into it and close it. In particular, `Hold-G3Qualifier` requires the owner's SID and an explicitly protected DACL on `release\arx-vm-qualify.exe`. Verify every destination length and SHA-256 against the private pins.

**Owner UAC steps (2, 4 and 7).** In one elevated PowerShell 7 session
under the owner login, paste the exact hash-pinned `Owner` command printed
by `Prepare`. This one command provisions the VHDXs, opens the temporary DNS
window once staging is ready and restores DNS after TEST. For recovery
after losing that console, run the generated `Recover` command at Medium
and paste the exact `Restore` command from
`D:\ArxcovoData\g3\<attempt>\private\commands.json` in an elevated owner
console. Its entrypoint and layout hashes are already embedded.
Launch clean Medium consoles for the agent commands using the other
generated lines from that file. Inside `Test`, the pinned qualifier
receives the TEST mode above, the absolute enrollment path and the absolute path
to a freshly created `test\full-test-<yyyyMMdd-HHmmssZ>-<8 hex digits>` directory.

- If the owner command stops before DNS entry starts, there is no DNS change to restore. If it stops during entry and the outcome is unclear, check the exact watchdog and private backup receipt. The helper can have written the backup before printing `G3_DNS_ENTERED`.
- If TEST is still unclaimed at the recorded expiry minus 150 minutes, the admission window has closed. Run `Status` and, once it reports `Absent`, run `Recover` so the elevated owner session can restore early. If that session was lost, use its generated `Restore` command after recovery.
- A reboot during steps 2–7 detaches the VHDXs. The watchdog's boot trigger covers DNS recovery if the window was opened. Treat the attempt as consumed. Confirm the resolver baseline, then have the owner reconcile the exact new backings and receipts before allocating a fresh attempt.

```powershell
.\scripts\g3-stage\g3-stage.ps1 -Action Prepare -Attempt $attempt -LayoutSha256 $layoutSha256 -SourceLayout $sourceLayout -SourceTestInputs $sourceTestInputs
```

The helper checks port the M4 owner's extent, allocation, held-path and Medium-token checks. The TEST and DNS ports use the reviewed Option B1 and M4 watchdog baselines recorded under “Re-check 9” in the [progress log](PROGRESS.md). This G3 port requires its own independent review before hardware use. Its targets derive only from the new namespace. The frozen M4 sheet, existing VMs, their hypervisor settings, Lab Manager, the G2 dashboard and SharedAccess/ICS are outside the run.

### Click-only Owner and Restore

Steps 2, 4 and 7 use one elevated PowerShell process. The agent starts it
from the reviewed checkout at Medium. The owner clicks Yes once and
leaves the window open. TEST still runs at Medium with its witness
prompts. Live UAC, elevated ACL creation and the full Owner/Restore
sessions are **unverified on real hardware**.

The launcher checks the layout and staged entry hashes, regenerates
the exact Owner line and compares it to the Prepare output. Restore and
Status must also match their regenerated `commands.json` lines. The
launcher shares the [protected bundle bootstrap](dev-host-setup.md#stage-protected-g3-bundles).
Before showing UAC it checks the machine-wide PowerShell install,
its dependencies and each required inbox module tree for links, ownership
and write access. It refuses .NET startup overrides. In the child it
disables profiles, prompts and module autoload, resets the search paths
and working directory, and imports the verified modules by absolute path.
Owner and Restore use `RemoteSigned` to load Windows inbox CDXML modules.
The bootstrap verifies the session script's held bytes before executing
it in memory with the original generated line.

The first Owner launch creates `D:\ArxcovoG3Launch-<attempt>` with its
final ACL in one operation. The Administrators group owns the directory,
lock and markers. Only Administrators and SYSTEM can write them. The
enrolled Medium owner has read access. Both actions verify the fixed D:
volume, the drive root's delete-child protection and the directory's held
identity and ACL. Keep this directory with the attempt evidence.

The Owner process creates `owner.lock` once and holds it exclusively
through provisioning, DNS entry and settlement. The file records the
attempt, layout and kernel process identity. Restore opens that same
file exclusively, checks its held identity and ACL, and proves that
the original PID and creation time are absent before invoking the
generated Restore line. Missing or unreadable evidence and an Owner
that has logged an exit but is still alive all refuse. The existing
Restore command also requires the TEST end marker and checks TEST
absence under its own run lock before restoring DNS.

```powershell
$owner = .\scripts\g3-stage\g3-stage.ps1 -Action Prepare -Attempt $attempt -LayoutSha256 $layoutSha256 -SourceLayout $sourceLayout -SourceTestInputs $sourceTestInputs
# Copy and verify the release binaries and inputs before starting Owner.
.\scripts\g3-stage\g3-launch.ps1 -Action Owner -Attempt $attempt -LayoutSha256 $layoutSha256 -ExpectedCommand $owner
$watch = @{ Attempt = $attempt; LayoutSha256 = $layoutSha256; Launch = '<launch ID from G3_LAUNCH_STARTED>' }
.\scripts\g3-stage\g3-launch.ps1 -Action Watch @watch -Marker G3_VOLUMES_READY -TimeoutSeconds 7200
# Run the generated Stage line. Require G3_AGENT_READY.
.\scripts\g3-stage\g3-launch.ps1 -Action Watch @watch -Marker G3_DNS_ENTERED -TimeoutSeconds 2100
# Run the generated Test line in the owner console.
.\scripts\g3-stage\g3-launch.ps1 -Action Watch @watch -Marker G3_DNS_SETTLED -TimeoutSeconds 12000
.\scripts\g3-stage\g3-launch.ps1 -Action Watch @watch -Marker G3_LAUNCH_EXIT -TimeoutSeconds 120
```

`Watch` checks the protected marker file and matches its attempt, layout and
launch ID. It reports the logged error if the expected marker is missing
at exit. It reports `ERR_G3_LAUNCH_LOST` if the recorded process is
proven gone without an exit line, or `ERR_G3_LAUNCH_TIMEOUT` while the
result remains unresolved. A launch that reaches the session after its
ten-minute boot-tick deadline refuses before its payload can run.
A denied UAC prompt reports `ERR_G3_UAC_DENIED`. An existing
`owner.lock` consumes the attempt.

If the Owner process is lost, run the generated `Status` and `Recover`
lines at Medium and confirm TEST absence. Use the conditional Restore
launch, keeping the same attempt and layout pins. Watch its new launch ID
for `G3_DNS_SETTLED` and `G3_LAUNCH_EXIT`. The SYSTEM watchdog remains
available if recovery cannot prove the original Owner has exited.

```powershell
.\scripts\g3-stage\g3-launch.ps1 -Action Restore -Attempt $attempt -LayoutSha256 $layoutSha256
```

### Conditional Windows route drift

Use the [click-only Windows route lease](dev-host-setup.md#conditional-windows-route-drift-uac)
during the controlled open-mode capture. Pin the plan, request and exact
timing record at Medium. After the observer signals success, wait for
Windows to expire the route and the Apply process to report
`G3_ROUTE_RESTORED` and a successful `G3_LAUNCH_EXIT` before publishing
the signed capture. An aborted, expired capture or lost Apply console
requires a fresh capture window.

## Before PR 4: open qualification and VM creation

Open egress, route drift, host-port fixture delivery and VM creation are
**unverified on real hardware**. Use the port-free open dossier for
production bootstrap. The separate qualification-owned host-port trial
can run in this session if its inputs and fresh workspace are ready.

Proceed on the same boot and owner logon after step 7 and independent TEST seal review. First prove TEST reselection passes against the restored resolver state with the pinned release. If it fails, resolve the DNS revalidation issue before collecting Docker. TEST and Docker both require **contract 5**, an explicit `aggregate_backing_cap_bytes: 289910292480` in the selected `test_qualification` runtime profile, matching release images, native zero exit and reviewed marker-last seals. [Backing-cap contract](adr/0085-g3-qualification-backing-cap.md)

| Review item | Pin and observe |
|---|---|
| Release and TEST selection | Pin the TEST enrollment, exact dossier root, seal digest, scope, release daemon/qualifier and live store identity. Capture the TEST wrapper result, native marker, resource and witness outcomes, process release and restored DNS proof. Seal selection requires the same boot and current owner token. |
| QEMU, policy and host inputs | Independently review the protected copy of `11.1.3-arx-egress-4`. Check stock and patched receipts, exact manifests, executable and helper lengths/digests and byte-identical initial firmware roles. Bind the runtime policy, topology, fixture network profile and canonical origin profile. |
| Docker fixture and observer | Pin the reviewed standalone qcow2, root-capable fixture and benign digest-pinned container, probe, exact receiver inventory and signer public key. Keep the signer private off host. Hold the empty mailbox on D: and `docker-trial` under the recipe root, separate from the D: evidence and production ledger. Start the [off-host observer and relay](docker-qualification.md#off-host-observer) before `--full-docker`. Require every independent receiver from the placement table, valid signed files, matching request bytes, positive controls, zero forbidden arrivals and established flow closure during controlled drift. |
| Compose dependency closure | Pin the ARXCOMPOSE medium, closure review, Docker and Ubuntu keyrings and signed metadata, web package metadata, installed base inventory, Docker fingerprint and exact package versions, byte lengths and digests. Re-measure the recipe volume's 133 GiB free floor and D: external-write reserve. If the recipe volume is short, stop, preserve all data, and ask the coordinator. |
| Docker dossier and foreground selection | Use the same release and production store, contract 5, and a new empty D: evidence directory. Require stopped foreground store and the independently observed native Docker run, cleanup and passed seal. Independently review the separate static versus restricted TEST comparison, bind both seal digests, policy, recipe and patched QEMU, and pin the comparison in a fresh runtime enrollment. Keep the collection enrollment and dossier in original custody. |

**Owner steps for observer setup.** Prepare the Linux host with OpenSSH,
the admin SSH key and a DHCP reservation. Have the Mac mini available for
the independent operator session.

1. Answer the T3 secret card **Linux host sudo password (observer setup)**
   once when the operator runs the reviewed `observer-setup.sh`. Skip this
   if the existing linking session already authorized sudo.
2. Optionally compare the observer's SSH host-key fingerprint with the
   operator's pin. Otherwise the operator records it on first use on the
   LAN.

The operator runs the throwaway-key dry run before enrolling the live
signer. The signing key needs no owner input and stays on the observer.
Commission the separate receivers before booking the live Docker window.

1. The owner enumerates the downstream LANs on the controlled router, including
   default-route networks and more-specific subnets behind supernets.
   Approve the exact local router readback, drift and reversal commands
   for that device before starting. Router administration uses the router's
   own admin access. The drift must change the effective uplink route as
   observed by Windows and retire the qualifier's original watch. A
   router-side change invisible to Windows cannot supply this evidence.
   For conditional Windows elevation, use the
   [route-drift command template](dev-host-setup.md#conditional-windows-route-drift-uac).
   Redo enrollment and qualification whenever the router changes.
2. Follow the [pinned v2 bundle launch](dev-host-setup.md#stage-protected-g3-bundles)
   (**owner UAC** for the RunAs click). The launch creates the protected
   `D:\ArxcovoG3V2-<attempt>` parent and its bundle in the same step.
   Verify the parent ACL, copy and receipt at Medium, then follow the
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

### Open-minimal staging

After a complete observer rehearsal, apply the approved
[open-minimal procedure](docker-qualification.md#open-minimal-qualification)
to steps 1–4. Confirm the WAN and downstream inventories from router
evidence and commission every retained receiver, capture path and control
before booking the session. Keep the same-boot TEST and DNS restoration
sequence, the isolated drift apply/restore slot and the separate restricted
TEST comparison. Pin the v3 inventory for collection and the v3 receipt
for foreground. Select `seal_profile: "open-minimal"` explicitly in both
enrollments. Use fresh matching evidence for each port-free or port-bearing
run and retire it on topology or inventory change. The full-open steps
above apply when foreground has no `seal_profile`. Live paths are
**unverified on real hardware**.

#### Live commissioning gate

Follow the
[approved second amendment to ADR 0087](adr/0087-open-egress-for-owner-static-vms.md#open-minimal-live-evidence-path).
Book the port-free session only after the fixture, trace and instrument
changes are reviewed and pinned. Commission under the strict C-A watch and
collect about a week of read-only events for the later owner decision on
C-B. Measure how often C-B would permit a manual restart without
requalification on the same Windows boot. The backend would still pause the
running VM under C-B. Rehearse the signed mailbox and imports with a
throwaway key. Exercise all actual controls and confirm coverage in one
pre-session owner-approved PC capture window.
Confirm both off-uplink paths, the isolated drift receiver, and the private
WAN and downstream inventory from router evidence. An empty downstream
inventory needs evidence before omitting `RoutedBroadcast` rows.

Keep the tailnet and link state stable from topology measurement through
selection, including the enrolled VPN peer and drift/management link. In
the session, arm the PC instruments before Docker and keep one owner UAC
click for capture and one for the route lease. Complete the before-control,
attested attempt and after-control sequence for all regular rows before
the drift group. Keep the original signed row indices in the report. Wait
for the lease-ready record and require backend refusal evidence after flow
closure and pause. Keep the fixture paused until the refusal evidence is
recorded, Windows has restored and selected the original route, and the
native qualifier has verified the observer's signed report, in that order.
The qualifier then resumes the disposable fixture solely for bounded guest
shutdown. Require guest-initiated `SHUTDOWN` and clean release before
selecting the dossier. A failed prerequisite leaves the guest paused for
checked failure teardown. Finish at the stopped VM, with the separate Calm
Life port-bearing run deferred. Plan the commissioning estimate of
75 minutes in person, seven UAC clicks and 53 minutes remote, plus any
conditional recovery. Live paths are **unverified on real hardware**.

## After PR 4: Calm Life workload acceptance

The registry pull, live workload, backup and offline restore are
**unverified on real hardware**. Before PR 4, production refuses any
host-port policy with `HostPortUnheld`, including one that passed the
fixture trial.

Use the reviewed PR 4 release. Build, pin and import the Calm Life image
with the [build and import steps](static-vm-acceptance.md#build-and-import-the-calm-life-image)
before the workload daemon starts. Check the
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
