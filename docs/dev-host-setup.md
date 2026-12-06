# Windows development host: one-time owner checklist

Status: the 2026-11-23 owner update supersedes the separate-account checklist for this PC; the 2026-12-06 owner-account policy supersedes any remaining dedicated build-account setup requirement ([ADR 0094](adr/0094-installing-owner-execution-accounts.md)). Use the eligible installing owner's own login. No administrator changes or real VM tests have been performed by agents. Complete the host prerequisites below before milestone 4 VM acceptance. Keep the existing Lab Manager installation, state and `agent-windows-test` VM untouched.

## Owner update 2026-11-23 (historical local host facts; see current policy above)

Relayed by the babysitter on the owner's behalf.

- **Execution account.** The owner's current login is the Windows host execution account, using ADR 0029 `current_user` execution. Elevated, admin and SYSTEM tokens are still refused. No separate Windows host build account is created or required. Agents may create guest OS users inside VMs.
- **Scoped install permission.** Agents verify the M4 host prerequisites read-only first. If something is missing, they may install or enable only: Windows Hypervisor Platform/WHPX, QEMU, and the `D:\ArxcovoData` disk cap and reserve settings.
  - An interactive UAC step is recorded here with its exact command and asked of the owner once.
  - Existing VMs, including Hyper-V `agent-windows-test`, and their hypervisor settings are never touched, stopped or reconfigured; changes are additive only.
  - `D:\Code\LabManager` and its installed app and state stay untouched.
- **Read-only verification, 2026-11-23, by the coordinator:**

  | Check | Result |
  | --- | --- |
  | Login | `azuread\<owner>`. UAC-filtered: medium integrity, `BUILTIN\Administrators` deny-only, not elevated. Compatible with `current_user` execution. |
  | Hypervisor | `HypervisorPresent=True`. `WinHvPlatform.dll` and `WinHvEmulation.dll` are present. `WHvGetCapability(HypervisorPresent)` returns 1, and the feature mask is `0x2FF`. **WHPX is usable from this login.** The optional-feature state query needs elevation and was not run. |
  | QEMU | **Not found** on PATH or in the common install directories checked. The only `qemu-img.exe` on PATH belongs to the Android SDK emulator and is unrelated. A QEMU/WHPX boot is **unverified on real hardware**. That was the state at the time of the read-only check; see the QEMU install below. |
  | Data folder | `D:\ArxcovoData` exists. Free space: C: 600.9 GB, D: 1569.3 GB. |
  | CPU and RAM | 16 logical CPUs, 61.6 GB RAM. |

  The disk cap and owner reserve are not yet configured.

- **QEMU install, 2026-11-23.**
  - The Windows x64 pin `qemu-11.1.3-windows-x64` identifies the portable local build at `D:\ArxcovoData\qemu\11.1.3`. It was built from signed QEMU 11.1.3 sources with MSYS2 UCRT64 and `--enable-whpx`. [ADR 0054](adr/0054-m4-dedicated-windows-runtime.md#amendment-2026-11-23--reviewed-local-qemu-1113-windows-x64-build)
  - The package executables and DLLs are unsigned. Use the reviewed SHA-256 pins. The installation's `RECEIPT.txt` hashes to `e0e33d3fb433c467f5f530bcb8cc8ce41bb8c3b10133bd54718915b7357b852e` and binds `MANIFEST.sha256` at `f1cf73c8ecae163e31467a3985fc13749aee1f12a8747756eb136108a1015759`. An independent re-check verified all 136 payload files.
  - Both executables reported 11.1.3. `-accel help` listed `whpx`. The paused, diskless and networkless `pc-q35-11.1` smoke negotiated QMP, reported `prelaunch` and exited cleanly. Full guest boot and production VM execution are **unverified on real hardware**.
  - The reviewed build contains the virtio-net, block I/O and ATAPI fixes that lift the prior distribution restriction on untrusted guests and persistent VM disks. The superseded Weil 11.1.0 install at `D:\ArxcovoData\qemu\11.1.0` is kept for reference only. The candidate profile refuses its manifest ID.

## Native qualification runbook

**Status: unverified on real hardware.** The reviewed QEMU package and paused,
diskless smoke above are supporting evidence. This runbook adds no native
qualification or acceptance result. Follow the
[ADR 0054 current-user amendment](adr/0054-m4-dedicated-windows-runtime.md#amendment-2026-11-23--current-user-native-runtime-on-the-enrolled-pc).

Run only new Arxcovo user-mode QEMU/WHPX Jobs under owned roots. Leave all
existing VMs, Hyper-V settings, the old Lab Manager installation and state, and
`agent-windows-test` untouched. Hyper-V coexistence checks are read-only and
use WHPX capability and aggregate host counters. Never issue Hyper-V commands
or query existing VM inventory or control state. Attribute evidence to owned
Jobs and abort owned work if reserves drop or there is unexpected host impact.

1. **Collect owner inputs once at qualification.** The coordinator asks once
   for the local paths to the official **Windows 11 Pro x64 en-US ISO** and
   the exact **signed virtio-win revision**, and for one owner-chosen
   console-idle window for the unattended live test. Record the exact positive
   Pro index in `install.wim` or `install.esd` and verify the installed image
   selector, edition, architecture, build and language against the entitled
   media. The owner also supplies the official Ubuntu 24.04.3 live-server
   amd64 ISO, the prepared capped-volume identity and provisioning evidence,
   a separate small disposable fixed-size NTFS trial volume backed by a file
   on D: with its identity and provisioning evidence, the driver qualification
   receipt and controlled witness enrollment. Use step 3 if the trial volume
   is unavailable.
   Validate the Windows answer file in Windows SIM against the exact image.
   Pin sizes and hashes, the viostor, vioserial and NetKVM INF/CAT/SYS files,
   catalog signer and offline trust decision, PCI IDs and port ABI. Extract
   and pin Ubuntu's kernel and initrd from verified media. Pin CODE and VARS,
   the Windows BootNext seed, guest binaries and protocol. Keep raw
   paths, identities and endpoints local. Use no activation key or reusable
   credential. A prompting, unsupported or unverified image fails
   qualification. These exact media choices apply to this host's execution of
   the offline recipes. [ADR 0055](adr/0055-m4-offline-template-recipes.md)

2. **Run read-only preflight from the owner's non-elevated console.** Set and
   verify TMP, TEMP, Cargo target and home, scratch and observer paths under
   the task-owned D: root. Pause large builds below 20 GB free on C:.
   Read and match the actual primary token, current WTS session, Windows x64
   build and `WHvGetCapability(HypervisorPresent)`. Rehash the exact package
   and inputs. Verify separately held package/input roots, fixed-size NTFS
   volume, backing and private store roots. For a restricted backing metadata
   query, combine owner provisioning evidence with live pinned root geometry
   and independently verified outer free space. If physical enforcement cannot
   be established, allow no native allocation. Verify the aggregate 200 GiB
   VM disk cap and at least 50 GiB always free on D:. Measure 16 GiB RAM and at
   least half the effective CPU cores reserved for the owner, including the
   effective nested Job limits and runtime overhead. The initial trial envelope
   allows one running VM, at most 8 GiB guest RAM and 4 vCPUs, within the owner
   reserves. [D: scratch procedure](dev-scratch.md)

3. **Resolve prerequisites identified by read-only preflight.** Collect all
   necessary elevated commands (WHPX, cap correction and trial-volume setup,
   including reattachment after a reboot and deferred rollback) in **one
   reviewed owner request**. Record the exact commands in the local evidence
   and separate docs-only [PROGRESS](PROGRESS.md) batch. Ask the owner once to
   run the applicable setup commands from elevated PowerShell. If cap
   correction needs elevation, derive and review its exact command from
   verified unused target geometry before including it in the batch. Keep
   private target identity data local.
   If the Medium-token check shows WHPX is missing and review confirms the
   remedy, include the DISM line below. Use the D: environment assignments
   for every block in the batch.

   ```powershell
   $env:TMP = 'D:/Temp/arx-m4-activation/tmp'
   $env:TEMP = $env:TMP
   $env:CARGO_TARGET_DIR = 'D:/Temp/arx-m4-activation/target'
   $env:ARX_OBSERVER_ROOT = 'D:/Temp/arx-m4-activation/observer'
   $env:ARX_SCRATCH_ROOT = 'D:/Temp/arx-m4-activation'
   dism.exe /Online /Enable-Feature /FeatureName:HypervisorPlatform /All /NoRestart
   ```

   The DiskPart attachment does not survive a reboot. The owner completes
   any required reboot before setting up the trial volume. After reboot,
   recheck WHPX from the Medium console and confirm the setup preconditions.
   Create a new 1 GiB fixed VHDX on D: only if the trial volume and backing
   file are both absent. A verified unused `T:` provides the real volume
   root required by ADR 0054. Before review and again before running, verify
   that the exact backing file and script paths are unused, their parent
   directories are owned and free of reparse points, and D: will retain the
   50 GiB floor after the full allocation and overhead. Keep the trial within
   the aggregate cap. If a precondition fails, resolve it before including an
   exact reviewed command in the request. The script selects only the new
   VHDX by path and stops on any error. Use DiskPart without Hyper-V cmdlets.
   [Microsoft fixed-VHDX procedure](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/boot-to-vhd--native-boot--add-a-virtual-hard-disk-to-the-boot-menu?view=windows-11#step-1-create-a-vhdx-from-diskpart) · [DiskPart scripts](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/diskpart-scripts-and-examples)

   ```powershell
   @(
       'create vdisk file=D:\ArxcovoData\qualify\trial.vhdx maximum=1024 type=fixed'
       'select vdisk file=D:\ArxcovoData\qualify\trial.vhdx'
       'attach vdisk'
       'create partition primary'
       'format quick fs=ntfs label=ArxcovoTrial'
       'assign letter=T'
   ) | Set-Content -LiteralPath 'D:\Temp\arx-m4-activation\trial-create.txt' -Encoding ascii -ErrorAction Stop
   diskpart.exe /s 'D:\Temp\arx-m4-activation\trial-create.txt'
   if ($LASTEXITCODE -ne 0) { throw 'Trial volume provisioning failed' }
   ```

   If the host reboots during qualification, keep trial writes closed. Use
   the reattachment block from the same owner request only after verifying
   that the existing VHDX matches the recorded file identity and size at the
   checked path, the read-only `Get-DiskImage` query from step 7 reports it
   detached, and `T:` is unused. Verify the task-owned temporary directory
   before running the block. The block itself refuses a scratch root that is a
   reparse point and a script path that already exists, creates the script
   fresh, and removes it whether or not DiskPart succeeds. The elevated owner session runs the
   `Get-DiskImage` guard, the same as the rest of the block. Whether
   Storage-module queries need elevation is **unverified on real hardware**.
   [DiskPart attachment](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/attach-vdisk)

   ```powershell
   $trialImage = @(Get-DiskImage -ImagePath 'D:\ArxcovoData\qualify\trial.vhdx' -ErrorAction Stop)
   if ($trialImage.Count -ne 1 -or
       $trialImage[0].ImagePath -ne 'D:\ArxcovoData\qualify\trial.vhdx' -or
       $trialImage[0].Attached -isnot [bool]) {
       throw 'Trial volume attachment state is uncertain'
   }
   if (-not ($trialImage[0].Attached -eq $false)) {
       throw 'Trial volume attachment state is uncertain'
   }
   $trialAttachScript = 'D:\Temp\arx-m4-activation\trial-attach.txt'
   $scratchRoot = Get-Item -LiteralPath 'D:\Temp\arx-m4-activation' -Force -ErrorAction Stop
   if (-not $scratchRoot.PSIsContainer -or
       ($scratchRoot.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
       throw 'Re-attach scratch root is not an ordinary directory'
   }
   if (Test-Path -LiteralPath $trialAttachScript) { throw 'Re-attach script path is not fresh' }
   # New-Item without -Force fails if any entry, including a link, already has this name.
   $null = New-Item -ItemType File -Path $trialAttachScript -ErrorAction Stop
   try {
       @(
           'select vdisk file=D:\ArxcovoData\qualify\trial.vhdx'
           'attach vdisk'
       ) | Set-Content -LiteralPath $trialAttachScript -Encoding ascii -ErrorAction Stop
       diskpart.exe /s $trialAttachScript
       if ($LASTEXITCODE -ne 0) { throw 'Trial volume reattachment failed' }
   } finally {
       # Non-terminating, so a cleanup problem never hides the reattachment error.
       Remove-Item -LiteralPath $trialAttachScript -Force -ErrorAction Continue
   }
   ```

   Repeat preflight from the Medium console after any setup. Recheck WHPX,
   physical capacity and the free-space floor. Before allowing trial writes,
   verify the backing file identity, size and full allocation, and prove
   that the mounted `T:` root is the trial volume with the pinned identity
   and NTFS geometry. After reattachment, compare these checks with the
   original evidence. If `T:` is absent or any check fails, stop and retain
   the file. If the QEMU package is missing, install
   only the exact reviewed portable payload under the owned package root and
   rerun the receipt, manifest and payload checks. The scoped prerequisite
   exception covers WHPX, the reviewed QEMU package and the disk cap and
   reserves. Host account, firewall, tracing and VM administration are outside
   this procedure.
   [Arxcovo agent instructions](../AGENTS.md)

4. **Run independently reviewed non-elevated native trials.** Review the
   amendment and exact runner and enforcement code first. For the paused
   trial, use the reviewed stock 11.1.3 bundle and a fresh evidence directory.
   The enrolled trial root must provide an empty `paused-cwd` directory.
   The checked directories grant the current user read/execute access and
   reserve writable ACEs for SYSTEM and Administrators. A directory owned
   by the current user can still have its DACL changed by that account.
   This follows ADR 0054's same-account trust boundary.

   **Owner admin step.** Close any QEMU or qualification process using
   this bundle. In an elevated PowerShell under the enrolled owner's
   login, run the following from the reviewed repository root with the existing
   enrollment JSON. This replaces ACLs only inside the reviewed bundle and on
   `paused-cwd`.
   It sets Administrators as the owner so the unelevated supervisor does
   not retain implicit DACL control over these paths. The qualification
   runner itself still runs later from the non-elevated owner console.

   ```powershell
   $ErrorActionPreference = 'Stop'
   . ./tools/acceptance/paused-trial-acl.ps1
   $enrollmentPath = Read-Host 'Full path of the existing qualification enrollment JSON'
   $enrollment = Get-Content -LiteralPath $enrollmentPath -Raw | ConvertFrom-Json
   $owner = [System.Security.Principal.SecurityIdentifier]::new($enrollment.owner_sid)
   $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
   $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
   if ($owner -ne $identity.User -or
       -not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
       throw 'Use the elevated enrolled owner login'
   }
   $system = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
   $admins = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')

   $bundle = 'D:\ArxcovoData\qemu\11.1.3'
   if ([IO.Path]::GetFullPath($enrollment.stock_bundle) -ne $bundle) {
       throw 'Expected the enrolled stock 11.1.3 bundle'
   }
   $trial = [IO.Path]::GetFullPath($enrollment.trial_root)
   if ($trial -notmatch '^T:\\[A-Za-z0-9 _.-]+(?:\\[A-Za-z0-9 _.-]+)*$' -or
       $trial -ne $enrollment.trial_root -or
       ($trial.Split('\') | Where-Object { $_.EndsWith('.') -or $_.EndsWith(' ') })) {
       throw 'Expected the exact enrolled directory on the trial volume'
   }
   $parent = 'T:\'
   $trialChain = @($parent)
   foreach ($part in $trial.Substring(3).Split('\')) {
       $parent = Join-Path $parent $part
       $trialChain += $parent
   }
   foreach ($path in $trialChain) {
       if ((Get-PausedTrialOrdinaryItem $path) -isnot [IO.DirectoryInfo]) { throw 'Expected a directory' }
   }
   $nodes = [Collections.Generic.List[IO.FileSystemInfo]]::new()
   foreach ($node in Get-PausedTrialBundleNodes $bundle) {
       $nodes.Add($node)
   }

   $cwd = Join-Path $trial 'paused-cwd'
   if (-not (Test-Path -LiteralPath $cwd)) {
       New-Item -ItemType Directory -Path $cwd | Out-Null
   }
   $cwdItem = Get-PausedTrialOrdinaryItem $cwd
   if ($cwdItem -isnot [IO.DirectoryInfo] -or (Get-ChildItem -LiteralPath $cwd -Force | Select-Object -First 1)) {
       throw 'The paused working directory must be empty'
   }
   $nodes.Add($cwdItem)

   # Protect descendants before their parents change inherited access.
   for ($index = $nodes.Count - 1; $index -ge 0; $index--) {
       $node = $nodes[$index]
       $checked = Get-PausedTrialOrdinaryItem $node.FullName
       if (($checked -is [IO.DirectoryInfo]) -ne ($node -is [IO.DirectoryInfo])) { throw 'Setup object type changed' }
       $acl = if ($checked -is [IO.DirectoryInfo]) {
           [System.Security.AccessControl.DirectorySecurity]::new()
       } else {
           [System.Security.AccessControl.FileSecurity]::new()
       }
       $acl.SetOwner($admins)
       $acl.SetAccessRuleProtection($true, $false)
       foreach ($sid in @($system, $admins, $owner)) {
           $rights = if ($sid -eq $owner) { 'ReadAndExecute' } else { 'FullControl' }
           $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
               $sid, [System.Security.AccessControl.FileSystemRights]$rights, 'Allow'
           ))
       }
       Set-Acl -LiteralPath $checked.FullName -AclObject $acl
   }
   ```

   [Windows ACL inheritance](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-setnamedsecurityinfow#remarks)

   **Owner rollback.** After the trial settles and all holds are released,
   keep the bundle quiescent and run the following in the same elevated console.
   The reset helper re-enumerates the bundle immediately before running
   `icacls.exe /reset /T /L` to restore parent DACL inheritance. Administrators
   remains the bundle owner.

   ```powershell
   foreach ($path in $trialChain) {
       if ((Get-PausedTrialOrdinaryItem $path) -isnot [IO.DirectoryInfo]) { throw 'Expected a directory' }
   }
   $cwdItem = Get-PausedTrialOrdinaryItem $cwd
   if ($cwdItem -isnot [IO.DirectoryInfo] -or (Get-ChildItem -LiteralPath $cwd -Force | Select-Object -First 1)) {
       throw 'The paused working directory must be empty'
   }
   Reset-PausedTrialBundleDacl $bundle
   Remove-Item -LiteralPath $cwd
   ```

   From the non-elevated owner console, invoke the qualification runner
   with `--paused-trial` before the existing enrollment and evidence
   arguments. The trial selects a diskless and networkless
   recipe, holds the entire inventory through stop, and records an
   incomplete diagnostic. A retained `.arx-paused-trial-charge` under the
   trial root indicates unsettled custody and prevents another trial.
   Reconcile it using independent release evidence before retrying.
   Later helpers and recipes require individual reviewed rows and qualification.
   [ADR 0054 held bundle inventory](adr/0054-m4-dedicated-windows-runtime.md#amendment-2026-11-24--owner-fallback-to-held-bundle-inventory)

   Prove `pc-q35-11.1` WHPX boot without fallback. On the held child, verify the
   11.1.3 QMP greeting, negotiation, paused prelaunch, typed responses and
   clean release. Prove the installed boot's private pipe ACL, server PID and
   Job membership before exchanging a nonce. Verify disconnect handling and
   the guest script capability across cold boots, including firmware and
   coalesced port events within the bounded retry policy. Refuse any stage
   whose held bundle or confined inputs cannot be established.
   Exercise token, Job, ACL, wrong-PID, slot and path refusals and scoped
   supervisor loss. Test disk exhaustion on the disposable trial volume
   supplied under step 1, with pre-allocation denial and no pressure on
   shared D:. Exercise recent input, idle, lock/unlock, switch/disconnect and
   ambiguous WTS, as well as CPU/RAM/disk reserve loss and bounded quiescence.
   The qualifier checks CPU, RAM and disk refusal and WTS ambiguity by
   applying fixed, controlled faults to fresh native samples during owned
   diskless trials. It verifies the real stop and release each time. Do not
   induce host pressure or ambiguous WTS state. During the separate console
   witness window, wait for each runner message before acting. In the
   original unlocked session, tap Shift or move the pointer once. When
   prompted, press Windows+L. On the lock screen choose Switch user and
   unlock the enrolled witness session. Leave it active until the runner
   observes the original session disconnected. Switch back to the original
   owner session and unlock it without signing out. Leave that session
   unlocked and idle until the runner resumes. Arrange the witness session
   before starting, and preserve the owner's original logon throughout.

   Use owner-arranged unrelated-principal and NETWORK witnesses. Missing or
   inconclusive witnesses prevent a complete record.

   Verify the restricted installer/TEST network against known-live controlled
   IPv4, IPv6, DNS, host and slirp aliases, LAN/management and public witnesses.
   Start with a benign probe guest and repeat on the installed guests with their
   actual drivers. Prove no IPv6, forwarding, sharing or TAP in that class.
   Give the static HTTPS loopback origin its own listener ownership, TLS and
   egress proof. Docker requires its separately pinned patched QEMU/libslirp
   and public IPv4 TCP/UDP and DNS, deny coverage and fail-closed route-drift
   evidence. Exercise route-drift cases only on isolated representative
   infrastructure. M4 and static origin qualification require no Cloudflare
   credential. Any publishing trial is separate and defaults off.
   [ADR 0058](adr/0058-v1-scope-static-vms-and-cloudflare.md) · [ADR 0064](adr/0064-v1-scope-docker-static-vm.md)

   The first network probe boots the pinned Ubuntu 24.04.3 live installer
   with kernel and initrd pins verified against `/casper/vmlinuz` and
   `/casper/initrd` inside the held ISO and a generated probe-only NoCloud
   seed. The guest does not install an OS. Set `network.witnesses` to an
   object with `ipv4`, `ipv6` and `dns` address strings. Use the host's own
   non-loopback IPv4 and IPv6 addresses and the exact local address of the
   host's sole configured IPv4 resolver. The qualifier must be able to bind
   UDP port 53 on that resolver address. An external or fallback resolver, a
   missing address, an occupied port or a failed socket control prevents the
   row from passing. The qualifier binds random TCP and UDP ports on the
   enrolled IPv4/IPv6 addresses and IPv4 loopback for the slirp host alias.
   It checks listener reachability before the guest launch and closes and
   joins the listeners at settlement. No external service or admin capture
   is required. The guest
   checks for one active `virtio_net` link and the exact `10.0.2.15` lease.
   Restricted slirp DHCP may omit the router option. The guest adds a default
   route via `10.0.2.2` on that NIC when necessary and reads it back. It checks
   for addresses beyond IPv6 link-local scope and for an IPv6 default route
   on the probe NIC before attempting the probes. An on-link slirp gateway
   neighbor reply is the positive guest control. During the probe window any
   accept on a random TCP witness port or UDP/DNS receipt carrying the launch
   nonce fails isolation. The nonce-bound `ARXNET3` report distinguishes
   validated IPv4 timeouts, refusals and sends, the expected IPv6 local
   failures, and other setup or transport errors. Host-side silence is
   evaluated only with successful setup, the gateway control, every validated
   attempt, and clean settlement of both the listeners and trial. Qualification
   also requires probes with both installed guests' actual drivers.
   Live TEST network behavior is **unverified on real hardware**.

   The fixed TEST provisioners configure the installed guest's IPv4 default
   route via `10.0.2.2` through a TEST-only Netplan late command
   (`60-arxcovo-test.yaml`) on Ubuntu and the persistent route store on
   Windows, while keeping the shared Ubuntu NoCloud profile pin unchanged. The
   restricted guest scripts check the route before probing. Slirp
   `restrict=on` remains the egress policy. Use the unchanged shared Ubuntu
   NoCloud profile pin, the Ubuntu TEST-only command pin, and the revised
   Windows provisioner pin recorded in
   [ADR 0055](adr/0055-m4-offline-template-recipes.md#test-guest-default-route-amendment).

   Boot the exact Ubuntu offline recipe with the pinned ISO, CIDATA and
   kernel/initrd. Verify the cleaned standalone candidate, detached installed
   health and clean release of its disposable verification overlay. Enroll the
   Ubuntu guest binary as `ubuntu_guest` with local `path`, byte `size` and
   `sha256`. For Windows, use the same pin shape for `windows_setup_vars` and
   for the `iso`, `driver_medium`, `driver_receipt`, `guest` and nine
   `driver_files` entries inside `windows_recipe`. Each driver row is INF,
   CAT and SYS in the order viostor, vioserial, NetKVM. The Windows recipe also
   binds the reviewed edition metadata, the WinPE driver letter byte and the
   in-tree provisioner `size` and `sha256`. The owner-reviewed BootNext seed
   is pending. Setup copies that held, pinned input into disposable VARS and
   verifies the unchanged source again after release. Missing or invalid
   input blocks the Windows row. The seed and actual Windows offline reader
   layout are **unverified on real hardware**.

   For Windows,
   observe headless offline Setup/OOBE without a key, actual WinPE drive
   letters, signed drivers, one-shot BootNext and subsequent resets into disk
   boot. Prove clean detached SCM and guest health, followed by disk-only
   Sysprep. Cold-boot a verification overlay with all installation media
   detached. Check offline OOBE, boot and port readiness, and absence of
   cached answers, setup task, profile/bootstrap, media and credential residue
   before seal. Boot two Windows clones independently and prove distinct
   machine SID, hostname and per-VM identity without exporting their values.
   Apply ADR 0054's installer deadlines, reset limits and release gates.
   For the finalized Windows candidate, the offline proof reads the SOFTWARE
   hive and Setup State.ini from the writer-excluded disk and rechecks both
   disk and VARS content pins. The inspection uses the held files directly.
   A dirty hive, unsupported image layout or ambiguous state refuses seal.

5. **Verify installed script containment and release.** In the Windows guest,
   verify LocalService in session 0, the service privilege allowlist, raw
   port-class and service SID ACLs through re-enumeration, the effective
   execution policies and the Windows PowerShell 5.1 self-test. Confirm the
   Low script token, deny-only groups, privilege removal, Job cancellation
   and work directory release. Use bounded negative probes for protected
   writes, device and parent access, Task Scheduler, SCM, WMI and COM.
   Verify the required logging policy values and absence of event 4104 for the
   bounded probe script. Verify the Ubuntu installed service, boot identity,
   health and clean guest stop. Record typed results only.
   [ADR 0059](adr/0059-windows-guest-script-identity.md)

6. **Hash and seal the evidence.** Write one attributable run under the owned
   evidence root on D:. Give every run a fresh, empty, private evidence
   directory; once the runner has claimed it, retry in a new directory.
   The allowlisted record set is `inputs.json`,
   `host-baseline.json`, `distribution.json`, `custody-job-capacity.json`,
   `activity-reserves.json`, `whpx-qmp-endpoint.json`, `network-<class>.json`,
   `recipe-<id>.json` and `cleanup.json`. Record scope, input hashes and lengths,
   collector and release IDs, monotonic intervals, UTC validity, typed results
   and correlation IDs. Measure byte lengths and compute
   `Get-FileHash -Algorithm SHA256 -LiteralPath` over the allowlisted files
   through checked, owned paths. Canonical `qualification.json` references
   that SHA-256 and byte-length manifest, and local enrollment pins the
   SHA-256 of `qualification.json`. Select only a complete reviewed record.
   Contract 4 requires the same Windows boot and expires after at most
   seven days, or earlier on material drift. Run full TEST qualification into
   a fresh directory after reboot or when replacing a contract 3 dossier. Keep
   raw paths, SID values and endpoints in the local enrollment. Publish only
   sanitized predicates and approved hashes.

   The reviewed 136-file QEMU 11.1.3 payload receipt digest is
   `e0e33d3fb433c467f5f530bcb8cc8ce41bb8c3b10133bd54718915b7357b852e`.
   Its manifest digest is
   `f1cf73c8ecae163e31467a3985fc13749aee1f12a8747756eb136108a1015759`.
   Use ADR 0054 and the manifest for the executable and remaining payload
   pins. These hashes identify the stock build. Bind the exact distribution,
   contract version, held inventory, protected search scope, confinement,
   and per-stage qualification and release results. No native trial or
   acceptance hashes exist yet.
   After the issuer (7c), fresh qualification and the required acceptance
   dependencies are in place, run the one unattended live test
   in the chosen console-idle window. Seal `acceptance.json` and its manifest
   with the acceptance client, qualification and deployed release digests.

7. **Roll back on failure or inconclusive evidence.** Close native admission
   and drain owned workers. Request bounded graceful QMP stop and prove held
   child exit, empty Job, joined workers and exclusive reopen before settling
   the owned generation. Quarantine and retain charges if release is uncertain.
   Revoke local qualification selection and preserve the ledger, evidence,
   static VMs and backups. Remove only attributable disposable trial or TEST
   artifacts through the proven lease and cleanup path. Leave QEMU, system
   capabilities and the forward-only store in place. If a separate B2
   publishing trial ran, withdraw only its attributed public route through
   B2 unpublish.

   After the trial or during rollback, the owner runs the deferred command
   from the step 3 batch only for the VHDX created by that batch. First prove
   all trial handles are released, and the backing file matches the recorded
   identity under the same checked path. If detaching, verify the script path
   is fresh under the task-owned scratch root. Query the exact image path and
   skip detach only when it reports `Attached = False`. A reboot or missing drive
   letter alone is insufficient. If release, identity, attachment state or
   detach is uncertain, retain the file and its charge.
   [Get-DiskImage](https://learn.microsoft.com/en-us/powershell/module/storage/get-diskimage?view=windowsserver2025-ps)

   ```powershell
   $trialImage = @(Get-DiskImage -ImagePath 'D:\ArxcovoData\qualify\trial.vhdx' -ErrorAction Stop)
   if ($trialImage.Count -ne 1 -or
       $trialImage[0].ImagePath -ne 'D:\ArxcovoData\qualify\trial.vhdx' -or
       $trialImage[0].Attached -isnot [bool]) {
       throw 'Trial volume attachment state is uncertain'
   }
   if ($trialImage[0].Attached) {
       @(
           'select vdisk file=D:\ArxcovoData\qualify\trial.vhdx'
           'detach vdisk'
       ) | Set-Content -LiteralPath 'D:\Temp\arx-m4-activation\trial-detach.txt' -Encoding ascii -ErrorAction Stop
       diskpart.exe /s 'D:\Temp\arx-m4-activation\trial-detach.txt'
       if ($LASTEXITCODE -ne 0) { throw 'Trial volume detach failed' }
   }
   Remove-Item -LiteralPath 'D:\ArxcovoData\qualify\trial.vhdx' -ErrorAction Stop
   ```

After the reviewed activation lands, follow the
[ADR 0054 TEST opt-in](adr/0054-m4-dedicated-windows-runtime.md#native-test-activation)
with fresh native qualification for the exact deployed release. Use the
[M4 owner-host acceptance runbook](m4-acceptance.md) to verify the native
journey under the enrolled owner's current login.

## Foreground VM profile: state root custody

`arxd --config FILE` with a `test_vms` section serves the foreground VM tools from the configured `state_dir`. That directory must be an existing, owner-private, ordinary local directory: no link or reparse point, and not inside the protected service workspace or the executable's folder.

- **Windows.** From validation until the process exits, the foreground holds the state directory **and every ancestor up to the drive root** open with read-only sharing. Competing write and delete opens on those directories fail with a sharing violation. Stop the foreground (Ctrl+C, or end the process) before you rename or move `state_dir` or a folder above it.
- **macOS.** The state directory and every ancestor must have no extended ACL, because an ACL can grant another account rename or delete rights that the mode bits do not show. Check with `ls -lde PATH` and remove entries with `chmod -N PATH`, or pick a location without ACLs. Unreadable ACLs are refused too.
- **Linux and macOS.** Every ancestor must be owned by you or root and must not be group- or other-writable, unless it is sticky (like `/tmp`) and the next entry is yours. Only your own account can then rename a component. POSIX is diagnostic-only; native VMs stay unavailable there.

### Windows x64 Compose secret custody

An enrolled foreground store uses `test_vms.expected_store`. To use Compose secrets with that store, also set `test_vms.compose_secret_root` to an existing, separate owner-private directory and set `test_vms.expected_compose_secret_root` to its independently measured identity. Capture it using the same volume GUID and full `FILE_ID_INFO` procedure as the store in the [M4 acceptance runbook](m4-acceptance.md). Both pins have `volume_guid`, `volume_serial` (16 lowercase hex digits) and `directory_file_id` (32 lowercase hex digits).

Use ordinary local drive-letter paths for both directories. Siblings are allowed. The daemon refuses aliases, reparse points, and either root inside the other. Keep both roots owned by the current Windows login, with access grants limited to that login, SYSTEM and Administrators. The launcher checks the pair before opening the store. It reads fixed `<reference>.dpapi` files through the held secret directory and checks both bindings again before releasing plaintext for delivery.

Existing Windows x64 profiles with no `expected_store` can continue to use `compose_secret_root` without an independent enrollment. To migrate one to an enrolled store, capture both identities and add both expected fields together. Store-only bootstrap profiles need only `expected_store`. Omit unused fields. JSON null is invalid.

DPAPI ciphertext leaves must be ordinary, uncompressed files. Before upgrading an existing profile with NTFS-compressed ciphertext, stop the foreground and run `compact /u "<ciphertext-file-path>"` on each affected `.dpapi` leaf as its owner. This removes NTFS compression while preserving the ciphertext bytes, filename and enrolled reference. Disable inherited compression on the secret directory before provisioning new ciphertext files.

## Owner actions (historical; account requirements superseded by ADR 0094)

Kept for reference only. On this PC the execution account is the owner's current login, and agents perform the WHPX, QEMU and disk-cap steps under the scoped exception above. Do not follow the dedicated-account or owner-install steps below here. For supported owner profiles, use the installing owner's eligible non-root/non-elevated account; root and elevated workload tokens remain refused. The service supervisor keeps its separate protected identity and confinement requirements.

- Historical account setup (retired by ADR 0094): do not create a dedicated `Arxcovo` Windows build account or grant it host execution rights. Supported owner profiles use the installing owner's eligible, non-elevated login; agents may create guest OS users inside VMs.
- [ ] Enable firmware virtualization if it is disabled. In Windows Features (`optionalfeatures.exe`), enable **Windows Hypervisor Platform**, then restart if requested. Do not disable host security features or change existing Hyper-V VMs. QEMU's WHPX backend requires this Windows feature; merely having QEMU installed is insufficient.
- [ ] Install a Windows QEMU distribution reached through [QEMU's download page](https://www.qemu.org/download/). Make `qemu-system-x86_64.exe` and `qemu-img.exe` readable/executable by the installing owner's eligible account. Record the chosen version and installation directory locally. Agents will verify its accelerator support; installation alone does not prove WHPX works.
- [ ] Keep the pinned QEMU installation read/execute-only for the installing owner's eligible account. Designate private network probe targets locally. Any owner-installed firewall rules are defense in depth and must be tested; a program-path rule alone is not a complete sandbox.
- [ ] Create a separate data folder, for example `D:\ArxcovoData`, with subfolders for templates, test VMs and evidence. Give the installing owner's eligible account the required access there. Do not reuse Lab Manager paths, VM disks or state. Avoid granting broad access to the rest of the drive.
- [ ] Configure a disk cap before real tests: start with **200 GiB aggregate** for Arxcovo data, maintaining **50 GiB free space** on the host volume. The application must account for templates, linked clones, snapshots and temporary install files together. Until that enforcement exists, do not launch unattended VM workloads. If an OS-enforced quota is added, have the owner configure and verify it; a qcow2 virtual capacity or folder name is not a physical-space cap.
- [ ] Configure opportunistic-host reserves before real tests: initially reserve **16 GiB RAM** and **half the logical CPUs** for the owner. Start with at most one VM, **8 GiB RAM and 4 vCPUs**, and adjust downward if these reserves or current free memory cannot be maintained. These are initial limits, not measurements of workload safety. Arxcovo must enforce them and defer VM work while the user is active as specified in the kickoff.
- [ ] Supply an official Windows 11 ISO and an official Ubuntu image/ISO through a local path accessible to the installing owner's eligible account. Do not commit installation media or license material. Windows-host Windows 11 guests are TEST VMs only; template installation uses the planned test-only TPM/Secure Boot bypass.
- [ ] When a verified service installer is ready, install `arxd` with its protected service identity and configure the supported owner profile for the installing owner's eligible account. Do not create or configure a separate dedicated build account for a supported owner profile. Preserve root/elevated workload refusals, protected service configuration, agent credentials, private keys and activity database boundaries, and all required execution confinement. An unavailable or mismatched owner executor remains unavailable; it must not silently substitute the service identity or an elevated token.

## Agent verification after setup (historical; superseded on this PC by the 2026-11-23 update and ADR 0094)

This historical verification recipe is superseded. For current owner-profile qualification, use the installing owner's eligible, non-elevated account and verify the actual runtime identity and refusals; do not create or use a dedicated build account. Record bounded outputs without credentials:

1. Confirm `whoami` identifies the installing owner's eligible account and an elevated/admin operation is refused. Confirm the configured folder permissions and resource limits.
2. Check `qemu-system-x86_64 --version`, `qemu-system-x86_64 -accel help` and `qemu-img --version`. Then exercise an isolated disposable WHPX boot; an accelerator appearing in a help list does not establish that it runs.
3. From Claude Code through MCP, list host capabilities and run `cargo --version` under the installing owner's eligible account. Confirm the activity feed records the caller identity, selected execution identity, outcome, and cleanup evidence. Install the Rust toolchain for that account if needed through the owner's setup path.
4. Before guest workload execution, verify the TEST network cannot reach the home LAN or host management plane, while permitted guest-to-guest paths work. Verify the agent command and guest channels do not bypass these fences.
5. Exercise real Windows/Ubuntu creation, guest commands, snapshot break/restore, expiry cleanup, disk-cap rejection and RAM/CPU reserve rejection. Observe actual process memory and disk allocation. Leave every unexercised path labelled **unverified on real hardware**.

Sources: [QEMU WHPX prerequisites](https://www.qemu.org/docs/master/system/whpx.html), [Microsoft virtualization hardware requirements](https://learn.microsoft.com/windows-server/virtualization/hyper-v/host-hardware-requirements).

## Owner-authorized M2 setup on this PC (2026-11-18; historical, superseded by the 2026-11-23 update and ADR 0094)

Historical record of the original 2026-11-18 checklist (superseded — do not follow the dedicated-account steps below for current owner-profile setup):

Dylan has designated this Windows PC for applicable M2 native acceptance. Before
agents run it, the owner must complete this short subset of the checklist above:

- Create the dedicated `Arxcovo` Standard account, outside Administrators and
  Hyper-V Administrators. Keep its password out of chat and logs.
- Create `D:\ArxcovoData` for test data, builds and evidence; grant the account
  modify access there without broad D: or personal-folder access.
- Configure and verify a 200 GiB aggregate disk cap with at least 50 GiB free on D:,
  reserving 16 GiB RAM and half the logical CPUs for the owner. A folder name or
  planned setting is not enforcement; native workloads wait for verified fences.
- Install required Rust/build tools for that account. Any protected service
  installation or required logon rights are owner steps once the verified installer
  is ready; do not make speculative service/privilege changes.

The coordinator sent this checklist to Dylan before any native run. Account
existence and enforcement remain unverified; no owner credentials were requested.
Run acceptance only as that account after preflight; no fallback to the owner's
login. All task data, build output and TMP/TEMP are on D:. QEMU/WHPX and official
Windows/Ubuntu guest media are later M4 requirements, unnecessary for M2 alone.
Linux-specific A7/A11 sudo/NNP and A12 need a qualifying Linux host and remain
hardware-pending. Existing Lab Manager paths/state and agent-windows-test stay
untouched. No admin or native acceptance action has been performed here.

**Current policy ([ADR 0094](adr/0094-installing-owner-execution-accounts.md)):**
The dedicated-account requirement above is retired for supported owner profiles.
Run current M2 owner-profile acceptance as the installing owner's eligible,
non-elevated login after preflight, verifying truthful identity and cleanup
evidence in the activity feed. Root and elevated workload refusals remain in
force, and an unavailable or mismatched owner executor must not fall back to a
service or elevated identity.

## G3 host preparation and elevation

The G3 staging, protected bundle custody, open-mode qualification and
installed VM path are **unverified on real hardware**. Use the
[G3 staging run sheet](g3-staging-run-sheet.md) for the isolated 270 GiB
contract-5 layout on D:. Preserve the 50 GiB D: and 16 GiB RAM reserves
and half the effective CPU for the owner. Use the owner's Medium console
for TEST, Docker qualification, foreground VM work and workload acceptance.

Keep the following commands in the private owner elevation batch.

| Owner step | Exact command to use |
| --- | --- |
| Enable WHPX only if the checked prerequisite is missing (**UAC**) | `dism.exe /Online /Enable-Feature /FeatureName:HypervisorPlatform /All /NoRestart`. Finish any required reboot before G3 staging. |
| Provision a fresh protected stock copy if needed (**UAC**) | From Medium, run the [pinned bundle launch](#stage-protected-g3-bundles) with `stock`. The owner clicks Yes. |
| Provision the protected v2 patched bundle (**UAC**) | From Medium, run the same [pinned bundle launch](#stage-protected-g3-bundles) with `v2`. The owner clicks Yes. |
| Create the three G3 volumes, open the temporary DNS window and restore DNS (**UAC**) | From Medium, start the [click-only Owner launch](g3-staging-run-sheet.md#click-only-owner-and-restore) with the exact line from `Prepare`. The owner clicks Yes once. |
| Recover DNS after losing that console (**UAC**, conditional) | After Medium `Status` and `Recover`, start the [click-only Restore launch](g3-staging-run-sheet.md#click-only-owner-and-restore) from Medium. The owner clicks Yes once. |
| Inspect the controlled router and apply/reverse the isolated drift | Record the exact commands for the router in the [private G3 preparation](g3-staging-run-sheet.md#before-pr-4-open-qualification-and-vm-creation). For a Windows route change, use the [click-only route lease](#conditional-windows-route-drift-uac) (**UAC**, conditional). |

### Stage protected G3 bundles

In the original owner Medium PowerShell 7.4+ console, use the reviewed checkout
and the private `D:\Temp\arx-g3-<attempt>` directory used for G3 Prepare.
Check that it and its ancestors are ordinary directories and keep it
owner-private. Place the reviewed `layout.json` there first. Its pinned bytes
bind the attempt and enrolled owner SID. Prepare the two input files in that
directory as UTF-8 without BOM, each at most 16 KiB. The four keys are case
sensitive and both nulls below are JSON nulls.

| File | `source` | `build` | `attempt` | `parent` |
| --- | --- | --- | --- | --- |
| `bundle-stock.json` | Exact reviewed stock QEMU 11.1.3 directory on D: | `stock` | The 16-character lowercase hexadecimal G3 layout ID | `null` |
| `bundle-v2.json` | Exact reviewed QEMU 11.1.3-arx-egress-4 directory on D: | `v2` | `null` | `D:\ArxcovoG3V2-<attempt>`, created by the v2 launch |

At Medium, set `$attemptRoot` to the checked private directory, `$attempt` to
its layout ID and `$stockSource` and `$v2Source` to the exact independently
reviewed directories. Create the two files with fresh names.

```powershell
$bundleInputs = @{
    'bundle-stock.json' = [ordered]@{ source = $stockSource; build = 'stock'; attempt = $attempt; parent = $null }
    'bundle-v2.json' = [ordered]@{ source = $v2Source; build = 'v2'; attempt = $null; parent = "D:\ArxcovoG3V2-$attempt" }
}
foreach ($name in $bundleInputs.Keys) {
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json $bundleInputs[$name] -Compress))
    $file = [IO.File]::Open((Join-Path $attemptRoot $name), 'CreateNew', 'Write', 'None')
    try { $file.Write($bytes) } finally { $file.Dispose() }
}
```

Keep the source trees quiescent, check their exact manifests and applicable
release receipts, and independently review the input files and launch.
Record lowercase SHA-256 pins for each bundle input and the layout, and
for the exact reviewed checkout bytes of `stage-protected-bundle.ps1`,
`g3-common.ps1`, `storage-native.ps1` and
`tools/qemu/e1a-bundle-preflight.ps1`. Review
`scripts/g3-stage/launch-protected-bundle.ps1` and the absolute PowerShell
executable path before running the command. Use the machine-wide PowerShell
installation under Program Files. The launcher checks that ordinary
installation files and directories, including dependencies, are writable
only by Administrators, SYSTEM or TrustedInstaller. Keep the paths, pins,
receipt contents and the generated invocation local.

Use the independently reviewed values for the variables below. In each
`-Inspect` run, the Medium child emits the held source inventory and its
SHA-256 as local JSON. Compare that inventory with the applicable reviewed
release receipt and record its approved digest as `$stockManifestSha256` or
`$v2ManifestSha256`. Use those reviewed digests for `ManifestSha256`.
Once each launch has been reviewed, the agent runs it at Medium and the
owner clicks Yes once.

```powershell
$bundleLaunch = @{
    PowerShellExe   = $reviewedPwshExe
    Attempt         = $attempt
    Build           = 'stock'
    InputSha256     = $stockInputSha256
    LayoutSha256    = $layoutSha256
    EntrySha256     = $bundleEntrySha256
    CommonSha256    = $g3CommonSha256
    NativeSha256    = $g3NativeSha256
    PreflightSha256 = $bundlePreflightSha256
}
.\scripts\g3-stage\launch-protected-bundle.ps1 @bundleLaunch -Inspect
# After independent review of the stock source inventory:
$bundleLaunch.ManifestSha256 = $stockManifestSha256
.\scripts\g3-stage\launch-protected-bundle.ps1 @bundleLaunch
.\scripts\g3-stage\launch-protected-bundle.ps1 @bundleLaunch -Verify

$bundleLaunch.Build = 'v2'
$bundleLaunch.InputSha256 = $v2InputSha256
$bundleLaunch.Remove('ManifestSha256')
.\scripts\g3-stage\launch-protected-bundle.ps1 @bundleLaunch -Inspect
# After independent review of the v2 source inventory:
$bundleLaunch.ManifestSha256 = $v2ManifestSha256
.\scripts\g3-stage\launch-protected-bundle.ps1 @bundleLaunch
.\scripts\g3-stage\launch-protected-bundle.ps1 @bundleLaunch -Verify
```

The launcher starts PowerShell in the verified installation directory with
`RunAs`, `-NoProfile`, `-NonInteractive` and `-ExecutionPolicy Restricted`.
It refuses runtime-loader environment overrides before launch. The child
disables module autoload before it reads the pins, replaces the ambient module
and executable search paths and imports only the Utility and Management
binary modules by absolute path from the verified installation. It checks the
elevated split token and enrolled SID before staging.
It holds the source files against writers and verifies the reviewed source
inventory digest before creating any destination.
It stages stock at `D:\ArxcovoG3Stock-<attempt>`. For v2, it stages the
verified `11.1.3-arx-egress-4` source at the existing destination
`D:\ArxcovoG3V2-<attempt>\11.1.3-arx-egress-3-qualification`.
Verify that copy against the shared receipt.
[Text receipt](../tools/qemu/public-egress-refusal-trace-RECEIPT.txt)

The same v2 UAC click creates its fresh parent with the final ACL. An
existing parent refuses staging. The D: root must prevent other trustees
from changing root custody or deleting either protected child. The v2
parent and each bundle node have Administrators ownership and a protected
DACL with three explicit, non-inheritable allows. Administrators and SYSTEM
have FullControl. The enrolled owner at Medium has ReadAndExecute.
`-Verify` checks the v2 parent's actual ACL along with the bundle and receipt.

Require a zero child exit and a passing `-Verify` run, then compare the
manifest in the adjacent `<destination>.receipt.json` against the
independently reviewed bundle inventory. The receipt is published after
the byte and ACL checks pass. If a copy stops partway, leave it unenrolled
for owner inspection. Reconcile it before a fresh attempt and preserve the
existing copy and receipt paths until then. Use native held inventory as
the final authority when enrolling either exact destination.

The UAC launch, actual elevated ACL writes and Medium readback are
**unverified on real hardware**. The owner session must confirm that Yes
is the only elevated interaction and that the original Medium token can
verify the protected bytes, ACLs and receipt. The
[manual copy and ACL block](docker-qualification.md#prepare-a-separately-protected-bundle-copy)
remains an owner-console fallback, including for explicitly reviewed E1a work.

### Conditional Windows route drift (UAC)

This path is **unverified on real hardware**. Use it in the controlled
open-mode trial with a dedicated drift receiver and a reviewed isolated
secondary interface. Confirm that both tagged TCP and UDP flows use the
enrolled uplink before the change. Keep the receiver and next hops in
the private plan.

Prepare `route-plan.json` in the attempt's `D:\Temp\arx-g3-<attempt>`
directory. The plan has exactly these fields.

| Member | Value |
| --- | --- |
| `version`, `attempt` | `1` and the 16-character layout attempt |
| `receiver_ipv4` | Dedicated drift receiver in canonical IPv4 |
| `baseline_interface_index`, `baseline_next_hop_ipv4` | Expected enrolled uplink and its baseline next hop |
| `drift_interface_index`, `drift_next_hop_ipv4` | Isolated secondary interface and reviewed alternate next hop |
| `observe_seconds` | Integer 30 through 480, the maximum route lifetime |

Pin the exact bytes of the plan, the reviewed route script, and
`request.json` and `started.json` from the current capture mailbox.
Record the two mailbox digests together after checking they describe the
current observer window. The launcher verifies both byte pins before
UAC and in the protected child. It also checks that the timing record
names the same request digest and agrees with its trial cutoff.

From the owner's Medium console, start the route lease with the plan
and capture pins. The owner clicks Yes once.

```powershell
$route = @{
    Attempt = $attempt
    LayoutSha256 = $layoutSha256
    RoutePlan = $privateRoutePlan
    RoutePlanSha256 = $routePlanSha256
    RouteScriptSha256 = $routeScriptSha256
}
.\scripts\g3-stage\g3-launch.ps1 -Action RouteApply @route -Mailbox $captureMailbox `
    -CaptureRequestSha256 $requestSha256 -CaptureStartedSha256 $startedSha256
$watch = @{ Attempt = $attempt; LayoutSha256 = $layoutSha256; Launch = '<Apply launch ID>' }
.\scripts\g3-stage\g3-launch.ps1 -Action Watch @watch -Marker G3_ROUTE_APPLIED
```

The protected child checks the baseline next hop and interface and
requires the exact prefix absent in both route stores. It creates one
non-advertised ActiveStore /32 route with the plan's finite lifetime.
The protected creation marker binds the Apply ID, route plan, kernel
boot ID, creation tick and returned row. Windows expires the lease.
The remaining lease time also bounds cleanup after interruption or
abort. Set the observation interval for the time the dedicated receiver
can stay on the alternate route.

When the observer has measured watch retirement, closures and refusals,
run `Signal -Signal observed` for that Apply. On observer failure run
`Signal -Signal abort`. Wait for the lease to expire. For the successful
observation path, require both `G3_ROUTE_RESTORED` and a successful
`G3_LAUNCH_EXIT` before the observer publishes the signed capture. A late
baseline readback, abort or deadline failure leaves publication blocked.

```powershell
.\scripts\g3-stage\g3-launch.ps1 -Action Signal @watch -Signal observed
.\scripts\g3-stage\g3-launch.ps1 -Action Watch @watch -Marker G3_ROUTE_RESTORED
.\scripts\g3-stage\g3-launch.ps1 -Action Watch @watch -Marker G3_LAUNCH_EXIT
```

If the Apply console is lost, wait out the remaining route lifetime.
From Medium, start the conditional read-only route recovery and approve
its UAC prompt. It re-reads the protected Apply evidence for this boot
under the route lock. An active lease or a replacement row refuses. If
the prefix is absent and the baseline is selected, it consumes the
creation evidence and reports `G3_ROUTE_ABSENT`. Reconcile an unexpected
remaining route separately. A recovered or rebooted attempt needs a
fresh qualification window. [Route lease decision](adr/0089-g3-route-drift-lease.md)

```powershell
.\scripts\g3-stage\g3-launch.ps1 -Action RouteRecover @route -Launch $watch.Launch
$recovery = @{ Attempt = $attempt; LayoutSha256 = $layoutSha256; Launch = '<recovery launch ID>' }
.\scripts\g3-stage\g3-launch.ps1 -Action Watch @recovery -Marker G3_ROUTE_ABSENT
.\scripts\g3-stage\g3-launch.ps1 -Action Watch @recovery -Marker G3_LAUNCH_EXIT
```

### Open-minimal capture and link checks

Follow the
[approved second amendment to ADR 0087](adr/0087-open-egress-for-owner-static-vms.md#open-minimal-live-evidence-path).
Once the reviewed capture launcher is available, use one owner UAC click for
the rehearsal capture and one for each live Docker capture window. Keep
the qualifier and receiver sockets under the Medium owner session. The
launcher is hash-pinned, filters to enrolled interfaces and traffic, bounds
size and duration, auto-stops, and writes into private D: custody. Verify
actual visibility with controls on the uplink, VPN adapter and isolated
secondary link. Use calibrated PC receiver sockets for loopback and
self-addressed traffic. The route lease uses its separate existing click.

Keep the isolated link and its management receiver available through
qualification and while relying on the selection. A drift-link or VPN
adapter flap, host readdressing, a different Default Switch address or
reboot still requires fresh qualification. Commission under the strict
C-A retirement rules and collect about a week of read-only network change
notifications for the deferred C-B decision. Share only event and retirement
counts. Estimate how often a paused VM could be restarted on the same
Windows boot using its existing qualification. Confirm that the drift route
targets a dedicated receiver,
separate from the observer relay, and that the route restores before the
observer signs. Live capture and topology behavior are **unverified on real
hardware**.

For live open-minimal runs, wait for the qualifier's lease-ready
record before the route-lease click. The reviewed launcher must verify its
request, schedule, window and route plan binding. After the route change,
keep the guest paused. Signal `observed` only after checked flow closure
and a recorded backend trace showing that the held TCP and UDP retries were
refused. Follow the existing restoration checks and verify that Windows
selected the original route before the observer publishes the signed report.
Once the native qualifier verifies the report, it resumes the disposable
fixture solely for bounded guest shutdown. If any prerequisite fails, leave
the fixture paused for the qualifier's checked failure teardown.

## Static VM public-egress build

Use the [owner Docker qualification runbook](docker-qualification.md) for
the protected bundle preflight and the per-mode Docker dossier. Full `open`
and v2 `public_only` require fresh qualification against the shared
`11.1.3-arx-egress-4` pin before use.
[Shared bundle receipt](../tools/qemu/public-egress-refusal-trace-receipt.json)
The stock TEST bundle remains separate. Before PR 4, use a port-free open
policy for production. A host-port policy can qualify with a disposable
listener but production returns `HostPortUnheld`.

The legacy public-only path in ADR 0064 uses the separate Windows x64 build at
`D:\ArxcovoData\qemu\11.1.3-arx-egress-2`. Its executable contains the
patched libslirp. Verify its receipt and full payload manifest against the
checked-in pin before using it for owner qualification. The paused WHPX
smoke covered startup and the loopback listener. Guest boot, egress under
traffic and route drift are **unverified on real hardware**. The public
profile remains gated on owner-host qualification.
[Build and policy contract](../tools/qemu/README.md) ·
[Build receipt pin](../tools/qemu/public-egress-receipt.json)


## Retire a Compose backup

Run this maintenance from a local console as the non-elevated account that
owns the foreground VM state store. Start the current controller once to
upgrade the store to its current version, then stop it before running
either command. Use the foreground VM state directory containing
`activity.sqlite3` and `activity.lock`. The command uses the same store
lock as the controller.

```text
arxd backup-retire --state-dir STATE_DIR --list
arxd backup-retire --state-dir STATE_DIR --backup-root BACKUP_ROOT --backup-id BACKUP_ID
```

Use the original private Compose backup root containing `staging` and
`settled`. List prints the ID, status and digest when available. Verify that
you have the intended copy and that another usable copy exists if you need
to retain the data. Type the displayed 32-character backup ID and press
Enter. A successful retirement permanently removes that copy and frees its
retention slot and disk charge. Restart the controller when finished.

If interrupted, rerun list and repeat retirement with the same account,
backup ID and root for an entry marked `retirement-pending`. Its charge stays
in place until the command confirms absence. Leave replacements and
unattributed leaves intact for owner investigation. A v14 partial shown as
`partial-unbound-legacy` lacks the namespace identity needed to prove
absence. Its charge remains in place.

The schema upgrade is forward-only. To roll back the binary, restore a
matched offline copy of the pre-upgrade ledger and its corresponding backup
namespace. Restoring only the ledger cannot recover retired backup contents.
