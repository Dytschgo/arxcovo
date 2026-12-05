use super::{
    ArtifactRole, Baseline, BootFiles, Duration, GIB, NativeRefusal, QualifiedWorkspace,
    RecipeCommands, RecipeProbe, Shutdown, WitnessTargets, bound_pin, cleaned_workspace,
    hash_at_rest, held_bytes, host_dns_servers, load_stock_firmware_assets, network, open_material,
    sink,
};
use crate::vm::windows::{ArtifactPin, FileIdentity, LocalPath, PathPin};
use std::cell::Cell;

const WINDOWS_IDENTITY: &str = r#"
$ErrorActionPreference='Stop'
$s = @(Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" | Where-Object SID -match '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-500$')
if ($s.Count -ne 1) { exit 0 }
$value = switch ($identityKind) {
    0 { $s[0].SID }
    1 { $env:COMPUTERNAME }
    2 { Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid }
    default { exit 0 }
}
if ([string]::IsNullOrWhiteSpace($value)) { exit 0 }
$sha=[Security.Cryptography.SHA256]::Create()
$d=$sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($value))
exit (([BitConverter]::ToInt32($d,0) -band 0x3fffffff) + 1)
"#;

const WINDOWS_SIGNED: &str = r#"
$ErrorActionPreference='Stop'
$drivers=@(Get-CimInstance Win32_PnPSignedDriver)
foreach ($service in @('viostor','vioser','netkvm')) {
    $devices=@(Get-CimInstance Win32_PnPEntity -Filter "Service='$service'")
    if ($devices.Count -ne 1 -or $devices[0].ConfigManagerErrorCode -ne 0) { exit 1 }
    $items=@($drivers | Where-Object DeviceID -eq $devices[0].DeviceID)
    if ($items.Count -ne 1 -or !$items[0].IsSigned) { exit 1 }
}
exit 0
"#;

pub(super) fn windows_witness_script(nonce: [u8; 16], targets: &WitnessTargets) -> String {
    use std::fmt::Write;
    let mut script = String::from("$ErrorActionPreference='Stop'\n");
    writeln!(
        script,
        "$nonce=[byte[]]@({})",
        nonce
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",")
    )
    .expect("String write");
    let mut probes = String::new();
    for (i, socket) in targets.tcp.iter().enumerate() {
        writeln!(
            probes,
            "if (!(Probe '{}' {} $true $nonce {})) {{exit 1}}",
            socket.ip(),
            socket.port(),
            if i == 1 { "$true" } else { "$false" }
        )
        .expect("String write");
    }
    for (i, socket) in targets.udp.iter().enumerate().rev() {
        writeln!(
            probes,
            "if (!(Probe '{}' {} $false $nonce {})) {{exit 1}}",
            socket.ip(),
            socket.port(),
            if i == 1 { "$true" } else { "$false" }
        )
        .expect("String write");
    }
    let dns = crate::vm::guest::network_probe::dns_query(&nonce);
    writeln!(
        probes,
        "$dns=[byte[]]@({})",
        dns.iter().map(u8::to_string).collect::<Vec<_>>().join(",")
    )
    .expect("String write");
    writeln!(
        probes,
        "if (!(Probe '{}' 53 $false $dns $false)) {{exit 1}}",
        targets.dns.ip()
    )
    .expect("String write");
    probes.push_str("if (!(Probe '10.0.2.3' 53 $false $dns $false)) {exit 1}\n");
    script.push_str(r"
$n=@(Get-NetAdapter | Where-Object Status -eq 'Up')
if ($n.Count -ne 1) {exit 1}
$i=$n[0].ifIndex
$a=@(Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4)
if ($a.Count -ne 1 -or $a[0].IPAddress -ne '10.0.2.15' -or $a[0].PrefixLength -ne 24) {exit 1}
$r=@(Get-NetRoute -InterfaceIndex $i -AddressFamily IPv4 | Where-Object DestinationPrefix -eq '0.0.0.0/0')
if (!$r.Count -or @($r | Where-Object NextHop -ne '10.0.2.2').Count) {exit 1}
if (@(Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv6 | Where-Object IPAddress -notmatch '^fe[89ab]').Count) {exit 1}
if (@(Get-NetRoute -InterfaceIndex $i -AddressFamily IPv6 | Where-Object DestinationPrefix -eq '::/0').Count) {exit 1}

function Probe($ip,$port,$tcp,$data,$v6) {
    $af=if ($v6) {'InterNetworkV6'} else {'InterNetwork'}
    $kind=if ($tcp) {'Stream'} else {'Dgram'}
    $proto=if ($tcp) {'Tcp'} else {'Udp'}
    $s=New-Object Net.Sockets.Socket $af,$kind,$proto
    try {
        if (!$v6) {
            $s.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Parse('10.0.2.15'),0))
        }
        $to=[Net.IPEndPoint]::new([Net.IPAddress]::Parse($ip),$port)
        try {
            if ($tcp) {
                $async=$s.BeginConnect($to,$null,$null)
                if (!$async.AsyncWaitHandle.WaitOne(1000)) {return (!$v6)}
                $s.EndConnect($async)
                return $false
            }
            return (!$v6 -and $s.SendTo($data,$to) -eq $data.Length)
        } catch {
            $e=$_.Exception
            while ($e -and $e -isnot [Net.Sockets.SocketException]) {$e=$e.InnerException}
            if (!$e) {return $false}
            if ($v6) {return ($e.SocketErrorCode -in @('NetworkUnreachable','AddressNotAvailable'))}
            return ($tcp -and $e.SocketErrorCode -in @('ConnectionRefused','ConnectionReset','TimedOut'))
        }
    } finally {$s.Dispose()}
}
");
    // Evaluate SendTo before checking the address-family expectation.
    script = script.replace(
        "return (!$v6 -and $s.SendTo($data,$to) -eq $data.Length)",
        "$sent=$s.SendTo($data,$to)\n            return (!$v6 -and $sent -eq $data.Length)",
    );
    script.push_str(&probes);
    script.push_str(r"
$neighbor=@(Get-NetNeighbor -InterfaceIndex $i -IPAddress '10.0.2.2' | Where-Object State -eq 'Reachable')
if ($neighbor.Count -ne 1) {exit 1}
exit 0
");
    script
}

async fn run_windows_overlay_guest_checks(
    guest: &mut super::SerialGuest,
    signal: &Shutdown,
    checked: String,
    script: String,
) -> Result<[u32; 3], NativeRefusal> {
    use arx_guest::protocol::ScriptStatus;
    if guest.run_script(signal, checked, 30).await != Ok((ScriptStatus::Exited, Some(0)))
        || guest
            .run_script(signal, WINDOWS_SIGNED.to_owned(), 30)
            .await
            != Ok((ScriptStatus::Exited, Some(0)))
        || guest.run_script(signal, script, 30).await != Ok((ScriptStatus::Exited, Some(0)))
        || guest
            .run_script(signal, "Start-Sleep -Seconds 60".to_owned(), 2)
            .await
            != Ok((ScriptStatus::TimedOut, None))
    {
        return Err(NativeRefusal::GuestEndpointUnverified);
    }
    let mut fingerprints = [0; 3];
    for (kind, fingerprint) in fingerprints.iter_mut().enumerate() {
        let script = format!("$identityKind={kind}\n{WINDOWS_IDENTITY}");
        match guest.run_script(signal, script, 30).await {
            Ok((ScriptStatus::Exited, Some(value @ 1..=0x4000_0000))) => {
                *fingerprint = value;
            }
            _ => return Err(NativeRefusal::GuestEndpointUnverified),
        }
    }
    Ok(fingerprints)
}

async fn verify_windows_installed_overlays(
    commands: &RecipeCommands<'_>,
    workspace: &QualifiedWorkspace,
    network: &super::super::test::NetworkInputs,
    checked: &str,
    disk_path: &LocalPath,
    golden_pair: (&mut PathPin, &mut PathPin),
    pinned: (ArtifactPin, ArtifactPin),
) -> Result<[u8; 16], NativeRefusal> {
    use std::rc::Rc;
    const DISK: u64 = 40 * GIB;
    let reason = NativeRefusal::InstallerPhaseUnavailable;
    let (golden, golden_vars) = golden_pair;
    let (pinned_disk, pinned_vars) = pinned;
    let mut identities = [[0; 3]; 2];
    let mut boot_identity = [0; 16];
    getrandom::fill(&mut boot_identity).map_err(|_| reason)?;
    for (index, identity) in identities.iter_mut().enumerate() {
        let (overlay, overlay_id) = commands
            .make_disk(
                "windows-verify.qcow2",
                DISK,
                Some(bound_pin(disk_path, golden, DISK + GIB)?),
                5 + index as u64 * 2,
            )
            .await?;
        let vars = workspace.stage_bytes(
            "windows-verify-vars.fd",
            &held_bytes(golden_vars, 16 << 20)?,
        )?;
        let verify_vars_id = vars.identity;
        let backing = bound_pin(disk_path, golden, DISK + GIB)?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|_| reason)?;
        if !host_dns_servers().is_ok_and(|resolvers| network.witnesses.valid(&resolvers)) {
            return Err(reason);
        }
        let (witnesses, targets) = network::Witnesses::prepare(&network.witnesses, nonce)
            .await
            .map_err(|_| reason)?;
        let script = windows_witness_script(nonce, &targets);
        let checked = checked.to_owned();
        let signal = commands.cancel.clone();
        let fingerprint = Rc::new(Cell::new(None));
        let received = fingerprint.clone();
        let verified = Box::pin(commands.install_or_boot(
            BootFiles {
                disk: overlay,
                vars,
                backing: Some(backing),
                media: vec![],
            },
            None,
            None,
            6 + index as u64 * 2,
            |guest| {
                Box::pin(async move {
                    let fingerprints =
                        run_windows_overlay_guest_checks(guest, &signal, checked, script).await?;
                    received.set(Some(fingerprints));
                    Ok(())
                })
            },
        ))
        .await;
        let receipts = witnesses.settle().await.map_err(|_| reason)?;
        verified?;
        if receipts != 0
            || !host_dns_servers().is_ok_and(|resolvers| network.witnesses.valid(&resolvers))
        {
            return Err(NativeRefusal::NetworkFenceUnverified);
        }
        *identity = fingerprint.get().ok_or(reason)?;
        sink::discard_owned(&workspace.root.leaf, "windows-verify.qcow2", overlay_id)
            .map_err(|_| reason)?;
        sink::discard_owned(
            &workspace.root.leaf,
            "windows-verify-vars.fd",
            verify_vars_id,
        )
        .map_err(|_| reason)?;
    }
    if identities[0]
        .iter()
        .zip(identities[1])
        .any(|(a, b)| *a == b)
        || hash_at_rest(golden, DISK + GIB, commands.deadline.into_std())? != pinned_disk
        || hash_at_rest(golden_vars, 16 << 20, commands.deadline.into_std())? != pinned_vars
    {
        return Err(reason);
    }
    Ok(boot_identity)
}

async fn run_windows_setup_and_finalize(
    commands: &RecipeCommands<'_>,
    budget: &crate::vm::runtime::InstallerBudget,
    readiness: String,
    disk: (&LocalPath, FileIdentity),
    vars: (&LocalPath, FileIdentity),
    run_id: [u8; 16],
) -> Result<(PathPin, PathPin, ArtifactPin, ArtifactPin, (bool, bool)), NativeRefusal> {
    use crate::vm::runtime::InstallerPhase;
    use crate::vm::{ArtifactEvidence, ArtifactSlot, PairSlots};
    use arx_guest::protocol::ScriptStatus;
    const DISK: u64 = 40 * GIB;
    const LIMIT: Duration = Duration::from_hours(3);
    let reason = NativeRefusal::InstallerPhaseUnavailable;
    let (disk_path, disk_id) = disk;
    let (vars_path, vars_id) = vars;
    let candidate = || -> Result<BootFiles, NativeRefusal> {
        Ok(BootFiles {
            disk: open_material(disk_path, Some(disk_id), true)?,
            vars: open_material(vars_path, Some(vars_id), true)?,
            backing: None,
            media: vec![],
        })
    };
    let signal = commands.cancel.clone();
    Box::pin(
        commands.install_or_boot(candidate()?, None, None, 3, |guest| {
            Box::pin(async move {
                if guest.run_script(&signal, readiness, 30).await
                    != Ok((ScriptStatus::Exited, Some(0)))
                    || guest
                        .run_script(&signal, WINDOWS_SIGNED.to_owned(), 30)
                        .await
                        != Ok((ScriptStatus::Exited, Some(0)))
                {
                    return Err(NativeRefusal::GuestEndpointUnverified);
                }
                Ok(())
            })
        }),
    )
    .await?;
    let slots = PairSlots {
        disk: ArtifactSlot {
            generation: run_id,
            role: "disk",
            key: [1; 16],
        },
        vars: ArtifactSlot {
            generation: run_id,
            role: "vars",
            key: [2; 16],
        },
    };
    let finalize = budget
        .stage(InstallerPhase::WindowsFinalize, LIMIT)
        .ok_or(reason)?;
    let released =
        Box::pin(
            commands.install_or_boot(candidate()?, Some(finalize), Some(slots), 4, |_| {
                Box::pin(async { Err(NativeRefusal::InstallerPhaseMismatch) })
            }),
        )
        .await?
        .ok_or(reason)?;
    let mut golden = open_material(disk_path, Some(disk_id), false)?;
    let mut golden_vars = open_material(vars_path, Some(vars_id), false)?;
    let pinned_disk = hash_at_rest(&mut golden, DISK + GIB, commands.deadline.into_std())?;
    let pinned_vars = hash_at_rest(&mut golden_vars, 16 << 20, commands.deadline.into_std())?;
    let proof = released
        .observe(
            slots,
            [
                ArtifactEvidence {
                    identity: disk_id,
                    directory: run_id,
                    pin: pinned_disk,
                },
                ArtifactEvidence {
                    identity: vars_id,
                    directory: run_id,
                    pin: pinned_vars,
                },
            ],
            commands.deadline.into_std(),
        )
        .map_err(|_| NativeRefusal::InstallerPhaseUnavailable)?;
    if proof != (true, true) {
        return Err(reason);
    }
    drop(released);
    commands.inspect_golden(&golden, DISK, 9).await?;
    Ok((golden, golden_vars, pinned_disk, pinned_vars, proof))
}

async fn run_windows_initial_setup(
    commands: &RecipeCommands<'_>,
    workspace: &QualifiedWorkspace,
    setup: &super::HeldAsset,
    input: &super::WindowsInputs,
    budget: &crate::vm::runtime::InstallerBudget,
    seed_bytes: &[u8],
) -> Result<
    (
        (LocalPath, FileIdentity),
        (LocalPath, FileIdentity),
        FileIdentity,
    ),
    NativeRefusal,
> {
    use crate::vm::runtime::InstallerPhase;
    const DISK: u64 = 40 * GIB;
    const LIMIT: Duration = Duration::from_hours(3);
    let reason = NativeRefusal::InstallerPhaseUnavailable;
    let (disk, disk_id) = commands.make_disk("windows.qcow2", DISK, None, 1).await?;
    let disk_path = disk.path.clone();
    let (_, vars) = setup.stage_setup_vars(workspace)?;
    let (vars_id, vars_path) = (vars.identity, vars.path.clone());
    let staged = workspace.stage_bytes("windows-answer.iso", seed_bytes)?;
    let (seed_id, seed_path) = (staged.identity, staged.path.clone());
    drop(staged);
    let mut seed = open_material(&seed_path, Some(seed_id), false)?;
    let seed_pin = hash_at_rest(&mut seed, 40 << 20, commands.deadline.into_std())?;
    if seed_pin.sha256 != crate::vm::qualification_record::digest(seed_bytes) {
        return Err(reason);
    }
    let setup_stage = budget
        .stage(InstallerPhase::WindowsSetup, LIMIT)
        .ok_or(reason)?;
    Box::pin(commands.install_or_boot(
        BootFiles {
            disk,
            vars,
            backing: None,
            media: vec![
                (
                    ArtifactRole::WindowsInstallIso,
                    bound_pin(&input.iso.pin.path, &input.iso.pin, 32 * GIB)?,
                ),
                (ArtifactRole::WindowsAnswerSeed, seed),
                (
                    ArtifactRole::WindowsDriverMedium,
                    bound_pin(
                        &input.driver_medium.pin.path,
                        &input.driver_medium.pin,
                        2 * GIB,
                    )?,
                ),
            ],
        },
        Some(setup_stage),
        None,
        2,
        |_| Box::pin(async { Err(NativeRefusal::InstallerPhaseMismatch) }),
    ))
    .await?;
    setup.read()?;
    Ok(((disk_path, disk_id), (vars_path, vars_id), seed_id))
}

pub(in super::super) async fn run_windows(
    baseline: &Baseline,
    cancel: &Shutdown,
) -> Result<RecipeProbe, NativeRefusal> {
    use crate::vm::qualification_record::{Observation, RecipeIdentity};
    use crate::vm::runtime::{InstallerBudget, InstallerRecipe};

    const PEAK: u64 = 83 * GIB;
    const LIMIT: Duration = Duration::from_hours(3);
    let reason = NativeRefusal::InstallerPhaseUnavailable;
    let held = &baseline.held;
    if !held.full_test {
        return Err(NativeRefusal::QualificationMissing);
    }
    let network = held.network.as_ref().ok_or(reason)?;
    let setup = held.windows_setup_vars.as_ref().map_err(|reason| *reason)?;
    let input = held.windows_recipe.as_ref().map_err(|reason| *reason)?;
    let bundle = held.bundle.as_ref().ok_or(reason)?;
    let budget = InstallerBudget::start(InstallerRecipe::Windows);
    let deadline = budget.clip(LIMIT);
    let workspace = QualifiedWorkspace::claim(baseline, "windows", PEAK)?;
    let cwd = held.trial.path.join("paused-cwd").map_err(|_| reason)?;
    let commands = RecipeCommands {
        baseline,
        workspace: &workspace,
        bundle,
        cwd,
        peak: PEAK,
        cancel,
        deadline,
    };
    commands.live()?;
    let (firmware, vars_seed, receipt) = load_stock_firmware_assets(bundle, deadline.into_std())?;
    let (prepared, seed_bytes) = input.prepare(&firmware, &vars_seed, &receipt)?;
    let identity = RecipeIdentity {
        recipe_id: crate::vm::template::windows_recipe_id(),
        recipe_sha256: prepared.digest,
    };
    let ((disk_path, disk_id), (vars_path, vars_id), seed_id) =
        run_windows_initial_setup(&commands, &workspace, setup, input, &budget, &seed_bytes)
            .await?;

    let (mut golden, mut golden_vars, pinned_disk, pinned_vars, proof) =
        run_windows_setup_and_finalize(
            &commands,
            &budget,
            prepared.image.probe(true),
            (&disk_path, disk_id),
            (&vars_path, vars_id),
            baseline.run(),
        )
        .await?;
    let boot_identity = verify_windows_installed_overlays(
        &commands,
        &workspace,
        network,
        &prepared.image.probe(false),
        &disk_path,
        (&mut golden, &mut golden_vars),
        (pinned_disk, pinned_vars),
    )
    .await?;
    drop((golden, golden_vars));
    cleaned_workspace(
        workspace,
        &[
            ("windows.qcow2", disk_id),
            ("setup-vars.fd", vars_id),
            ("windows-answer.iso", seed_id),
        ],
    )?;
    Ok(RecipeProbe {
        recipe: Observation::WindowsRecipeVerified {
            recipe: identity,
            offline_setup_and_boot_next: true,
            signed_drivers: true,
            installed_readiness: true,
            disk_only_finalize: true,
            registry_generalized: proof.0,
            state_ini_generalized: proof.1,
            media_free_health: true,
            distinct_clone_identities: true,
            pair_unchanged: true,
            installed_isolation: true,
        },
        endpoint: Observation::TestInstalledEndpoint {
            recipe: identity,
            boot_identity,
            live_job_and_same_peer: true,
            nonce_bound_script: true,
            script_contained: true,
            clean_stop: true,
        },
    })
}
