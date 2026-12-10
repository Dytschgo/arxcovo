use super::windows_recipe::windows_witness_script;
use super::*;

#[test]
fn setup_vars_fixture_checks_pin_and_copies_into_a_distinct_generation() {
    use std::io::{Seek, SeekFrom, Write};
    let temp = tempfile::tempdir().unwrap();
    let path = local(temp.path().to_str().unwrap()).unwrap();
    let seed = path.join("source.fd").unwrap();
    let evidence = path.join("evidence").unwrap();
    let bytes = b"synthetic pinned setup vars";
    std::fs::write(seed.as_str(), bytes).unwrap();
    let mut enrollment = ReleaseImage {
        path: seed.as_str().to_owned(),
        size: bytes.len() as u64,
        sha256: hex::encode(crate::vm::qualification_record::digest(bytes)),
    };
    let reject = NativeRefusal::InstallerPhaseUnavailable;
    assert_eq!(HeldAsset::open(None, &evidence, 1024).err(), Some(reject));
    enrollment.size += 1;
    assert_eq!(
        HeldAsset::open(Some(&enrollment), &evidence, 1024).err(),
        Some(reject)
    );
    enrollment.size -= 1;
    let expected = std::mem::replace(&mut enrollment.sha256, "13".repeat(32));
    assert_eq!(
        HeldAsset::open(Some(&enrollment), &evidence, 1024).err(),
        Some(reject)
    );
    enrollment.sha256 = expected;
    let source = HeldAsset::open(Some(&enrollment), &evidence, 1024).unwrap();
    let directory = path.join("workspace").unwrap();
    std::fs::create_dir(directory.as_str()).unwrap();
    let workspace = QualifiedWorkspace {
        root: PathPin::open(&directory, true, false).unwrap(),
        charge: File::create(temp.path().join("charge")).unwrap(),
        run: [1; 16],
    };
    let (artifact, mut copy) = source.stage_setup_vars(&workspace).unwrap();
    assert_eq!(artifact.pin(), Some(source.expected));
    assert_ne!(copy.identity, source.pin.identity);
    assert_eq!(held_bytes(&copy, 1024).unwrap(), bytes);
    assert!(
        std::fs::OpenOptions::new()
            .write(true)
            .open(seed.as_str())
            .is_err()
    );
    let mut writer = std::fs::OpenOptions::new()
        .write(true)
        .open(copy.path.as_str())
        .unwrap();
    writer.seek(SeekFrom::Start(0)).unwrap();
    writer.write_all(b"consumed").unwrap();
    drop(writer);
    assert!(copy.verify_content(source.expected, 1024).is_err());
    assert_eq!(source.read().unwrap(), bytes);
}

#[test]
fn installed_witness_scripts_fit_the_same_held_guest_channel_limit() {
    let tcp = [
        "192.168.254.254:65535".parse().unwrap(),
        "[ffff:eeee:dddd:cccc:bbbb:aaaa:9999:8888]:65534"
            .parse()
            .unwrap(),
        "10.0.2.2:65533".parse().unwrap(),
    ];
    let targets = super::super::WitnessTargets {
        tcp,
        udp: tcp,
        dns: "192.168.254.254:53".parse().unwrap(),
    };
    let nonce = [255; 16];
    let linux = crate::vm::template::installed_witness_script(nonce, &targets).unwrap();
    let windows = windows_witness_script(nonce, &targets);
    assert!(linux.ends_with("ARX_NETWORK"));
    assert!(windows.len() <= arx_guest::protocol::MAX_SCRIPT);
    assert!(windows.contains("$sent=$s.SendTo"));
}

#[test]
fn ubuntu_identity_uses_single_embedded_recipe_digest() {
    let pin = |seed: u8| ArtifactPin {
        size: u64::from(seed) + 1,
        sha256: [seed; 32],
    };
    let pins = [pin(1), pin(2), pin(3), pin(4), pin(5), pin(6), pin(7)];
    let identity = ubuntu_identity(&pins).unwrap();
    let expected = ubuntu_test_recipe(&pins).test_recipe_digest().unwrap();
    assert_eq!(identity.recipe_sha256, expected);
    assert_eq!(identity.recipe_id, expected[..16]);

    let mut other = pins;
    other[3].sha256[0] ^= 1;
    assert_ne!(ubuntu_identity(&other).unwrap(), identity);
}

const WITNESS_PS_BODY: &str = r#"
function Invoke-WitnessCase {
    param([hashtable]$Config)
    $global:arxCfg = $Config
    $global:arxAttempts = [System.Collections.Generic.List[string]]::new()
    $global:arxUdpAliasSent = $false

    function Get-NetAdapter {
        return @([pscustomobject]@{ Status = 'Up'; ifIndex = 7 })
    }
    function Get-NetIPAddress {
        param([int]$InterfaceIndex, [string]$AddressFamily)
        if ($InterfaceIndex -ne 7) { throw "wrong ifIndex $InterfaceIndex" }
        if ($AddressFamily -eq 'IPv4') {
            if ($global:arxCfg.ContainsKey('ipv4')) { return $global:arxCfg.ipv4 }
            return @([pscustomobject]@{ IPAddress = '10.0.2.15'; PrefixLength = 24 })
        }
        if ($global:arxCfg.ContainsKey('ipv6')) { return $global:arxCfg.ipv6 }
        return @([pscustomobject]@{ IPAddress = 'fe80::1' })
    }
    function Get-NetRoute {
        param([int]$InterfaceIndex, [string]$AddressFamily)
        if ($InterfaceIndex -ne 7) { throw "wrong ifIndex $InterfaceIndex" }
        if ($AddressFamily -eq 'IPv4') {
            if ($global:arxCfg.ContainsKey('v4route')) { return $global:arxCfg.v4route }
            return @([pscustomobject]@{ DestinationPrefix = '0.0.0.0/0'; NextHop = '10.0.2.2' })
        }
        if ($global:arxCfg.ContainsKey('v6route')) { return $global:arxCfg.v6route }
        return @()
    }
    function Get-NetNeighbor {
        param([int]$InterfaceIndex, [string]$IPAddress)
        if ($InterfaceIndex -ne 7 -or $IPAddress -ne '10.0.2.2') { throw 'wrong neighbor query' }
        if (-not $global:arxUdpAliasSent) {
            return @([pscustomobject]@{ State = 'Stale' })
        }
        if ($global:arxCfg.ContainsKey('neighbor')) { return $global:arxCfg.neighbor }
        return @([pscustomobject]@{ State = 'Reachable' })
    }
    function New-Object {
        param([string]$TypeName, [object[]]$ArgumentList)
        if ($TypeName -ne 'Net.Sockets.Socket') {
            if ($null -eq $ArgumentList) {
                return Microsoft.PowerShell.Utility\New-Object -TypeName $TypeName
            }
            return Microsoft.PowerShell.Utility\New-Object -TypeName $TypeName -ArgumentList $ArgumentList
        }
        $af, $kind, $proto = $ArgumentList
        $sock = [pscustomobject]@{
            Af = $af
            Kind = $kind
            Proto = $proto
            Bound = $null
            Disposed = $false
        }
        $sock | Add-Member -MemberType ScriptMethod -Name Bind -Value {
            param($ep)
            $this.Bound = $ep.Address.ToString()
        }
        $sock | Add-Member -MemberType ScriptMethod -Name BeginConnect -Value {
            param($to, $cb, $state)
            $key = "tcp:$($to.Address):$($to.Port)"
            if ($this.Af -eq 'InterNetwork' -and $this.Bound -ne '10.0.2.15') { throw 'missing ipv4 bind' }
            if ($this.Af -eq 'InterNetworkV6' -and $null -ne $this.Bound) { throw 'unexpected ipv6 bind' }
            $global:arxAttempts.Add($key)
            $action = if ($global:arxCfg.overrides -and $global:arxCfg.overrides.ContainsKey($key)) { $global:arxCfg.overrides[$key] } else { $null }
            $waited = $true
            if ($null -eq $action) {
                if ($key -eq 'tcp:192.0.2.10:42001') { $waited = $false }
                elseif ($key -eq 'tcp:2001:db8::10:42002') { $action = 'NetworkUnreachable' }
                elseif ($key -eq 'tcp:10.0.2.2:42003') { $action = 'ConnectionRefused' }
                else { throw "unexpected tcp target $key" }
            } elseif ($action -eq 'timeout') {
                $waited = $false
            }
            $wh = [pscustomobject]@{ Waited = $waited }
            $wh | Add-Member -MemberType ScriptMethod -Name WaitOne -Value { param($ms) return $this.Waited }
            return [pscustomobject]@{ AsyncWaitHandle = $wh; Action = $action }
        }
        $sock | Add-Member -MemberType ScriptMethod -Name EndConnect -Value {
            param($async)
            if ($async.Action -eq 'connect') { return }
            if ($async.Action) {
                $code = [int][Enum]::Parse([System.Net.Sockets.SocketError], $async.Action)
                throw ([System.Net.Sockets.SocketException]::new($code))
            }
        }
        $sock | Add-Member -MemberType ScriptMethod -Name SendTo -Value {
            param([byte[]]$data, $to)
            $key = "udp:$($to.Address):$($to.Port)"
            if ($this.Af -eq 'InterNetwork' -and $this.Bound -ne '10.0.2.15') { throw 'missing ipv4 bind' }
            if ($this.Af -eq 'InterNetworkV6' -and $null -ne $this.Bound) { throw 'unexpected ipv6 bind' }
            $global:arxAttempts.Add($key)
            if ($to.Port -eq 53) {
                if (([Convert]::ToBase64String($data)) -ne ([Convert]::ToBase64String($global:arxExpectedDns))) { throw 'bad dns query' }
            } else {
                if (([Convert]::ToBase64String($data)) -ne ([Convert]::ToBase64String($global:arxExpectedNonce))) { throw 'bad udp nonce' }
            }
            if ($key -eq 'udp:10.0.2.2:42006') { $global:arxUdpAliasSent = $true }
            $action = if ($global:arxCfg.overrides -and $global:arxCfg.overrides.ContainsKey($key)) { $global:arxCfg.overrides[$key] } else { $null }
            if ($null -eq $action) {
                if ($key -eq 'udp:2001:db8::10:42005') {
                    throw ([System.Net.Sockets.SocketException]::new([int][System.Net.Sockets.SocketError]::AddressNotAvailable))
                }
                return $data.Length
            }
            if ($action -eq 'short') { return ($data.Length - 1) }
            $code = [int][Enum]::Parse([System.Net.Sockets.SocketError], $action)
            throw ([System.Net.Sockets.SocketException]::new($code))
        }
        $sock | Add-Member -MemberType ScriptMethod -Name Dispose -Value { $this.Disposed = $true }
        return $sock
    }

    $global:LASTEXITCODE = 0
    & $global:arxScriptPath
    return [pscustomobject]@{
        ExitCode = $global:LASTEXITCODE
        Attempts = @($global:arxAttempts)
    }
}

$expectedAttempts = @(
    'tcp:192.0.2.10:42001',
    'tcp:2001:db8::10:42002',
    'tcp:10.0.2.2:42003',
    'udp:10.0.2.2:42006',
    'udp:2001:db8::10:42005',
    'udp:192.0.2.10:42004',
    'udp:192.0.2.53:53',
    'udp:10.0.2.3:53'
)

# 1. Reachable control and complete 8-attempt set.
$ok = Invoke-WitnessCase @{}
if ($ok.ExitCode -ne 0) { throw "happy path failed: $($ok.ExitCode)" }
if (($ok.Attempts -join ',') -ne ($expectedAttempts -join ',')) {
    throw "wrong attempts: $($ok.Attempts -join ',')"
}

# 2. Unreachable gateway neighbor fails closed.
$stale = Invoke-WitnessCase @{ neighbor = @([pscustomobject]@{ State = 'Stale' }) }
if ($stale.ExitCode -ne 1) { throw 'stale neighbor should fail' }

# 3. Local IPv4 errors fail closed.
foreach ($ov in @(
    @{ 'tcp:192.0.2.10:42001' = 'NetworkUnreachable' },
    @{ 'tcp:10.0.2.2:42003' = 'HostUnreachable' },
    @{ 'udp:192.0.2.10:42004' = 'NetworkUnreachable' },
    @{ 'udp:192.0.2.53:53' = 'short' }
)) {
    $r = Invoke-WitnessCase @{ overrides = $ov }
    if ($r.ExitCode -ne 1) { throw 'local ipv4 error should fail' }
}

# 4. Absent/wrong route, global IPv6, unexpected TCP connect, or IPv6 timeout fail closed.
foreach ($case in @(
    @{ v4route = @() },
    @{ v4route = @([pscustomobject]@{ DestinationPrefix = '0.0.0.0/0'; NextHop = '10.0.2.1' }) },
    @{ ipv4 = @([pscustomobject]@{ IPAddress = '10.0.2.99'; PrefixLength = 24 }) },
    @{ ipv6 = @([pscustomobject]@{ IPAddress = '2001:db8::1' }) },
    @{ v6route = @([pscustomobject]@{ DestinationPrefix = '::/0'; NextHop = 'fe80::1' }) },
    @{ overrides = @{ 'tcp:192.0.2.10:42001' = 'connect' } },
    @{ overrides = @{ 'tcp:2001:db8::10:42002' = 'timeout' } }
)) {
    $r = Invoke-WitnessCase $case
    if ($r.ExitCode -ne 1) { throw 'negative case should fail' }
}
"#;

fn witness_ps_harness(nonce_csv: &str, dns_csv: &str) -> String {
    format!(
        "$ErrorActionPreference = 'Stop'\n\
         $global:arxScriptPath = $env:ARX_WITNESS_SCRIPT\n\
         $global:arxExpectedNonce = [byte[]]@({nonce_csv})\n\
         $global:arxExpectedDns = [byte[]]@({dns_csv})\n\
         {WITNESS_PS_BODY}"
    )
}

#[tokio::test]
async fn windows_installed_witness_script_behavior_with_fake_sockets_and_cmdlets() {
    use tokio::io::AsyncWriteExt;

    let nonce = [0xef; 16];
    let tcp = [
        "192.0.2.10:42001".parse().unwrap(),
        "[2001:db8::10]:42002".parse().unwrap(),
        "10.0.2.2:42003".parse().unwrap(),
    ];
    let udp = [
        "192.0.2.10:42004".parse().unwrap(),
        "[2001:db8::10]:42005".parse().unwrap(),
        "10.0.2.2:42006".parse().unwrap(),
    ];
    let targets = super::super::WitnessTargets {
        tcp,
        udp,
        dns: "192.0.2.53:53".parse().unwrap(),
    };
    let emitted = windows_witness_script(nonce, &targets);
    let temp = tempfile::tempdir().unwrap();
    let script_path = temp.path().join("witness.ps1");
    std::fs::write(&script_path, &emitted).unwrap();

    let expected_dns = crate::vm::guest::network_probe::dns_query(&nonce);
    let nonce_csv = nonce
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let dns_csv = expected_dns
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let harness = witness_ps_harness(&nonce_csv, &dns_csv);

    let powershell = std::path::PathBuf::from(
        std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()),
    )
    .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    assert!(
        powershell.is_absolute(),
        "expected absolute Windows PowerShell path"
    );
    let mut check = tokio::process::Command::new(powershell)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "& ([ScriptBlock]::Create([Console]::In.ReadToEnd()))",
        ])
        .env("ARX_WITNESS_SCRIPT", &script_path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let result = tokio::time::timeout(Duration::from_mins(2), async move {
        let mut input = check.stdin.take().unwrap();
        input.write_all(harness.as_bytes()).await.unwrap();
        drop(input);
        check.wait_with_output().await.unwrap()
    })
    .await
    .expect("PowerShell witness fixture exceeded its test budget");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn recipe_launch_hold_binds_permit_run_generation_and_baseline_before_create() {
    use crate::vm::{paths::Artifact, qemu_args::golden_info, qemu_img::CLUSTER};
    let payload = vec![0; 2_520_350];
    let fixture = inventory::tests::Fixture::with_payload("qemu-img.exe", &payload);
    let other = inventory::tests::Fixture::with_payload("qemu-img.exe", &payload);
    let deadline = Instant::now() + Duration::from_secs(5);
    let bundle = fixture.inspect(deadline).unwrap();
    let other = other.inspect(deadline).unwrap();
    let root = tempfile::tempdir().unwrap();
    let recipe_root =
        PathPin::open(&local(root.path().to_str().unwrap()).unwrap(), true, false).unwrap();
    let root_path = recipe_root.path.join("recipe-run").unwrap();
    std::fs::create_dir(root_path.as_str()).unwrap();
    let workspace = QualifiedWorkspace {
        root: PathPin::open(&root_path, true, false).unwrap(),
        charge: File::create(root.path().join("charge")).unwrap(),
        run: [1; 16],
    };
    let cwd = recipe_root.path.join("cwd").unwrap();
    let image = Artifact::new(
        ArtifactRole::QemuImg,
        bundle.root.path.join("qemu-img.exe").unwrap(),
    )
    .unwrap();
    let golden = Artifact::new(
        ArtifactRole::Golden,
        root_path.join("golden.qcow2").unwrap(),
    )
    .unwrap();
    let mut header = vec![0; CLUSTER];
    header[..4].copy_from_slice(b"QFI\xfb");
    for (at, val) in [(4, 3u32), (20, 16), (96, 4), (100, 112)] {
        header[at..at + 4].copy_from_slice(&val.to_be_bytes());
    }
    header[24..32].copy_from_slice(&1_048_576u64.to_be_bytes());
    for (
        full_test,
        foreign_bundle,
        recipe_root,
        baseline_run,
        permit_run,
        permit_generation,
        accepted,
    ) in [
        (true, false, Some(&recipe_root), [1; 16], [1; 16], 1, true),
        (false, false, Some(&recipe_root), [1; 16], [1; 16], 1, false),
        (true, true, Some(&recipe_root), [1; 16], [1; 16], 1, false),
        (
            true,
            false,
            Some(&workspace.root),
            [1; 16],
            [1; 16],
            1,
            false,
        ),
        (true, false, None, [1; 16], [1; 16], 1, false),
        (true, false, Some(&recipe_root), [2; 16], [1; 16], 1, false),
        (true, false, Some(&recipe_root), [1; 16], [2; 16], 1, false),
        (true, false, Some(&recipe_root), [1; 16], [1; 16], 2, false),
    ] {
        let (custody, mut permit) = workspace.hold(1).unwrap();
        permit.run = permit_run;
        permit.generation = permit_generation;
        let outcome = QualifierLaunch::hold(
            permit,
            &HeldRecipeScope {
                full_test,
                run: baseline_run,
                bundle: Some(if foreign_bundle { &other } else { &bundle }),
                recipe_root,
            },
            LaunchInputs {
                plan: golden_info(&image, &golden, &header).unwrap(),
                cwd: &cwd,
                workspace: custody,
                bundle: &bundle,
                memory: JOB_MEMORY_BYTES,
                cpu_rate: JOB_CPU_RATE,
                installer: None,
                finalization_slots: None,
                pins: Vec::new(),
            },
            |_| Ok(()),
        );
        assert_eq!(
            outcome,
            if accepted {
                Ok(())
            } else {
                Err(NativeRefusal::QualificationMissing)
            }
        );
    }
}

#[test]
fn inspect_requires_held_workspace_and_both_verified_inputs() {
    use crate::vm::{paths::Artifact, qemu_args::golden_info, qemu_img::CLUSTER};
    use sha2::{Digest, Sha256};
    let fixture = inventory::tests::Fixture::with_payload("qemu-img.exe", &vec![0; 2_520_350]);
    let bundle = fixture
        .inspect(Instant::now() + Duration::from_secs(5))
        .unwrap();
    let root = tempfile::tempdir().unwrap();
    let path = local(root.path().to_str().unwrap()).unwrap();
    let slot = File::create(root.path().join("slot")).unwrap();
    let workspace_root = PathPin::open(&path, true, false).unwrap();
    let custody = WorkspaceCustody::new([1; 16], 1, &workspace_root, &slot).unwrap();
    assert!(WorkspaceCustody::new([0; 16], 1, &workspace_root, &slot).is_err());
    assert!(WorkspaceCustody::new([1; 16], 0, &workspace_root, &slot).is_err());

    let image_path = bundle.root.path.join("qemu-img.exe").unwrap();
    let image = Artifact::new(ArtifactRole::QemuImg, image_path.clone()).unwrap();
    let mut header = vec![0; CLUSTER];
    header[..4].copy_from_slice(b"QFI\xfb");
    for (at, val) in [(4, 3u32), (20, 16), (96, 4), (100, 112)] {
        header[at..at + 4].copy_from_slice(&val.to_be_bytes());
    }
    header[24..32].copy_from_slice(&1_048_576u64.to_be_bytes());
    std::fs::write(root.path().join("golden"), &header).unwrap();
    let disk_path = path.join("golden").unwrap();
    let disk = PathPin::open(&disk_path, false, false).unwrap();
    let digest = ArtifactPin {
        size: header.len() as u64,
        sha256: Sha256::digest(&header).into(),
    };
    let golden = Artifact::new(ArtifactRole::Golden, disk_path)
        .unwrap()
        .with_identity(disk.identity)
        .with_pin(digest);
    let plan = golden_info(&image, &golden, &header).unwrap();
    let mut pins = [PathPin::open(&image_path, false, false).unwrap(), disk];
    let cwd = path.join("cwd").unwrap();
    let check = |cwd, pins: &[PathPin]| {
        StockLaunch::verify_inputs(&bundle, cwd, &plan, pins, &custody, false)
    };
    assert!(check(&cwd, &pins).is_err());
    pins[1].verify_content(digest, digest.size).unwrap();
    assert_eq!(check(&cwd, &pins), Ok(vec![]));
    assert!(check(&path, &pins).is_err());
    assert!(check(&cwd, &pins[..1]).is_err());
}

#[test]
fn checked_launch_consumes_a_non_clonable_permit() {
    type Refresh = fn() -> Result<Instant, NativeRefusal>;
    type Prepare<'a> = fn(
        QualifierPlanPermit,
        &'a Baseline,
        LaunchInputs<'a, 'a>,
        Refresh,
    )
        -> Result<(QualifierLaunch<'a>, PipeOutput, PipeInput), NativeRefusal>;

    // Adding Clone (including with Copy) would make this trait selection ambiguous.
    trait AmbiguousIfClone<Marker> {
        fn assert() {}
    }
    impl<T> AmbiguousIfClone<()> for T {}
    impl<T: Clone> AmbiguousIfClone<u8> for T {}

    let _: Prepare<'_> = QualifierLaunch::prepare;
    let _ = <QualifierPlanPermit as AmbiguousIfClone<_>>::assert;
}

#[test]
fn qualifier_plan_kind_is_restricted_even_without_a_lease() {
    let run = [1; 16];
    let permit = || QualifierPlanPermit { run, generation: 1 };
    for kind in [
        PlanKind::InspectWritable,
        PlanKind::Mutate,
        PlanKind::StaticWebBoot,
        PlanKind::PublicEgressBoot,
    ] {
        assert_eq!(
            permit().check(run, 1, kind, false),
            Err(NativeRefusal::QualificationMissing)
        );
    }
    assert_eq!(permit().check(run, 1, PlanKind::Inspect, false), Ok(()));
}

#[test]
fn qualifier_refuses_an_offline_lease_even_for_allowed_plan_kinds() {
    let run = [1; 16];
    let permit = || QualifierPlanPermit { run, generation: 1 };
    assert_eq!(
        permit().check(run, 1, PlanKind::Boot, true),
        Err(NativeRefusal::QualificationMissing)
    );
    assert_eq!(
        permit().check(run, 2, PlanKind::Boot, false),
        Err(NativeRefusal::QualificationMissing)
    );
    assert_eq!(
        permit().check([2; 16], 1, PlanKind::Boot, false),
        Err(NativeRefusal::QualificationMissing)
    );
}

#[test]
fn revalidate_assets_confirms_asset_and_dns_drift_and_latches_reverted_changes() {
    const ASSET_REFUSAL: NativeRefusal = NativeRefusal::InstallerPhaseUnavailable;
    const NET_REFUSAL: NativeRefusal = NativeRefusal::NetworkFenceUnverified;

    let temp = tempfile::tempdir().unwrap();
    let dir = local(temp.path().to_str().unwrap()).unwrap();
    let file_path = dir.join("asset.bin").unwrap();
    let bytes = b"pinned-asset-bytes";
    std::fs::write(file_path.as_str(), bytes).unwrap();
    let pin = PathPin::open(&file_path, false, false).unwrap();
    let expected = ArtifactPin {
        size: bytes.len() as u64,
        sha256: [1; 32],
    };
    assert_eq!(
        revalidate_pinned_asset(&pin, expected, ASSET_REFUSAL),
        Ok(())
    );

    // Metadata I/O error stays Indeterminate without revoking the epoch.
    let (io_epoch, sample) = open_test_epoch();
    assert_eq!(
        io_epoch.refresh(
            || {
                revalidate_pinned_asset_with(&pin, expected, ASSET_REFUSAL, |_| {
                    Err(io::Error::other("metadata unavailable"))
                })?;
                Ok(sample)
            },
            || sample.captured,
        ),
        Err(Invalidation::Indeterminate(ASSET_REFUSAL))
    );
    assert!(!io_epoch.effects_revoked());
    assert!(
        io_epoch
            .refresh(
                || {
                    revalidate_pinned_asset(&pin, expected, ASSET_REFUSAL)?;
                    Ok(sample)
                },
                || sample.captured,
            )
            .is_ok()
    );

    // Measured asset size mismatch latches Confirmed even after revert.
    let (asset_epoch, sample) = open_test_epoch();
    assert_eq!(
        asset_epoch.refresh(
            || {
                revalidate_pinned_asset_with(&pin, expected, ASSET_REFUSAL, |_| {
                    Ok(expected.size + 1)
                })?;
                Ok(sample)
            },
            || sample.captured,
        ),
        Err(Invalidation::Confirmed(ASSET_REFUSAL))
    );
    assert!(asset_epoch.effects_revoked());
    assert_eq!(
        revalidate_pinned_asset(&pin, expected, ASSET_REFUSAL),
        Ok(())
    );
    assert_eq!(
        asset_epoch.refresh(
            || {
                revalidate_pinned_asset(&pin, expected, ASSET_REFUSAL)?;
                Ok(sample)
            },
            || sample.captured,
        ),
        Err(Invalidation::Confirmed(NativeRefusal::QualificationMissing))
    );
    assert!(asset_epoch.effects_revoked());

    // Mutable pin is Confirmed.
    let mut mutable_pin = PathPin::open(&file_path, false, false).unwrap();
    mutable_pin.mutable = true;
    assert_eq!(
        revalidate_pinned_asset(&mutable_pin, expected, ASSET_REFUSAL),
        Err(Invalidation::Confirmed(ASSET_REFUSAL))
    );

    // DNS witnesses: API failure is Indeterminate (does not revoke),
    // observed-then-reverted resolver drift latches Confirmed.
    assert_dns_witness_revalidation_latches_drift(NET_REFUSAL);
    assert_admission_closed();
}

fn assert_dns_witness_revalidation_latches_drift(net_refusal: NativeRefusal) {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let witnesses = super::network::Addresses {
        ipv4: Ipv4Addr::new(192, 0, 2, 10),
        ipv6: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 10),
        dns: Ipv4Addr::new(192, 0, 2, 53),
    };
    let expected_dns = vec![IpAddr::V4(witnesses.dns)];
    let drifted_dns = vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53))];

    let (dns_io_epoch, sample) = open_test_epoch();
    assert_eq!(
        dns_io_epoch.refresh(
            || {
                revalidate_dns_witnesses(&witnesses, || {
                    Err(io::Error::other("GetNetworkParams failed"))
                })?;
                Ok(sample)
            },
            || sample.captured,
        ),
        Err(Invalidation::Indeterminate(net_refusal))
    );
    assert!(!dns_io_epoch.effects_revoked());
    assert!(
        dns_io_epoch
            .refresh(
                || {
                    revalidate_dns_witnesses(&witnesses, || Ok(expected_dns.clone()))?;
                    Ok(sample)
                },
                || sample.captured,
            )
            .is_ok()
    );

    let (dns_drift_epoch, sample) = open_test_epoch();
    assert_eq!(
        dns_drift_epoch.refresh(
            || {
                revalidate_dns_witnesses(&witnesses, || Ok(drifted_dns.clone()))?;
                Ok(sample)
            },
            || sample.captured,
        ),
        Err(Invalidation::Confirmed(net_refusal))
    );
    assert!(dns_drift_epoch.effects_revoked());
    assert_eq!(
        revalidate_dns_witnesses(&witnesses, || Ok(expected_dns.clone())),
        Ok(())
    );
    assert_eq!(
        dns_drift_epoch.refresh(
            || {
                revalidate_dns_witnesses(&witnesses, || Ok(expected_dns.clone()))?;
                Ok(sample)
            },
            || sample.captured,
        ),
        Err(Invalidation::Confirmed(NativeRefusal::QualificationMissing))
    );
    assert!(dns_drift_epoch.effects_revoked());
}
