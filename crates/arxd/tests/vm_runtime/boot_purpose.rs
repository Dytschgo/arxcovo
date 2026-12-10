use super::{artifact, identified, qcow2_11_1};
use arxd::vm::{
    paths::{Artifact, ArtifactPin, ArtifactRole},
    qemu_args::{BootPurpose, BootRecipe, PlanKind, SerialName},
    runtime::InstallerPhase,
};
use serde_json::{Value, json};

fn pinned(role: ArtifactRole, path: &str, file: u8) -> Artifact {
    identified(role, path, file).with_pin(ArtifactPin {
        size: 1,
        sha256: [file; 32],
    })
}

fn block_arg(driver: &str, node: &str, path: &str, read_only: bool) -> Value {
    json!({
        "driver": driver, "node-name": node, "read-only": read_only,
        "file": {"driver": "file", "filename": path, "read-only": read_only}
    })
}

fn expected_boot_purpose_args(
    phase: Option<InstallerPhase>,
    linked: bool,
    pipe: &str,
) -> Vec<String> {
    use InstallerPhase::*;
    const PREFIX_ARGS: &str = concat!(
        "-no-user-config -nodefaults -display none -serial none -monitor none -accel whpx -S ",
        "-chardev stdio,id=arxqmp,signal=off -mon chardev=arxqmp,mode=control ",
        "-netdev user,id=arxnet0,restrict=on,ipv6=off -device virtio-net-pci,netdev=arxnet0 ",
        "-device virtio-serial-pci,id=arxserial -device",
    );
    const MID_ARGS: &str = concat!(
        r"-L E:\bundle\pc-bios -machine pc-q35-11.1,pflash0=code,pflash1=vars ",
        "-smp 2 -m 2048 -chardev",
    );
    let mut expected: Vec<String> = PREFIX_ARGS
        .split_ascii_whitespace()
        .map(str::to_owned)
        .collect();
    expected.push(
        if phase == Some(WindowsSetup) {
            "virtio-blk-pci,drive=guestdisk"
        } else {
            "virtio-blk-pci,drive=guestdisk,bootindex=2"
        }
        .into(),
    );
    expected.extend(MID_ARGS.split_ascii_whitespace().map(str::to_owned));
    expected.extend([
        if phase.is_none() {
            pipe
        } else {
            "null,id=arxguest"
        }
        .into(),
        "-device".into(),
        "virtserialport,bus=arxserial.0,chardev=arxguest,id=arxguestport,name=org.arxcovo.agent.0"
            .into(),
    ]);
    for spec in [
        block_arg("raw", "code", r"E:\bundle\code.fd", true),
        block_arg("raw", "vars", r"D:\vms\vars.fd", false),
    ] {
        expected.extend(["-blockdev".into(), spec.to_string()]);
    }
    if linked {
        let mut spec = block_arg("qcow2", "golden", r"D:\vms\golden.qcow2", true);
        spec["backing"] = Value::Null;
        expected.extend(["-blockdev".into(), spec.to_string()]);
    }
    let mut spec = block_arg("qcow2", "guestdisk", r"D:\vms\current.qcow2", false);
    spec["backing"] = if linked { json!("golden") } else { Value::Null };
    expected.extend(["-blockdev".into(), spec.to_string()]);
    let optical = |expected: &mut Vec<String>, node, path, bus: &str| {
        expected.extend([
            "-blockdev".into(),
            block_arg("raw", node, path, true).to_string(),
            "-device".into(),
            format!("ide-cd,drive={node},bus={bus}"),
        ]);
    };
    match phase {
        Some(UbuntuInstall) => {
            optical(&mut expected, "osiso", r"E:\iso\ubuntu.iso", "ide.0");
            optical(&mut expected, "cidata", r"D:\vms\cidata.iso", "ide.1");
            expected.extend(
                [
                    "-kernel",
                    r"E:\iso\vmlinuz",
                    "-initrd",
                    r"E:\iso\initrd",
                    "-append",
                    "autoinstall ds=nocloud ---",
                ]
                .map(str::to_owned),
            );
        }
        Some(WindowsSetup) => {
            optical(&mut expected, "osiso", r"E:\iso\windows.iso", "ide.0");
            expected.extend([
                "-device".into(),
                "ich9-ahci,id=arxmedia,bus=pcie.0,addr=0x1e".into(),
            ]);
            optical(&mut expected, "answer", r"D:\vms\answer.iso", "arxmedia.0");
            optical(
                &mut expected,
                "drivers",
                r"E:\iso\drivers.iso",
                "arxmedia.1",
            );
        }
        None | Some(WindowsFinalize) => {}
    }
    expected
}

struct BootFixture {
    image: Artifact,
    data: Artifact,
    code: Artifact,
    vars: Artifact,
    setup_vars: Artifact,
    disk: Artifact,
    test_disk: Artifact,
    ubuntu_iso: Artifact,
    cidata: Artifact,
    kernel: Artifact,
    initrd: Artifact,
    windows_iso: Artifact,
    answer: Artifact,
    drivers: Artifact,
    golden: Artifact,
    serial: SerialName,
    header: Vec<u8>,
    backed: Vec<u8>,
}

impl BootFixture {
    fn new() -> Self {
        use ArtifactRole::*;
        Self {
            image: identified(Qemu, "E:/bundle/qemu-system-x86_64.exe", 1),
            data: identified(Data, "E:/bundle/pc-bios", 2),
            code: identified(FirmwareCode, "E:/bundle/code.fd", 3),
            vars: identified(Vars, "D:/vms/vars.fd", 4),
            setup_vars: pinned(WindowsSetupVars, "D:/vms/vars.fd", 4),
            disk: identified(GuestDisk, "D:/vms/current.qcow2", 5),
            test_disk: identified(TestInstallDisk, "D:/vms/current.qcow2", 5),
            ubuntu_iso: pinned(UbuntuInstallIso, "E:/iso/ubuntu.iso", 6),
            cidata: pinned(UbuntuCidata, "D:/vms/cidata.iso", 7),
            kernel: pinned(UbuntuKernel, "E:/iso/vmlinuz", 8),
            initrd: pinned(UbuntuInitrd, "E:/iso/initrd", 9),
            windows_iso: pinned(WindowsInstallIso, "E:/iso/windows.iso", 10),
            answer: pinned(WindowsAnswerSeed, "D:/vms/answer.iso", 11),
            drivers: pinned(WindowsDriverMedium, "E:/iso/drivers.iso", 12),
            golden: artifact(Golden, "D:/vms/golden.qcow2"),
            serial: SerialName::generate().unwrap(),
            header: qcow2_11_1(None),
            backed: qcow2_11_1(Some(r"D:\vms\golden.qcow2")),
        }
    }

    fn recipe<'a>(
        &'a self,
        boot: BootPurpose<'a>,
        disk: &'a Artifact,
        vars: &'a Artifact,
    ) -> BootRecipe<'a> {
        BootRecipe {
            image: &self.image,
            data: &self.data,
            firmware: &self.code,
            vars,
            disk,
            disk_header: &self.header,
            backing: None,
            backing_header: None,
            serial: &self.serial,
            boot,
            ram_mib: 2048,
            vcpus: 2,
        }
    }

    fn ubuntu(&self) -> BootPurpose<'_> {
        BootPurpose::UbuntuInstall {
            iso: &self.ubuntu_iso,
            cidata: &self.cidata,
            kernel: &self.kernel,
            initrd: &self.initrd,
        }
    }

    fn windows(&self) -> BootPurpose<'_> {
        BootPurpose::WindowsSetup {
            iso: &self.windows_iso,
            answer: &self.answer,
            drivers: &self.drivers,
        }
    }
}

#[test]
fn exact_argv_for_each_boot_purpose() {
    use InstallerPhase::*;
    let fixture = BootFixture::new();
    for (mut recipe, phase, linked) in [
        (
            fixture.recipe(BootPurpose::Installed, &fixture.disk, &fixture.vars),
            None,
            false,
        ),
        (
            fixture.recipe(BootPurpose::Installed, &fixture.disk, &fixture.vars),
            None,
            true,
        ),
        (
            fixture.recipe(fixture.ubuntu(), &fixture.test_disk, &fixture.vars),
            Some(UbuntuInstall),
            false,
        ),
        (
            fixture.recipe(fixture.windows(), &fixture.test_disk, &fixture.setup_vars),
            Some(WindowsSetup),
            false,
        ),
        (
            fixture.recipe(
                BootPurpose::WindowsFinalize,
                &fixture.test_disk,
                &fixture.vars,
            ),
            Some(WindowsFinalize),
            false,
        ),
    ] {
        if linked {
            recipe.disk_header = &fixture.backed;
            recipe.backing = Some(&fixture.golden);
            recipe.backing_header = Some(&fixture.header);
        }
        let pipe = format!("pipe,id=arxguest,path={}", fixture.serial.basename());
        let expected = expected_boot_purpose_args(phase, linked, &pipe);
        let plan = recipe.plan().unwrap();
        assert_eq!(
            plan.kind(),
            phase.map_or(PlanKind::Boot, PlanKind::InstallerBoot)
        );
        assert_eq!(plan.args(), expected);
        assert!(plan.offline_lease().is_none());
    }
}

#[test]
fn boot_purpose_rejects_mismatched_or_unpinned_artifacts() {
    use ArtifactRole::*;
    let fixture = BootFixture::new();
    let unpinned = identified(UbuntuKernel, "E:/iso/vmlinuz", 8);
    let aliased = pinned(UbuntuCidata, "E:/iso/alias.iso", 6);
    let same_path = pinned(UbuntuCidata, "e:/ISO/UBUNTU.ISO", 13);
    let missing_identity = artifact(WindowsAnswerSeed, "D:/vms/answer.iso").with_pin(ArtifactPin {
        size: 1,
        sha256: [11; 32],
    });
    for invalid in [
        fixture.recipe(fixture.ubuntu(), &fixture.disk, &fixture.vars),
        fixture.recipe(fixture.windows(), &fixture.test_disk, &fixture.vars),
        fixture.recipe(
            BootPurpose::WindowsFinalize,
            &fixture.test_disk,
            &fixture.setup_vars,
        ),
        fixture.recipe(BootPurpose::Installed, &fixture.test_disk, &fixture.vars),
        fixture.recipe(
            BootPurpose::UbuntuInstall {
                iso: &fixture.windows_iso,
                cidata: &fixture.cidata,
                kernel: &fixture.kernel,
                initrd: &fixture.initrd,
            },
            &fixture.test_disk,
            &fixture.vars,
        ),
        fixture.recipe(
            BootPurpose::UbuntuInstall {
                iso: &fixture.ubuntu_iso,
                cidata: &fixture.cidata,
                kernel: &unpinned,
                initrd: &fixture.initrd,
            },
            &fixture.test_disk,
            &fixture.vars,
        ),
        fixture.recipe(
            BootPurpose::UbuntuInstall {
                iso: &fixture.ubuntu_iso,
                cidata: &aliased,
                kernel: &fixture.kernel,
                initrd: &fixture.initrd,
            },
            &fixture.test_disk,
            &fixture.vars,
        ),
        fixture.recipe(
            BootPurpose::UbuntuInstall {
                iso: &fixture.ubuntu_iso,
                cidata: &same_path,
                kernel: &fixture.kernel,
                initrd: &fixture.initrd,
            },
            &fixture.test_disk,
            &fixture.vars,
        ),
        fixture.recipe(
            BootPurpose::WindowsSetup {
                iso: &fixture.windows_iso,
                answer: &missing_identity,
                drivers: &fixture.drivers,
            },
            &fixture.test_disk,
            &fixture.setup_vars,
        ),
    ] {
        assert!(invalid.plan().is_err());
    }
    let mut overlay = fixture.recipe(fixture.ubuntu(), &fixture.test_disk, &fixture.vars);
    overlay.backing = Some(&fixture.golden);
    overlay.backing_header = Some(&fixture.header);
    overlay.disk_header = &fixture.backed;
    assert!(overlay.plan().is_err());
}
