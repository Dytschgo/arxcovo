use super::*;

pub(super) const COLLECTOR_PHASES: [trial::Phase; 4] = [
    trial::Phase::PublicFixture,
    trial::Phase::Install,
    trial::Phase::Detached,
    trial::Phase::Endpoint,
];

pub(super) fn stock_inventory_fixture() -> (
    inventory::tests::Fixture,
    crate::vm::windows::qualification::Distribution,
    inventory::Bundle,
    ArtifactPin,
) {
    let firmware_bytes = b"reviewed firmware fixture";
    let inventory = inventory::tests::Fixture::with_payloads(&[
        (
            "qemu-system-x86_64.exe",
            b"reviewed stock executable fixture",
        ),
        ("share/edk2-x86_64-code.fd", firmware_bytes),
    ]);
    let (distribution, stock_bundle) = inventory
        .collect_with_receipt(ArtifactPin {
            size: b"receipt".len() as u64,
            sha256: records::digest(b"receipt"),
        })
        .unwrap();
    let firmware = ArtifactPin {
        size: firmware_bytes.len() as u64,
        sha256: records::digest(firmware_bytes),
    };
    (inventory, distribution, stock_bundle, firmware)
}

pub(super) struct StockArtifacts {
    stock: Artifact,
    stock_data: Artifact,
    stock_firmware: Artifact,
    wrong_stock: Artifact,
    wrong_firmware: Artifact,
    wrong_stock_data: Artifact,
    wrong_stock_data_identity: Artifact,
}

impl StockArtifacts {
    pub(super) fn new(
        stock_inputs: &static_compose::StockBootInputs<'_>,
        fixture_dir: &Path,
    ) -> Self {
        use ArtifactRole::Data;
        let [stock, stock_data, stock_firmware] = stock_inputs.artifacts().unwrap();
        let wrong_pin = |asset: &Artifact| {
            let pin = asset.pin().unwrap();
            asset.clone().with_pin(ArtifactPin {
                sha256: [99; 32],
                ..pin
            })
        };
        let wrong_stock = wrong_pin(&stock);
        let wrong_firmware = wrong_pin(&stock_firmware);
        let alt_share_path =
            local(fixture_dir.join("substituted-share").to_str().unwrap()).unwrap();
        std::fs::create_dir(alt_share_path.as_str()).unwrap();
        let alt_share_pin = PathPin::open(&alt_share_path, true, false).unwrap();
        let wrong_stock_data = Artifact::new(Data, alt_share_pin.path.clone())
            .unwrap()
            .with_identity(alt_share_pin.identity);
        let wrong_stock_data_identity =
            Artifact::new(Data, stock_data.path_for(Data).unwrap().clone())
                .unwrap()
                .with_identity(alt_share_pin.identity);
        Self {
            stock,
            stock_data,
            stock_firmware,
            wrong_stock,
            wrong_firmware,
            wrong_stock_data,
            wrong_stock_data_identity,
        }
    }
}

pub(super) struct CollectorAssets {
    patched: Artifact,
    policy: Artifact,
    data: Artifact,
    firmware: Artifact,
    iso: Artifact,
    seed: Artifact,
    kernel: Artifact,
    initrd: Artifact,
    pub(super) medium: Artifact,
    disks: [Artifact; 4],
    vars: [Artifact; 4],
    ports: [OriginPortLease; 2],
    serial: SerialName,
    header: Vec<u8>,
}

impl CollectorAssets {
    pub(super) fn new(
        path: &LocalPath,
        root: &LocalPath,
        volume: u64,
        dependencies: &DockerDependencies,
    ) -> Self {
        use ArtifactRole::*;
        let artifact = |role, path: &LocalPath, name, id, sha256| {
            Artifact::new(role, path.join(name).unwrap())
                .unwrap()
                .with_identity(FileIdentity {
                    volume,
                    file: [id; 16],
                })
                .with_pin(ArtifactPin { size: 32, sha256 })
        };
        let patched = artifact(
            PublicEgressQemu,
            path,
            "patched.exe",
            2,
            dependencies.executable,
        );
        let policy = artifact(
            PublicEgressPolicy,
            path,
            "policy.json",
            3,
            dependencies.policy,
        );
        let data = artifact(Data, path, "share", 4, [4; 32]);
        let firmware = artifact(FirmwareCode, path, "code.fd", 5, [5; 32]);
        let iso = artifact(
            UbuntuInstallIso,
            path,
            "installer.iso",
            6,
            dependencies.installer,
        );
        let seed = artifact(UbuntuCidata, root, "install-seed.iso", 7, [7; 32]);
        let kernel = artifact(UbuntuKernel, path, "vmlinuz", 8, [8; 32]);
        let initrd = artifact(UbuntuInitrd, path, "initrd", 9, [9; 32]);
        let medium = artifact(
            ComposeDependencyMedium,
            path,
            "closure.iso",
            10,
            dependencies.recipe.medium,
        );
        let disks = COLLECTOR_PHASES.map(|phase| {
            artifact(
                StaticDisk,
                root,
                phase.leaves()[0],
                20 + phase as u8,
                [20; 32],
            )
        });
        let vars = COLLECTOR_PHASES.map(|phase| {
            artifact(
                StaticVars,
                root,
                phase.leaves()[1],
                30 + phase as u8,
                [30; 32],
            )
        });
        let ports = [
            OriginPortLease::acquire().unwrap(),
            OriginPortLease::acquire().unwrap(),
        ];
        let serial = SerialName::generate().unwrap();
        let mut header = vec![0; 65536];
        header[..4].copy_from_slice(b"QFI\xfb");
        for (at, val) in [(4, 3_u32), (20, 16), (96, 4), (100, 112)] {
            header[at..at + 4].copy_from_slice(&val.to_be_bytes());
        }
        header[24..32].copy_from_slice(&(32_u64 << 30).to_be_bytes());
        Self {
            patched,
            policy,
            data,
            firmware,
            iso,
            seed,
            kernel,
            initrd,
            medium,
            disks,
            vars,
            ports,
            serial,
            header,
        }
    }

    pub(super) fn recipes<'a>(
        &'a self,
        fault: Fault,
        stock: &'a StockArtifacts,
    ) -> [BootRecipe<'a>; 4] {
        use trial::Phase::*;
        COLLECTOR_PHASES.map(|phase| {
            let (image, boot) = match phase {
                PublicFixture => (
                    &self.patched,
                    BootPurpose::InstalledStaticWeb(
                        &self.ports[0],
                        StaticNetwork::PublicEgress(&self.policy),
                    ),
                ),
                Install => (
                    if fault == Fault::WrongStockExecutable {
                        &stock.wrong_stock
                    } else {
                        &stock.stock
                    },
                    BootPurpose::UbuntuInstall {
                        iso: &self.iso,
                        cidata: &self.seed,
                        kernel: &self.kernel,
                        initrd: &self.initrd,
                    },
                ),
                Detached => (&stock.stock, BootPurpose::DetachedStaticCompose),
                Endpoint => (
                    &self.patched,
                    BootPurpose::InstalledStaticWeb(
                        &self.ports[1],
                        StaticNetwork::PublicEgress(&self.policy),
                    ),
                ),
            };
            let i = phase as usize;
            BootRecipe {
                image,
                data: match phase {
                    Install if fault == Fault::WrongStockData => &stock.wrong_stock_data,
                    Detached if fault == Fault::WrongStockDataIdentity => {
                        &stock.wrong_stock_data_identity
                    }
                    Install | Detached => &stock.stock_data,
                    _ => &self.data,
                },
                firmware: match phase {
                    Detached if fault == Fault::WrongStockFirmware => &stock.wrong_firmware,
                    Install | Detached => &stock.stock_firmware,
                    _ => &self.firmware,
                },
                vars: &self.vars[i],
                disk: &self.disks[i],
                disk_header: &self.header,
                backing: None,
                backing_header: None,
                serial: &self.serial,
                boot,
                ram_mib: 4096,
                vcpus: 2,
            }
        })
    }
}
