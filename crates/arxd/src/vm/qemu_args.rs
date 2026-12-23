use super::{
    paths::{Artifact, ArtifactPin, ArtifactRole, FileIdentity, InvalidPath, LocalPath},
    qemu_img::{CLUSTER, InvalidImage, inspect_header},
    runtime::{InstallerPhase, OfflineLease},
    static_web::OriginPortLease,
};
use serde_json::{Value, json};

pub const QEMU_VERSION: &str = "11.1.3";
pub const MACHINE: &str = "pc-q35-11.1";

/// Diskless Linux qualification. The held launcher maps the pinned BIOS to
/// fd 3, with the private QMP peer on stdin/stdout and stderr kept separate.
#[cfg(any(test, all(target_os = "linux", target_arch = "x86_64")))]
pub(super) const KVM_PAUSED_ARGS: &[&str] = &[
    "-no-user-config",
    "-nodefaults",
    "-display",
    "none",
    "-serial",
    "none",
    "-parallel",
    "none",
    "-monitor",
    "none",
    "-machine",
    MACHINE,
    "-accel",
    "kvm",
    "-smp",
    "1",
    "-m",
    "256M",
    "-S",
    "-nic",
    "none",
    "-bios",
    "/proc/self/fd/3",
    "-chardev",
    "stdio,id=arxqmp,signal=off",
    "-mon",
    "chardev=arxqmp,mode=control",
];
pub const GUEST_PORT: &str = "org.arxcovo.agent.0";
/// The fixed QEMU device id of the guest port; `VSERPORT_CHANGE` names it.
pub const GUEST_PORT_ID: &str = "arxguestport";
pub const NETWORK: &str = "user,id=arxnet0,restrict=on,ipv6=off";

#[derive(Clone)]
pub struct SerialName(String);

impl SerialName {
    /// Generate a random serial pipe basename for a VM boot.
    ///
    /// # Errors
    ///
    /// Returns a [`getrandom::Error`] if OS randomness fails.
    pub fn generate() -> Result<Self, getrandom::Error> {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce)?;
        Ok(Self(format!("arxcovo-guest-{}", hex::encode(nonce))))
    }

    #[must_use]
    pub fn basename(&self) -> &str {
        &self.0
    }
}

/// The patched backend's netdev option that names the custodied policy.
/// Stock QEMU does not know it (ADR 0064).
pub const PUBLIC_EGRESS_OPTION: &str = "arx-public-egress";
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
pub(super) const REFUSAL_TRACE_OPTION: &str = "-arx-refusal-trace";
/// The fixed public-egress user network before its policy and forward.
pub const PUBLIC_EGRESS_NETWORK: &str =
    "user,id=arxnet0,restrict=off,ipv4=on,ipv6=off,net=10.0.2.0/24,host=10.0.2.2,dns=10.0.2.3";

/// Closed network policy of an installed static boot. Each variant is a
/// separate sealed recipe; neither is a change to the other.
#[derive(Clone, Copy, Debug)]
pub enum StaticNetwork<'a> {
    /// The fixed restricted user network plus one IPv4 loopback forward to
    /// guest TCP 443.
    RestrictedOrigin,
    /// ADR 0064: the patched backend's public-only egress policy, named by
    /// its read-only custodied artifact, plus the same single loopback
    /// forward. Requires the separately pinned `PublicEgressQemu` image.
    PublicEgress(&'a Artifact),
}

#[derive(Clone, Copy)]
pub enum BootPurpose<'a> {
    Installed,
    /// Restricted disk-only verification and provisioning before publication.
    DetachedStaticCompose,
    InstalledStaticWeb(&'a OriginPortLease, StaticNetwork<'a>),
    UbuntuInstall {
        iso: &'a Artifact,
        cidata: &'a Artifact,
        kernel: &'a Artifact,
        initrd: &'a Artifact,
    },
    WindowsSetup {
        iso: &'a Artifact,
        answer: &'a Artifact,
        drivers: &'a Artifact,
    },
    WindowsFinalize,
}

impl BootPurpose<'_> {
    fn phase(self) -> Option<InstallerPhase> {
        match self {
            Self::Installed | Self::DetachedStaticCompose | Self::InstalledStaticWeb(..) => None,
            Self::UbuntuInstall { .. } => Some(InstallerPhase::UbuntuInstall),
            Self::WindowsSetup { .. } => Some(InstallerPhase::WindowsSetup),
            Self::WindowsFinalize => Some(InstallerPhase::WindowsFinalize),
        }
    }
}

pub struct BootRecipe<'a> {
    pub image: &'a Artifact,
    pub data: &'a Artifact,
    pub firmware: &'a Artifact,
    pub vars: &'a Artifact,
    pub disk: &'a Artifact,
    /// First cluster of `disk`, read through its held custody pin.
    pub disk_header: &'a [u8],
    pub backing: Option<&'a Artifact>,
    /// First cluster of `backing`, present exactly when `backing` is.
    pub backing_header: Option<&'a [u8]>,
    pub serial: &'a SerialName,
    pub boot: BootPurpose<'a>,
    pub ram_mib: u32,
    pub vcpus: u32,
}

/// What a sealed plan does. Only the validated builders in this module choose it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanKind {
    /// The fixed QEMU recipe for an installed disk.
    Boot,
    /// A standalone static VM with the one reserved IPv4 origin forward.
    StaticWebBoot,
    /// A static VM on the patched public-only egress backend (ADR 0064).
    PublicEgressBoot,
    /// A QMP-only installer or finalization recipe.
    InstallerBoot(InstallerPhase),
    /// Offline static Compose install. Never a TEST installer phase.
    StaticComposeInstaller,
    StaticComposeDetached,
    /// Read-only qemu-img inspection of the immutable golden image.
    Inspect,
    /// qemu-img inspection of a writable image, bound to an offline lease.
    InspectWritable,
    /// qemu-img creation in a fresh slot held by private qualifier custody.
    QualifierCreate,
    /// Mutating qemu-img operation, bound to an offline lease.
    Mutate,
}

/// Expected custody for one artifact in a sealed installer plan.
#[derive(Clone)]
pub struct InstallerArtifact<'a> {
    pub path: &'a LocalPath,
    pub identity: FileIdentity,
    pub pin: Option<ArtifactPin>,
    pub role: ArtifactRole,
}

#[derive(Clone)]
enum Binding<'a> {
    Boot,
    StaticWeb(&'a OriginPortLease),
    PublicEgress {
        lease: &'a OriginPortLease,
        policy: &'a Artifact,
        image: &'a Artifact,
        trace: bool,
    },
    Installer(InstallerPhase, Vec<InstallerArtifact<'a>>),
    StaticComposeInstaller(Vec<InstallerArtifact<'a>>),
    StaticComposeDetached,
    Inspect,
    #[cfg(all(windows, target_arch = "x86_64"))]
    QualifierCreate,
    Offline {
        lease: &'a OfflineLease,
        mutate: bool,
    },
}

/// A sealed program image and argv. The fields are private. The only
/// constructors are this module's validated builders: `BootRecipe::plan`,
/// `golden_info`, `offline_info` and `create`. Each one checks roles, header
/// and size before it returns a plan, so no crate-internal caller can mint an
/// unvalidated plan or edit the argv the native launcher consumes.
#[derive(Clone)]
pub struct CommandPlan<'a> {
    image: &'a LocalPath,
    args: Vec<String>,
    binding: Binding<'a>,
    #[cfg_attr(
        not(any(test, all(windows, target_arch = "x86_64"))),
        allow(dead_code, reason = "native input custody is Windows x64 only")
    )]
    inputs: Vec<(ArtifactRole, Artifact)>,
}

impl<'a> CommandPlan<'a> {
    #[must_use]
    pub fn image(&self) -> &'a LocalPath {
        self.image
    }

    #[must_use]
    pub fn args(&self) -> &[String] {
        &self.args
    }

    #[must_use]
    pub fn kind(&self) -> PlanKind {
        match self.binding {
            Binding::Boot => PlanKind::Boot,
            Binding::StaticWeb(_) => PlanKind::StaticWebBoot,
            Binding::PublicEgress { .. } => PlanKind::PublicEgressBoot,
            Binding::Installer(phase, _) => PlanKind::InstallerBoot(phase),
            Binding::StaticComposeInstaller(_) => PlanKind::StaticComposeInstaller,
            Binding::StaticComposeDetached => PlanKind::StaticComposeDetached,
            Binding::Inspect => PlanKind::Inspect,
            #[cfg(all(windows, target_arch = "x86_64"))]
            Binding::QualifierCreate => PlanKind::QualifierCreate,
            Binding::Offline { mutate: false, .. } => PlanKind::InspectWritable,
            Binding::Offline { mutate: true, .. } => PlanKind::Mutate,
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(super) fn reads_snapshot_disk(&self, role: ArtifactRole) -> bool {
        self.kind() == PlanKind::InspectWritable
            && self
                .offline_lease()
                .and_then(OfflineLease::inspection)
                .is_some()
            && matches!(
                role,
                ArtifactRole::GuestDisk
                    | ArtifactRole::SnapshotDisk
                    | ArtifactRole::SnapshotStagingDisk
            )
    }

    #[must_use]
    pub fn static_origin_lease(&self) -> Option<&OriginPortLease> {
        match &self.binding {
            Binding::StaticWeb(lease) | Binding::PublicEgress { lease, .. } => Some(lease),
            _ => None,
        }
    }

    /// The custodied policy artifact named in a public-egress plan's argv.
    #[must_use]
    pub fn public_egress_policy(&self) -> Option<&'a Artifact> {
        match self.binding {
            Binding::PublicEgress { policy, .. } => Some(policy),
            _ => None,
        }
    }

    /// The held patched executable a public-egress plan launches.
    #[must_use]
    pub fn public_egress_image(&self) -> Option<&'a Artifact> {
        match self.binding {
            Binding::PublicEgress { image, .. } => Some(image),
            _ => None,
        }
    }

    pub(super) fn has_refusal_trace(&self) -> bool {
        matches!(self.binding, Binding::PublicEgress { trace: true, .. })
    }

    /// Present exactly for writable-image plans; the launcher keeps it
    /// borrowed for the whole helper launch.
    #[must_use]
    pub fn offline_lease(&self) -> Option<&'a OfflineLease> {
        match self.binding {
            Binding::Offline { lease, .. } => Some(lease),
            #[cfg(all(windows, target_arch = "x86_64"))]
            Binding::QualifierCreate => None,
            Binding::Boot
            | Binding::StaticWeb(_)
            | Binding::PublicEgress { .. }
            | Binding::Installer(..)
            | Binding::StaticComposeInstaller(_)
            | Binding::StaticComposeDetached
            | Binding::Inspect => None,
        }
    }

    /// Exact path/role/identity/pin projection for native custody checks.
    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    pub(super) fn inputs(&self) -> &[(ArtifactRole, Artifact)] {
        &self.inputs
    }

    #[must_use]
    pub fn installer_artifacts(&self) -> &[InstallerArtifact<'a>] {
        match &self.binding {
            Binding::Installer(_, artifacts) | Binding::StaticComposeInstaller(artifacts) => {
                artifacts
            }
            _ => &[],
        }
    }
}

fn role(artifact: &Artifact, role: ArtifactRole) -> Result<&LocalPath, InvalidImage> {
    artifact.path_for(role).map_err(|InvalidPath| InvalidImage)
}

fn info_args(disk: &LocalPath) -> Vec<String> {
    ["info", "--output=json", "-f", "qcow2", disk.as_str()]
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// Validated read-only `qemu-img info` of the immutable golden image.
pub(super) fn golden_info<'a>(
    image: &'a Artifact,
    golden: &Artifact,
    header: &[u8],
) -> Result<CommandPlan<'a>, InvalidImage> {
    let inputs = vec![
        (ArtifactRole::QemuImg, image.clone()),
        (ArtifactRole::Golden, golden.clone()),
    ];
    let (image, args) = golden_info_args(image, golden, header)?;
    Ok(CommandPlan {
        image,
        args,
        binding: Binding::Inspect,
        inputs,
    })
}

fn golden_info_args<'a>(
    image: &'a Artifact,
    golden: &Artifact,
    header: &[u8],
) -> Result<(&'a LocalPath, Vec<String>), InvalidImage> {
    inspect_header(header, None)?;
    Ok((
        role(image, ArtifactRole::QemuImg)?,
        info_args(role(golden, ArtifactRole::Golden)?),
    ))
}

/// Validated `qemu-img info` of a writable guest disk. Holds the lease.
pub(super) fn offline_info<'a>(
    lease: &'a OfflineLease,
    image: &'a Artifact,
    disk: &Artifact,
    header: &[u8],
    backing: Option<&Artifact>,
) -> Result<CommandPlan<'a>, InvalidImage> {
    let mut inputs = vec![
        (ArtifactRole::QemuImg, image.clone()),
        (ArtifactRole::GuestDisk, disk.clone()),
    ];
    if let Some(golden) = backing {
        inputs.push((ArtifactRole::Golden, golden.clone()));
    }
    let (image, args) = offline_info_args(image, disk, header, backing)?;
    Ok(CommandPlan {
        image,
        args,
        inputs,
        binding: Binding::Offline {
            lease,
            mutate: false,
        },
    })
}

fn offline_info_args<'a>(
    image: &'a Artifact,
    disk: &Artifact,
    header: &[u8],
    backing: Option<&Artifact>,
) -> Result<(&'a LocalPath, Vec<String>), InvalidImage> {
    let backing = backing
        .map(|artifact| role(artifact, ArtifactRole::Golden))
        .transpose()?;
    inspect_header(header, backing)?;
    Ok((
        role(image, ArtifactRole::QemuImg)?,
        info_args(role(disk, ArtifactRole::GuestDisk)?),
    ))
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum SnapshotDiskRole {
    Active,
    Backup,
    Staging,
}

/// Fixed inspection request shared by the fixture inspector and the closed
/// native constructor. This alone has no execution authority.
pub struct SnapshotInfo<'a> {
    disk: &'a Artifact,
    disk_role: ArtifactRole,
    golden: Option<&'a Artifact>,
    path: &'a LocalPath,
    args: Vec<String>,
}

impl<'a> SnapshotInfo<'a> {
    pub(super) fn checked(
        disk: &'a Artifact,
        position: SnapshotDiskRole,
        header: &[u8],
        golden: Option<(&'a Artifact, &[u8])>,
        size: u64,
    ) -> Result<Self, InvalidImage> {
        let backing = if let Some((artifact, header)) = golden {
            if inspect_header(header, None)? != size {
                return Err(InvalidImage);
            }
            Some(role(artifact, ArtifactRole::Golden)?)
        } else {
            None
        };
        let expected_role = match position {
            SnapshotDiskRole::Active if backing.is_some() => ArtifactRole::GuestDisk,
            SnapshotDiskRole::Active => ArtifactRole::StaticDisk,
            SnapshotDiskRole::Backup => ArtifactRole::SnapshotDisk,
            SnapshotDiskRole::Staging => ArtifactRole::SnapshotStagingDisk,
        };
        let path = role(disk, expected_role)?;
        if inspect_header(header, backing)? != size
            || backing.is_some_and(|backing| path.overlaps(backing))
        {
            return Err(InvalidImage);
        }
        Ok(Self {
            disk,
            disk_role: expected_role,
            golden: golden.map(|(artifact, _)| artifact),
            path,
            args: info_args(path),
        })
    }

    #[must_use]
    pub fn disk(&self) -> &'a Artifact {
        self.disk
    }

    #[must_use]
    pub fn path(&self) -> &'a LocalPath {
        self.path
    }

    #[must_use]
    pub fn golden(&self) -> Option<&'a Artifact> {
        self.golden
    }

    #[must_use]
    pub fn args(&self) -> &[String] {
        &self.args
    }
}

pub(super) fn offline_snapshot_info<'a>(
    lease: &'a OfflineLease,
    image: &'a Artifact,
    info: &SnapshotInfo<'_>,
) -> Result<CommandPlan<'a>, InvalidImage> {
    let mut inputs = vec![
        (ArtifactRole::QemuImg, image.clone()),
        (info.disk_role, info.disk.clone()),
    ];
    if let Some(golden) = info.golden {
        inputs.push((ArtifactRole::Golden, golden.clone()));
    }
    Ok(CommandPlan {
        image: role(image, ArtifactRole::QemuImg)?,
        args: info.args.clone(),
        inputs,
        binding: Binding::Offline {
            lease,
            mutate: false,
        },
    })
}

/// Validated `qemu-img create` of a staging image. Holds the lease. A backed
/// create checks the golden's first cluster: qemu-img opens the declared
/// backing with traversal enabled, so it must itself be unbacked.
pub(super) fn create<'a>(
    lease: &'a OfflineLease,
    image: &'a Artifact,
    staging: &Artifact,
    backing: Option<(&Artifact, &[u8])>,
    size: u64,
    ceiling: u64,
) -> Result<CommandPlan<'a>, InvalidImage> {
    let mut inputs = vec![
        (ArtifactRole::QemuImg, image.clone()),
        (ArtifactRole::Staging, staging.clone()),
    ];
    if let Some((golden, _)) = backing {
        inputs.push((ArtifactRole::Golden, golden.clone()));
    }
    let (image, args) = create_args(image, staging, backing, size, ceiling)?;
    Ok(CommandPlan {
        image,
        args,
        inputs,
        binding: Binding::Offline {
            lease,
            mutate: true,
        },
    })
}

fn create_args<'a>(
    image: &'a Artifact,
    staging: &Artifact,
    backing: Option<(&Artifact, &[u8])>,
    size: u64,
    ceiling: u64,
) -> Result<(&'a LocalPath, Vec<String>), InvalidImage> {
    let cluster = CLUSTER as u64;
    let peak = size
        .div_ceil(cluster)
        .checked_mul(cluster + 32)
        .and_then(|n| n.checked_add(4 * cluster));
    if size == 0 || peak.is_none_or(|peak| peak > ceiling) {
        return Err(InvalidImage);
    }
    let mut args = [
        "create",
        "-f",
        "qcow2",
        "-o",
        "compat=1.1,cluster_size=65536,lazy_refcounts=off",
    ]
    .map(str::to_owned)
    .to_vec();
    if let Some((golden, header)) = backing {
        inspect_header(header, None)?;
        args.extend([
            "-F".into(),
            "qcow2".into(),
            "-b".into(),
            role(golden, ArtifactRole::Golden)?.as_str().into(),
        ]);
    }
    args.extend([
        role(staging, ArtifactRole::Staging)?.as_str().into(),
        size.to_string(),
    ]);
    Ok((role(image, ArtifactRole::QemuImg)?, args))
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(super) fn qualifier_create<'a>(
    image: &'a Artifact,
    staging: &Artifact,
    backing: Option<(&Artifact, &[u8])>,
    size: u64,
    ceiling: u64,
) -> Result<CommandPlan<'a>, InvalidImage> {
    let mut inputs = vec![
        (ArtifactRole::QemuImg, image.clone()),
        (ArtifactRole::Staging, staging.clone()),
    ];
    if let Some((golden, _)) = backing {
        inputs.push((ArtifactRole::Golden, golden.clone()));
    }
    let (image, args) = create_args(image, staging, backing, size, ceiling)?;
    Ok(CommandPlan {
        image,
        args,
        binding: Binding::QualifierCreate,
        inputs,
    })
}

impl BootRecipe<'_> {
    /// Refuses with `InvalidPath` on any role, size or qcow2 metadata
    /// violation. The disk may reference only the approved golden, the golden
    /// must be unbacked, and neither may name an external data file.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPath`] if any artifact role, resource bound, or qcow2 header check fails.
    pub fn plan(&self) -> Result<CommandPlan<'_>, InvalidPath> {
        self.plan_with_medium(None)
    }

    #[cfg(any(test, all(windows, target_arch = "x86_64")))]
    pub(super) fn open_minimal_fixture(
        &self,
        mode: super::public_egress::EgressMode,
        profile: Option<super::public_egress::qualification::SealProfile>,
    ) -> Result<CommandPlan<'_>, InvalidPath> {
        use super::public_egress::{EgressMode, qualification::SealProfile};

        if (mode, profile) != (EgressMode::Open, Some(SealProfile::OpenMinimal)) {
            return Err(InvalidPath);
        }
        let mut plan = self.plan()?;
        let Binding::PublicEgress { trace, .. } = &mut plan.binding else {
            return Err(InvalidPath);
        };
        *trace = true;
        plan.args.push(REFUSAL_TRACE_OPTION.into());
        Ok(plan)
    }

    /// Build the restricted install argv for a qualified static Compose
    /// recipe. The separate native checked-create edge remains closed.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPath`] if the boot purpose is not an Ubuntu install, `medium` is unpinned/out of bounds, or recipe planning fails.
    pub fn static_compose_installer<'a>(
        &'a self,
        medium: &'a Artifact,
    ) -> Result<CommandPlan<'a>, InvalidPath> {
        if !matches!(self.boot, BootPurpose::UbuntuInstall { .. })
            || !medium.pin().is_some_and(|pin| {
                (1..=super::template::ubuntu_compose::MAX_MEDIUM).contains(&pin.size)
                    && pin.sha256 != [0; 32]
            })
        {
            return Err(InvalidPath);
        }
        self.plan_with_medium(Some(medium))
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(super) fn docker_trial_boot(
        &self,
        mode: arx_guest::docker_trial::BootMode,
    ) -> Result<CommandPlan<'_>, InvalidPath> {
        use arx_guest::docker_trial::{BootMode, FW_CFG};
        if !matches!(
            (mode, self.boot),
            (BootMode::Detached, BootPurpose::DetachedStaticCompose)
                | (
                    BootMode::Endpoint,
                    BootPurpose::InstalledStaticWeb(_, StaticNetwork::PublicEgress(_))
                )
        ) {
            return Err(InvalidPath);
        }
        let mut plan = self.plan()?;
        plan.args.extend([
            "-fw_cfg".into(),
            format!("name={FW_CFG},string={}", mode.value()),
        ]);
        Ok(plan)
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(super) fn open_minimal_fixture_boot(
        &self,
        mode: super::public_egress::EgressMode,
        seal: super::public_egress::qualification::SealProfile,
        profile: [u8; 32],
    ) -> Result<CommandPlan<'_>, InvalidPath> {
        if profile == [0; 32]
            || !matches!(
                self.boot,
                BootPurpose::InstalledStaticWeb(_, StaticNetwork::PublicEgress(_))
            )
        {
            return Err(InvalidPath);
        }
        let mut plan = self.open_minimal_fixture(mode, Some(seal))?;
        plan.args.extend([
            "-fw_cfg".into(),
            format!(
                "name=opt/arxcovo/open-minimal-fixture,string={}:{}",
                arx_guest::fixture_probe::BOOT_MODE,
                hex::encode(profile),
            ),
        ]);
        Ok(plan)
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(super) fn provision_static(
        &self,
        generation: super::Id,
        public_dns: Option<std::net::Ipv4Addr>,
    ) -> Result<CommandPlan<'_>, InvalidPath> {
        let consistent = matches!(
            (&self.boot, public_dns),
            (
                BootPurpose::InstalledStaticWeb(_, StaticNetwork::PublicEgress(_)),
                Some(_)
            ) | (
                BootPurpose::InstalledStaticWeb(_, StaticNetwork::RestrictedOrigin),
                None
            )
        );
        if generation == [0; 16] || !consistent {
            return Err(InvalidPath);
        }
        let mut plan = self.plan()?;
        if public_dns.is_some() {
            let nic = plan
                .args
                .iter_mut()
                .find(|arg| arg.as_str() == "virtio-net-pci,netdev=arxnet0")
                .ok_or(InvalidPath)?;
            nic.push_str(",mac=52:54:00:12:34:56");
        }
        plan.args.extend([
            "-fw_cfg".into(),
            format!(
                "name={},string={}",
                arx_guest::static_origin::FW_CFG,
                public_dns.map_or_else(
                    || hex::encode(generation),
                    |dns| format!("{}:{dns}", hex::encode(generation))
                )
            ),
        ]);
        Ok(plan)
    }

    fn build_base_args(
        &self,
        network: &str,
        nic: &str,
        phase: Option<InstallerPhase>,
        vars_role: ArtifactRole,
        disk_role: ArtifactRole,
    ) -> Result<Vec<String>, InvalidPath> {
        use ArtifactRole::{Data, FirmwareCode, Golden};
        let mut args: Vec<String> = [
            "-no-user-config",
            "-nodefaults",
            "-display",
            "none",
            "-serial",
            "none",
            "-monitor",
            "none",
            "-accel",
            "whpx",
            "-S",
            "-chardev",
            "stdio,id=arxqmp,signal=off",
            "-mon",
            "chardev=arxqmp,mode=control",
            "-netdev",
            network,
            "-device",
            nic,
            "-device",
            "virtio-serial-pci,id=arxserial",
            "-device",
            if phase == Some(InstallerPhase::WindowsSetup) {
                "virtio-blk-pci,drive=guestdisk"
            } else {
                "virtio-blk-pci,drive=guestdisk,bootindex=2"
            },
            "-L",
            self.data.path_for(Data)?.as_str(),
            "-machine",
            "pc-q35-11.1,pflash0=code,pflash1=vars",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        args.extend([
            "-smp".into(),
            self.vcpus.to_string(),
            "-m".into(),
            self.ram_mib.to_string(),
            "-chardev".into(),
            if phase.is_some() {
                "null,id=arxguest".into()
            } else {
                format!("pipe,id=arxguest,path={}", self.serial.basename())
            },
            "-device".into(),
            format!("virtserialport,bus=arxserial.0,chardev=arxguest,id={GUEST_PORT_ID},name={GUEST_PORT}"),
        ]);
        block(
            &mut args,
            "raw",
            "code",
            self.firmware.path_for(FirmwareCode)?,
            true,
            None,
        );
        block(
            &mut args,
            "raw",
            "vars",
            self.vars.path_for(vars_role)?,
            false,
            None,
        );
        if let Some(backing) = self.backing {
            block(
                &mut args,
                "qcow2",
                "golden",
                backing.path_for(Golden)?,
                true,
                Some(Value::Null),
            );
        }
        block(
            &mut args,
            "qcow2",
            "guestdisk",
            self.disk.path_for(disk_role)?,
            false,
            Some(self.backing.map_or(Value::Null, |_| json!("golden"))),
        );
        Ok(args)
    }

    fn collect_plan_inputs(
        &self,
        image_role: ArtifactRole,
        vars_role: ArtifactRole,
        disk_role: ArtifactRole,
        medium: Option<&Artifact>,
        binding: &Binding<'_>,
    ) -> Vec<(ArtifactRole, Artifact)> {
        use ArtifactRole::{
            ComposeDependencyMedium, Data, FirmwareCode, Golden, PublicEgressPolicy, UbuntuCidata,
            UbuntuInitrd, UbuntuInstallIso, UbuntuKernel, WindowsAnswerSeed, WindowsDriverMedium,
            WindowsInstallIso,
        };
        let mut inputs = vec![
            (image_role, self.image.clone()),
            (Data, self.data.clone()),
            (FirmwareCode, self.firmware.clone()),
            (vars_role, self.vars.clone()),
            (disk_role, self.disk.clone()),
        ];
        if let Some(backing) = self.backing {
            inputs.push((Golden, backing.clone()));
        }
        if let Some(medium) = medium {
            inputs.push((ComposeDependencyMedium, medium.clone()));
        }
        if let Binding::PublicEgress { policy, .. } = binding {
            inputs.push((PublicEgressPolicy, (*policy).clone()));
        }
        match self.boot {
            BootPurpose::UbuntuInstall {
                iso,
                cidata,
                kernel,
                initrd,
            } => inputs.extend([
                (UbuntuInstallIso, iso.clone()),
                (UbuntuCidata, cidata.clone()),
                (UbuntuKernel, kernel.clone()),
                (UbuntuInitrd, initrd.clone()),
            ]),
            BootPurpose::WindowsSetup {
                iso,
                answer,
                drivers,
            } => inputs.extend([
                (WindowsInstallIso, iso.clone()),
                (WindowsAnswerSeed, answer.clone()),
                (WindowsDriverMedium, drivers.clone()),
            ]),
            _ => {}
        }
        inputs
    }

    fn resolve_plan_roles<'a>(
        &'a self,
        medium: Option<&'a Artifact>,
    ) -> Result<PlanRoles<'a>, InvalidPath> {
        use ArtifactRole::{
            GuestDisk, PublicEgressQemu, Qemu, StaticDisk, StaticVars, TestInstallDisk, Vars,
            WindowsSetupVars,
        };
        let phase = self.boot.phase();
        let detached_compose = matches!(self.boot, BootPurpose::DetachedStaticCompose);
        let compose = medium.is_some() || detached_compose;
        let compose_resources = compose
            || matches!(
                self.boot,
                BootPurpose::InstalledStaticWeb(_, StaticNetwork::PublicEgress(_))
            );
        if compose_resources
            && ((self.vcpus, self.ram_mib) != (2, 4096)
                || inspect_header(self.disk_header, None).ok() != Some(32 << 30))
        {
            return Err(InvalidPath);
        }
        let static_origin = match self.boot {
            BootPurpose::InstalledStaticWeb(lease, network) if lease.verify() => {
                Some((lease, network))
            }
            BootPurpose::InstalledStaticWeb(..) => return Err(InvalidPath),
            _ => None,
        };
        let (disk_role, vars_role) = if static_origin.is_some() || compose {
            (StaticDisk, StaticVars)
        } else {
            match phase {
                Some(InstallerPhase::WindowsSetup) => (TestInstallDisk, WindowsSetupVars),
                Some(_) => (TestInstallDisk, Vars),
                None => (GuestDisk, Vars),
            }
        };
        if (phase.is_some() || static_origin.is_some() || detached_compose)
            && self.backing.is_some()
        {
            return Err(InvalidPath);
        }
        let (network, image_role, nic) = match static_origin {
            None => (NETWORK.to_owned(), Qemu, "virtio-net-pci,netdev=arxnet0"),
            Some((lease, StaticNetwork::RestrictedOrigin)) => (
                format!(
                    "{NETWORK},hostfwd=tcp:127.0.0.1:{}-10.0.2.15:443",
                    lease.port()
                ),
                Qemu,
                "virtio-net-pci,netdev=arxnet0,mac=52:54:00:12:34:56",
            ),
            Some((lease, StaticNetwork::PublicEgress(policy))) => (
                format!(
                    "{PUBLIC_EGRESS_NETWORK},{PUBLIC_EGRESS_OPTION}={},hostfwd=tcp:127.0.0.1:{}-10.0.2.15:443",
                    custodied_policy(policy)?.as_str().replace(',', ",,"),
                    lease.port()
                ),
                PublicEgressQemu,
                "virtio-net-pci,netdev=arxnet0",
            ),
        };
        Ok(PlanRoles {
            static_origin,
            disk_role,
            vars_role,
            network,
            image_role,
            nic,
        })
    }

    fn plan_with_medium<'a>(
        &'a self,
        medium: Option<&'a Artifact>,
    ) -> Result<CommandPlan<'a>, InvalidPath> {
        use ArtifactRole::{
            ComposeDependencyMedium, Data, FirmwareCode, Golden, PublicEgressQemu, Qemu,
            WindowsSetupVars,
        };
        if !(1..=4).contains(&self.vcpus) || !(256..=8192).contains(&self.ram_mib) {
            return Err(InvalidPath);
        }
        let phase = self.boot.phase();
        let detached_compose = matches!(self.boot, BootPurpose::DetachedStaticCompose);
        let PlanRoles {
            static_origin,
            disk_role,
            vars_role,
            network,
            image_role,
            nic,
        } = self.resolve_plan_roles(medium)?;
        if image_role == PublicEgressQemu {
            held_executable(self.image)?;
        }
        let approved = match (self.backing, self.backing_header) {
            (Some(golden), Some(header)) => {
                inspect_header(header, None).map_err(|InvalidImage| InvalidPath)?;
                Some(golden.path_for(Golden)?)
            }
            (None, None) => None,
            _ => return Err(InvalidPath),
        };
        inspect_header(self.disk_header, approved).map_err(|InvalidImage| InvalidPath)?;
        let image = self.image.path_for(image_role)?;
        let mut args = self.build_base_args(&network, nic, phase, vars_role, disk_role)?;
        let binding = match phase {
            None => match static_origin {
                None if detached_compose => Binding::StaticComposeDetached,
                None => Binding::Boot,
                Some((lease, StaticNetwork::RestrictedOrigin)) => Binding::StaticWeb(lease),
                Some((lease, StaticNetwork::PublicEgress(policy))) => Binding::PublicEgress {
                    lease,
                    policy,
                    image: self.image,
                    trace: false,
                },
            },
            Some(phase) => {
                let mut artifacts = Vec::new();
                for (artifact, role) in [
                    (self.image, Qemu),
                    (self.data, Data),
                    (self.firmware, FirmwareCode),
                    (self.vars, vars_role),
                    (self.disk, disk_role),
                ] {
                    bind(&mut artifacts, artifact, role, role == WindowsSetupVars)?;
                }
                self.installer_args(&mut args, &mut artifacts)?;
                if let Some(medium) = medium {
                    let path = bind(&mut artifacts, medium, ComposeDependencyMedium, true)?;
                    args.extend([
                        "-device".into(),
                        "ich9-ahci,id=arxmedia,bus=pcie.0,addr=0x1e".into(),
                    ]);
                    cd(&mut args, "arxcompose", path, "arxmedia.0");
                    Binding::StaticComposeInstaller(artifacts)
                } else {
                    Binding::Installer(phase, artifacts)
                }
            }
        };
        let inputs = self.collect_plan_inputs(image_role, vars_role, disk_role, medium, &binding);
        Ok(CommandPlan {
            image,
            args,
            binding,
            inputs,
        })
    }

    fn installer_args<'a>(
        &'a self,
        args: &mut Vec<String>,
        artifacts: &mut Vec<InstallerArtifact<'a>>,
    ) -> Result<(), InvalidPath> {
        use ArtifactRole::{
            UbuntuCidata, UbuntuInitrd, UbuntuInstallIso, UbuntuKernel, WindowsAnswerSeed,
            WindowsDriverMedium, WindowsInstallIso,
        };
        match self.boot {
            BootPurpose::UbuntuInstall {
                iso,
                cidata,
                kernel,
                initrd,
            } => {
                let iso = bind(artifacts, iso, UbuntuInstallIso, true)?;
                let cidata = bind(artifacts, cidata, UbuntuCidata, true)?;
                let kernel = bind(artifacts, kernel, UbuntuKernel, true)?;
                let initrd = bind(artifacts, initrd, UbuntuInitrd, true)?;
                cd(args, "osiso", iso, "ide.0");
                cd(args, "cidata", cidata, "ide.1");
                args.extend([
                    "-kernel".into(),
                    kernel.as_str().into(),
                    "-initrd".into(),
                    initrd.as_str().into(),
                    "-append".into(),
                    "autoinstall ds=nocloud ---".into(),
                ]);
            }
            BootPurpose::WindowsSetup {
                iso,
                answer,
                drivers,
            } => {
                let iso = bind(artifacts, iso, WindowsInstallIso, true)?;
                let answer = bind(artifacts, answer, WindowsAnswerSeed, true)?;
                let drivers = bind(artifacts, drivers, WindowsDriverMedium, true)?;
                // The qualified private VARS selects ide.0 through BootNext.
                // Keep firmware's persistent disk order free of CD overrides.
                cd(args, "osiso", iso, "ide.0");
                args.extend([
                    "-device".into(),
                    "ich9-ahci,id=arxmedia,bus=pcie.0,addr=0x1e".into(),
                ]);
                cd(args, "answer", answer, "arxmedia.0");
                cd(args, "drivers", drivers, "arxmedia.1");
            }
            BootPurpose::WindowsFinalize
            | BootPurpose::Installed
            | BootPurpose::DetachedStaticCompose
            | BootPurpose::InstalledStaticWeb(..) => {}
        }
        Ok(())
    }
}

struct PlanRoles<'a> {
    static_origin: Option<(&'a OriginPortLease, StaticNetwork<'a>)>,
    disk_role: ArtifactRole,
    vars_role: ArtifactRole,
    network: String,
    image_role: ArtifactRole,
    nic: &'static str,
}

/// The patched executable must name a held object: identity and a bounded pin.
fn held_executable(image: &Artifact) -> Result<(), InvalidPath> {
    let pinned = image
        .pin()
        .is_some_and(|pin| (1..=super::public_egress::MAX_EXECUTABLE_BYTES).contains(&pin.size));
    if image.identity().is_none() || !pinned {
        return Err(InvalidPath);
    }
    Ok(())
}

/// The policy must be a custodied, pinned, bounded read-only artifact.
fn custodied_policy(policy: &Artifact) -> Result<&LocalPath, InvalidPath> {
    let path = policy.path_for(ArtifactRole::PublicEgressPolicy)?;
    let pinned = policy
        .pin()
        .is_some_and(|pin| (1..=super::public_egress::MAX_POLICY_BYTES).contains(&pin.size));
    if policy.identity().is_none() || !pinned {
        return Err(InvalidPath);
    }
    Ok(path)
}

fn bind<'a>(
    artifacts: &mut Vec<InstallerArtifact<'a>>,
    artifact: &'a Artifact,
    role: ArtifactRole,
    pinned: bool,
) -> Result<&'a LocalPath, InvalidPath> {
    let path = artifact.path_for(role)?;
    let identity = artifact.identity().ok_or(InvalidPath)?;
    let pin = artifact.pin();
    if (pinned && pin.is_none())
        || pin.is_some_and(|pin| pin.size == 0)
        || artifacts.iter().any(|other| {
            other.identity == identity || (other.path.contains(path) && path.contains(other.path))
        })
    {
        return Err(InvalidPath);
    }
    artifacts.push(InstallerArtifact {
        path,
        identity,
        pin,
        role,
    });
    Ok(path)
}

pub(super) fn cd(args: &mut Vec<String>, node: &str, path: &LocalPath, bus: &str) {
    block(args, "raw", node, path, true, None);
    args.extend(["-device".into(), format!("ide-cd,drive={node},bus={bus}")]);
}

pub(super) fn block(
    args: &mut Vec<String>,
    driver: &str,
    node: &str,
    path: &LocalPath,
    read_only: bool,
    backing: Option<Value>,
) {
    block_path(args, driver, node, path.as_str(), read_only, backing);
}

pub(super) fn block_path(
    args: &mut Vec<String>,
    driver: &str,
    node: &str,
    path: &str,
    read_only: bool,
    backing: Option<Value>,
) {
    let mut spec = json!({
        "driver": driver, "node-name": node, "read-only": read_only,
        "file": { "driver": "file", "filename": path, "read-only": read_only },
    });
    if let Some(backing) = backing {
        spec["backing"] = backing;
    }
    args.extend(["-blockdev".into(), spec.to_string()]);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn artifact(role: ArtifactRole, path: &str) -> Artifact {
        Artifact::new(role, LocalPath::parse(path).unwrap()).unwrap()
    }

    /// The DNS fence harness (tools/fence-test) boots stock QEMU with the
    /// network and NIC in net-args.json; they must stay the generated ones.
    fn assert_fence_harness_args(args: &[String], lease: Option<u16>) {
        let json: Value =
            serde_json::from_str(include_str!("../../../../tools/fence-test/net-args.json"))
                .unwrap();
        let text = |key: &str| json[key].as_str().unwrap().to_owned();
        let (network, nic) = match lease {
            None => (text("network"), text("nic")),
            Some(port) => (
                text("network") + &text("web_forward").replace("{lease}", &port.to_string()),
                text("web_nic"),
            ),
        };
        let values = |flag: &str| {
            args.windows(2)
                .filter(|pair| pair[0] == flag)
                .map(|pair| pair[1].clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(values("-netdev"), [network]);
        let nics = values("-device")
            .into_iter()
            .filter(|device| device.contains("netdev="))
            .collect::<Vec<_>>();
        assert_eq!(nics, [nic]);
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    fn assert_windows_public_egress_fixture_boots(recipe: &BootRecipe<'_>) {
        use crate::vm::public_egress::{EgressMode, qualification::SealProfile};
        let resolver = "8.8.8.8".parse().unwrap();
        assert!(recipe.provision_static([0; 16], Some(resolver)).is_err());
        assert!(recipe.provision_static([1; 16], None).is_err());
        let production = recipe.provision_static([1; 16], Some(resolver)).unwrap();
        assert!(
            production
                .args()
                .iter()
                .all(|arg| arg != REFUSAL_TRACE_OPTION)
        );
        let endpoint = recipe
            .docker_trial_boot(arx_guest::docker_trial::BootMode::Endpoint)
            .unwrap();
        assert!(
            endpoint
                .args()
                .iter()
                .all(|arg| arg != REFUSAL_TRACE_OPTION)
        );
        let expected = format!(
            "name={},string={}:8.8.8.8",
            arx_guest::static_origin::FW_CFG,
            "01".repeat(16)
        );
        assert!(
            production
                .args()
                .windows(2)
                .any(|pair| pair == ["-fw_cfg", &expected])
        );
        assert!(
            production
                .args()
                .iter()
                .any(|arg| arg == "virtio-net-pci,netdev=arxnet0,mac=52:54:00:12:34:56")
        );
        assert!(!recipe.plan().unwrap().args().contains(&expected));
        assert!(
            recipe
                .open_minimal_fixture_boot(EgressMode::Open, SealProfile::OpenMinimal, [0; 32])
                .is_err()
        );
        let fixture = recipe
            .open_minimal_fixture_boot(EgressMode::Open, SealProfile::OpenMinimal, [0xab; 32])
            .unwrap();
        let mode = format!(
            "name=opt/arxcovo/open-minimal-fixture,string={}:{}",
            arx_guest::fixture_probe::BOOT_MODE,
            "ab".repeat(32)
        );
        let modes = |args: &[String]| {
            args.iter()
                .filter(|arg| arg.contains("open-minimal-fixture"))
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(modes(fixture.args()), [mode]);
        assert!(fixture.has_refusal_trace());
        assert!(
            recipe
                .open_minimal_fixture_boot(
                    EgressMode::PublicOnly,
                    SealProfile::OpenMinimal,
                    [0xab; 32]
                )
                .is_err()
        );
        assert!(modes(production.args()).is_empty());
        assert!(modes(recipe.plan().unwrap().args()).is_empty());
    }

    fn assert_public_egress_static_compose_plans<'a>(
        mut recipe: BootRecipe<'a>,
        image: &'a Artifact,
        policy: &'a Artifact,
        patched: &'a Artifact,
        lease: &'a OriginPortLease,
        undersized: &'a [u8],
    ) {
        use crate::vm::public_egress::{EgressMode, qualification::SealProfile};
        let profile = Some(SealProfile::OpenMinimal);
        recipe.boot = BootPurpose::InstalledStaticWeb(lease, StaticNetwork::PublicEgress(policy));
        recipe.image = patched;
        assert!(recipe.plan().is_err());
        recipe.vcpus = 2;
        recipe.ram_mib = 8192;
        assert!(recipe.plan().is_err());
        recipe.ram_mib = 4096;
        let qualified_header = recipe.disk_header;
        recipe.disk_header = undersized;
        assert!(recipe.plan().is_err());
        recipe.disk_header = qualified_header;
        let standard = recipe.plan().unwrap();
        assert_eq!(standard.kind(), PlanKind::PublicEgressBoot);
        assert!(
            standard
                .args()
                .iter()
                .all(|arg| arg != REFUSAL_TRACE_OPTION)
        );
        let fixture = recipe
            .open_minimal_fixture(EgressMode::Open, profile)
            .unwrap();
        assert!(fixture.has_refusal_trace());
        assert_eq!(
            fixture.args().split_last(),
            Some((&REFUSAL_TRACE_OPTION.to_owned(), standard.args()))
        );
        assert_eq!(fixture.image(), standard.image());
        assert_eq!(
            fixture.public_egress_image().unwrap().pin(),
            standard.public_egress_image().unwrap().pin()
        );
        assert!(recipe.open_minimal_fixture(EgressMode::Open, None).is_err());
        assert!(
            recipe
                .open_minimal_fixture(EgressMode::PublicOnly, profile)
                .is_err()
        );
        #[cfg(all(windows, target_arch = "x86_64"))]
        assert_windows_public_egress_fixture_boots(&recipe);
        recipe.boot = BootPurpose::InstalledStaticWeb(lease, StaticNetwork::RestrictedOrigin);
        #[cfg(all(windows, target_arch = "x86_64"))]
        assert!(
            recipe
                .open_minimal_fixture_boot(EgressMode::Open, SealProfile::OpenMinimal, [0xab; 32])
                .is_err()
        );
        recipe.image = image;
        recipe.ram_mib = 1024;
        recipe.disk_header = undersized;
        let restricted = recipe.plan().unwrap();
        assert_eq!(restricted.kind(), PlanKind::StaticWebBoot);
        assert_fence_harness_args(restricted.args(), Some(lease.port()));
        assert!(
            restricted
                .args()
                .iter()
                .all(|arg| arg != REFUSAL_TRACE_OPTION)
        );
        assert!(
            recipe
                .open_minimal_fixture(EgressMode::Open, profile)
                .is_err()
        );
    }

    fn assert_static_compose_installer_and_detached(
        recipe: &mut BootRecipe<'_>,
        medium: &Artifact,
        iso: &Artifact,
        pinned: &impl Fn(ArtifactRole, &str, u8) -> Artifact,
    ) {
        use crate::vm::public_egress::{EgressMode, qualification::SealProfile};
        use ArtifactRole::*;
        assert!(
            recipe.plan().is_err(),
            "static disk must fail the TEST install plan"
        );
        assert!(recipe.static_compose_installer(iso).is_err());
        let unheld = artifact(ComposeDependencyMedium, "D:/trial/other.iso");
        assert!(recipe.static_compose_installer(&unheld).is_err());
        let colliding = pinned(ComposeDependencyMedium, "closure.iso", 6);
        assert!(recipe.static_compose_installer(&colliding).is_err());
        let plan = recipe.static_compose_installer(medium).unwrap();
        assert_eq!(plan.kind(), PlanKind::StaticComposeInstaller);
        assert!(plan.args().iter().all(|arg| arg != REFUSAL_TRACE_OPTION));
        assert!(plan.args().iter().any(|arg| arg == NETWORK));
        assert!(!plan.args().iter().any(|arg| arg.contains("hostfwd")));
        let block: Value = plan
            .args()
            .iter()
            .filter_map(|arg| serde_json::from_str::<Value>(arg).ok())
            .find(|arg| arg["node-name"] == "arxcompose")
            .unwrap();
        assert_eq!(block["read-only"], true);
        assert_eq!(block["file"]["read-only"], true);
        assert_eq!(
            block["file"]["filename"],
            medium.path_for(ComposeDependencyMedium).unwrap().as_str()
        );
        assert!(plan.installer_artifacts().iter().any(|input| {
            input.role == ComposeDependencyMedium
                && input.pin == medium.pin()
                && Some(input.identity) == medium.identity()
        }));

        recipe.boot = BootPurpose::DetachedStaticCompose;
        let plan = recipe.plan().unwrap();
        assert_eq!(plan.kind(), PlanKind::StaticComposeDetached);
        assert!(plan.args().iter().all(|arg| arg != REFUSAL_TRACE_OPTION));
        let profile = Some(SealProfile::OpenMinimal);
        assert!(
            recipe
                .open_minimal_fixture(EgressMode::Open, profile)
                .is_err()
        );
        assert!(plan.args().iter().any(|arg| arg == NETWORK));
        assert!(!plan.args().iter().any(|arg| arg.contains("hostfwd")));
        assert!(
            plan.args()
                .iter()
                .any(|arg| arg.starts_with("pipe,id=arxguest,"))
        );
        assert_eq!(
            plan.inputs()
                .iter()
                .map(|(role, _)| *role)
                .collect::<Vec<_>>(),
            [Qemu, Data, FirmwareCode, StaticVars, StaticDisk]
        );
        assert!(recipe.static_compose_installer(medium).is_err());
        recipe.vcpus = 1;
        assert!(recipe.plan().is_err());
    }

    #[test]
    fn static_compose_media_is_read_only_and_confined_to_install() {
        use crate::vm::public_egress::MODES_EGRESS_BUILD;
        use ArtifactRole::*;
        let pinned = |role: ArtifactRole, name: &str, value: u8| {
            artifact(role, &format!("D:/trial/{name}"))
                .with_identity(FileIdentity {
                    volume: 1,
                    file: [value; 16],
                })
                .with_pin(ArtifactPin {
                    size: 32,
                    sha256: [value; 32],
                })
        };
        let image = pinned(Qemu, "qemu.exe", 1);
        let data = pinned(Data, "share", 2);
        let firmware = pinned(FirmwareCode, "code.fd", 3);
        let vars = pinned(StaticVars, "vars.fd", 4);
        let disk = pinned(StaticDisk, "disk.qcow2", 5);
        let iso = pinned(UbuntuInstallIso, "os.iso", 6);
        let cidata = pinned(UbuntuCidata, "seed.iso", 7);
        let kernel = pinned(UbuntuKernel, "kernel", 8);
        let initrd = pinned(UbuntuInitrd, "initrd", 9);
        let medium = pinned(ComposeDependencyMedium, "closure.iso", 10);
        let mut header = header(None);
        header[24..32].copy_from_slice(&(32u64 << 30).to_be_bytes());
        let serial = SerialName::generate().unwrap();
        let mut recipe = BootRecipe {
            image: &image,
            data: &data,
            firmware: &firmware,
            vars: &vars,
            disk: &disk,
            disk_header: &header,
            backing: None,
            backing_header: None,
            serial: &serial,
            boot: BootPurpose::UbuntuInstall {
                iso: &iso,
                cidata: &cidata,
                kernel: &kernel,
                initrd: &initrd,
            },
            ram_mib: 4096,
            vcpus: 2,
        };
        assert_static_compose_installer_and_detached(&mut recipe, &medium, &iso, &pinned);

        let lease = OriginPortLease::acquire().unwrap();
        let policy = pinned(PublicEgressPolicy, "policy.txt", 11);
        let patched =
            pinned(PublicEgressQemu, "qemu-patched.exe", 12).with_pin(MODES_EGRESS_BUILD.qemu);
        let undersized = self::header(None);
        assert_public_egress_static_compose_plans(
            recipe,
            &image,
            &policy,
            &patched,
            &lease,
            &undersized,
        );
    }

    /// An 11.1.x `QCowHeader` (112 bytes, `block/qcow2.h`) with the optional
    /// backing-format extension, the end marker and the backing name.
    fn header(backing: Option<&str>) -> Vec<u8> {
        let mut header = vec![0; CLUSTER];
        header[..4].copy_from_slice(b"QFI\xfb");
        for (at, val) in [(4, 3u32), (20, 16), (96, 4), (100, 112)] {
            header[at..at + 4].copy_from_slice(&val.to_be_bytes());
        }
        header[24..32].copy_from_slice(&1_048_576u64.to_be_bytes());
        if let Some(backing) = backing {
            let at = 512;
            header[8..16].copy_from_slice(&(at as u64).to_be_bytes());
            header[16..20].copy_from_slice(&u32::try_from(backing.len()).unwrap().to_be_bytes());
            header[at..at + backing.len()].copy_from_slice(backing.as_bytes());
            // Backing-format extension "qcow2", then the end marker.
            header[112..116].copy_from_slice(&0xe279_2acau32.to_be_bytes());
            header[116..120].copy_from_slice(&5u32.to_be_bytes());
            header[120..125].copy_from_slice(b"qcow2");
        }
        header
    }

    #[test]
    fn installed_plan_keeps_the_exact_backing_and_writable_input_roles() {
        use ArtifactRole::*;
        let image = artifact(Qemu, "D:/bundle/qemu-system-x86_64.exe");
        let data = artifact(Data, "D:/bundle/share");
        let code = artifact(FirmwareCode, "D:/bundle/share/edk2-x86_64-code.fd");
        let vars = artifact(Vars, "D:/recipe/run/vars.fd");
        let disk = artifact(GuestDisk, "D:/recipe/run/disk.qcow2");
        let golden = artifact(Golden, "D:/recipe/golden.qcow2");
        let backed = header(Some(golden.path_for(Golden).unwrap().as_str()));
        let plain_header = header(None);
        let serial = SerialName::generate().unwrap();
        let recipe = BootRecipe {
            image: &image,
            data: &data,
            firmware: &code,
            vars: &vars,
            disk: &disk,
            disk_header: &backed,
            backing: Some(&golden),
            backing_header: Some(&plain_header),
            serial: &serial,
            boot: BootPurpose::Installed,
            ram_mib: 1024,
            vcpus: 1,
        };
        let plan = recipe.plan().unwrap();
        assert_fence_harness_args(plan.args(), None);
        let expected = [
            (Qemu, &image),
            (Data, &data),
            (FirmwareCode, &code),
            (Vars, &vars),
            (GuestDisk, &disk),
            (Golden, &golden),
        ];
        assert_eq!(plan.inputs().len(), expected.len());
        for ((role, input), (expected_role, expected)) in plan.inputs().iter().zip(expected) {
            assert_eq!(*role, expected_role);
            assert_eq!(input.path_for(*role), expected.path_for(expected_role));
        }
        assert_eq!(
            plan.inputs()
                .iter()
                .map(|(role, _)| *role)
                .filter(|role| role.writable())
                .collect::<Vec<_>>(),
            [Vars, GuestDisk]
        );
    }

    /// The lease is uninhabited in this slice, so the leased constructors are
    /// exercised through the same private validation they call first.
    #[test]
    fn every_constructor_validates_role_header_and_size_before_a_plan() {
        let tool = artifact(ArtifactRole::QemuImg, "E:/bundle/qemu-img.exe");
        let golden = artifact(ArtifactRole::Golden, "D:/vm/golden.qcow2");
        let disk = artifact(ArtifactRole::GuestDisk, "D:/vm/disk.qcow2");
        let staging = artifact(ArtifactRole::Staging, "D:/vm/staging.qcow2");
        let plain = header(None);
        let backed = header(Some(r"D:\vm\golden.qcow2"));
        let mut corrupt = plain.clone();
        corrupt[79] = 4; // external data file feature

        // golden_info: role and header checks are inside the constructor.
        assert!(golden_info(&tool, &golden, &plain).is_ok());
        assert!(golden_info(&golden, &golden, &plain).is_err(), "tool role");
        assert!(golden_info(&tool, &disk, &plain).is_err(), "golden role");
        assert!(golden_info(&tool, &golden, &corrupt).is_err(), "header");
        assert!(
            golden_info(&tool, &golden, &backed).is_err(),
            "backed golden"
        );

        // offline_info validation.
        assert!(offline_info_args(&tool, &disk, &backed, Some(&golden)).is_ok());
        assert!(offline_info_args(&tool, &disk, &plain, None).is_ok());
        assert!(
            offline_info_args(&tool, &golden, &plain, None).is_err(),
            "disk role"
        );
        assert!(
            offline_info_args(&disk, &disk, &plain, None).is_err(),
            "tool role"
        );
        assert!(
            offline_info_args(&tool, &disk, &corrupt, None).is_err(),
            "header"
        );
        assert!(
            offline_info_args(&tool, &disk, &plain, Some(&golden)).is_err(),
            "missing backing"
        );
        assert!(
            offline_info_args(&tool, &disk, &backed, Some(&disk)).is_err(),
            "backing role"
        );

        // create validation.
        let ceiling = 1 << 30;
        let unbacked = Some((&golden, plain.as_slice()));
        assert!(create_args(&tool, &staging, unbacked, 1 << 20, ceiling).is_ok());
        assert!(
            create_args(
                &tool,
                &staging,
                Some((&golden, backed.as_slice())),
                1 << 20,
                ceiling
            )
            .is_err(),
            "golden with its own backing"
        );
        assert!(
            create_args(
                &tool,
                &staging,
                Some((&golden, corrupt.as_slice())),
                1 << 20,
                ceiling
            )
            .is_err(),
            "golden with an external data file"
        );
        assert!(
            create_args(&tool, &staging, None, 0, ceiling).is_err(),
            "zero size"
        );
        assert!(
            create_args(&tool, &staging, None, 1 << 30, ceiling).is_err(),
            "peak above ceiling"
        );
        assert!(
            create_args(&tool, &staging, None, u64::MAX, u64::MAX).is_err(),
            "overflow"
        );
        assert!(
            create_args(&tool, &disk, None, 1 << 20, ceiling).is_err(),
            "staging role"
        );
        assert!(
            create_args(&staging, &staging, None, 1 << 20, ceiling).is_err(),
            "tool role"
        );
        assert!(
            create_args(
                &tool,
                &staging,
                Some((&disk, plain.as_slice())),
                1 << 20,
                ceiling
            )
            .is_err(),
            "backing role"
        );
    }

    #[test]
    fn golden_inspection_uses_exact_read_only_qemu_img_arguments() {
        let tool = artifact(ArtifactRole::QemuImg, "E:/QEMU tools/qemu-img.exe");
        let golden = artifact(ArtifactRole::Golden, "D:/VM images/golden.qcow2");
        let plan = golden_info(&tool, &golden, &header(None)).unwrap();
        assert_eq!(plan.image().as_str(), r"E:\QEMU tools\qemu-img.exe");
        assert_eq!(
            plan.args(),
            [
                "info",
                "--output=json",
                "-f",
                "qcow2",
                r"D:\VM images\golden.qcow2"
            ]
        );
    }

    #[test]
    fn image_creation_reserves_whole_clusters_and_accepts_the_exact_ceiling() {
        let tool = artifact(ArtifactRole::QemuImg, "E:/bundle/qemu-img.exe");
        let staging = artifact(ArtifactRole::Staging, "D:/VM images/staging.qcow2");
        // One and two 64 KiB data clusters, 32 bytes per cluster, and four metadata clusters.
        for (size, ceiling, accepted) in [
            (1, 327_712, true),
            (65_536, 327_711, false),
            (65_536, 327_712, true),
            (65_537, 327_712, false),
            (65_537, 393_279, false),
            (65_537, 393_280, true),
        ] {
            assert_eq!(
                create_args(&tool, &staging, None, size, ceiling).is_ok(),
                accepted,
                "size {size}, ceiling {ceiling}"
            );
        }

        let golden = artifact(ArtifactRole::Golden, "D:/VM images/golden.qcow2");
        let plain = header(None);
        let (image, args) =
            create_args(&tool, &staging, Some((&golden, &plain)), 65_537, 393_280).unwrap();
        assert_eq!(image.as_str(), r"E:\bundle\qemu-img.exe");
        assert_eq!(
            args,
            [
                "create",
                "-f",
                "qcow2",
                "-o",
                "compat=1.1,cluster_size=65536,lazy_refcounts=off",
                "-F",
                "qcow2",
                "-b",
                r"D:\VM images\golden.qcow2",
                r"D:\VM images\staging.qcow2",
                "65537",
            ]
        );
    }

    #[test]
    fn snapshot_inspection_binds_the_role_to_position_and_backing() {
        use ArtifactRole::{Golden, GuestDisk, SnapshotDisk, SnapshotStagingDisk, StaticDisk};
        use SnapshotDiskRole::{Active, Backup, Staging};

        let golden = artifact(Golden, "D:/vm/golden.qcow2");
        let plain = header(None);
        let backed = header(Some(r"D:\vm\golden.qcow2"));
        let backing = Some((&golden, plain.as_slice()));
        let size = 1_048_576;
        for (position, role, header, expected_golden) in [
            (Active, StaticDisk, plain.as_slice(), None),
            (Active, GuestDisk, backed.as_slice(), backing),
            (Backup, SnapshotDisk, plain.as_slice(), None),
            (Staging, SnapshotStagingDisk, backed.as_slice(), backing),
        ] {
            let disk = artifact(role, "D:/vm/snapshot.qcow2");
            let info =
                SnapshotInfo::checked(&disk, position, header, expected_golden, size).unwrap();
            assert_eq!(info.disk_role, role);
            assert!(std::ptr::eq(info.disk(), &raw const disk));
            assert_eq!(info.path().as_str(), r"D:\vm\snapshot.qcow2");
            assert_eq!(info.golden().is_some(), expected_golden.is_some());
            assert_eq!(
                info.args(),
                [
                    "info",
                    "--output=json",
                    "-f",
                    "qcow2",
                    r"D:\vm\snapshot.qcow2"
                ]
            );
        }

        let static_disk = artifact(StaticDisk, "D:/vm/static.qcow2");
        assert!(SnapshotInfo::checked(&static_disk, Active, &backed, backing, size).is_err());
        assert!(SnapshotInfo::checked(&static_disk, Active, &plain, None, size + 1).is_err());

        let guest = artifact(GuestDisk, "D:/vm/guest.qcow2");
        let mut wrong_golden_size = plain.clone();
        wrong_golden_size[24..32].copy_from_slice(&2_097_152u64.to_be_bytes());
        assert!(
            SnapshotInfo::checked(
                &guest,
                Active,
                &backed,
                Some((&golden, &wrong_golden_size)),
                size,
            )
            .is_err()
        );
        let alias = artifact(GuestDisk, "d:/VM/GOLDEN.qcow2");
        assert!(SnapshotInfo::checked(&alias, Active, &backed, backing, size).is_err());
    }

    fn fixture_identity(tag: u8) -> FileIdentity {
        FileIdentity {
            volume: 1,
            file: [tag; 16],
        }
    }

    fn fixture_pin(size: u64) -> ArtifactPin {
        ArtifactPin {
            size,
            sha256: [1; 32],
        }
    }

    #[test]
    fn public_egress_custody_requires_identity_and_an_independently_bounded_pin() {
        use crate::vm::public_egress::{MAX_EXECUTABLE_BYTES, MAX_POLICY_BYTES};
        use ArtifactRole::{PublicEgressPolicy, PublicEgressQemu};

        for (role, maximum) in [
            (PublicEgressQemu, MAX_EXECUTABLE_BYTES),
            (PublicEgressPolicy, MAX_POLICY_BYTES),
        ] {
            for (identified, size, accepted) in [
                (false, Some(1), false),
                (true, None, false),
                (true, Some(0), false),
                (true, Some(1), true),
                (true, Some(maximum), true),
                (true, Some(maximum + 1), false),
            ] {
                let mut input = artifact(role, "D:/egress/input");
                if identified {
                    input = input.with_identity(fixture_identity(1));
                }
                if let Some(size) = size {
                    input = input.with_pin(fixture_pin(size));
                }
                let result = match role {
                    PublicEgressQemu => held_executable(&input),
                    PublicEgressPolicy => custodied_policy(&input).map(|path| {
                        assert_eq!(path.as_str(), r"D:\egress\input");
                    }),
                    _ => unreachable!(),
                };
                assert_eq!(result.is_ok(), accepted, "{role:?}, {identified}, {size:?}");
            }
        }
        let tool = artifact(PublicEgressQemu, "D:/egress/qemu.exe")
            .with_identity(fixture_identity(1))
            .with_pin(fixture_pin(1));
        assert_eq!(custodied_policy(&tool), Err(InvalidPath));
    }

    #[test]
    fn installer_binding_rejects_missing_identity_or_required_pin_and_empty_pins() {
        use ArtifactRole::{StaticDisk, UbuntuInstallIso};

        let bare = artifact(StaticDisk, "D:/installer/disk.qcow2");
        let held = bare.clone().with_identity(fixture_identity(1));
        let empty = held.clone().with_pin(fixture_pin(0));
        let pinned = held.clone().with_pin(fixture_pin(17));
        for (input, role, needs_pin, accepted) in [
            (&bare, StaticDisk, false, false),
            (&held, StaticDisk, false, true),
            (&held, StaticDisk, true, false),
            (&empty, StaticDisk, false, false),
            (&pinned, StaticDisk, true, true),
            (&pinned, UbuntuInstallIso, true, false),
        ] {
            let mut inputs = Vec::new();
            let result = bind(&mut inputs, input, role, needs_pin);
            assert_eq!(result.is_ok(), accepted, "{input:?}, {role:?}, {needs_pin}");
            if accepted {
                let [bound] = inputs.as_slice() else {
                    panic!("expected one installer artifact");
                };
                assert_eq!(result, Ok(bound.path));
                assert_eq!(bound.role, role);
                assert_eq!(Some(bound.identity), input.identity());
                assert_eq!(bound.pin, input.pin());
            } else {
                assert!(inputs.is_empty());
            }
        }
    }

    #[test]
    fn installer_binding_rejects_object_identity_and_case_insensitive_path_aliases() {
        use ArtifactRole::{UbuntuCidata, UbuntuInstallIso};

        let first = artifact(UbuntuInstallIso, "D:/installer/setup.iso")
            .with_identity(fixture_identity(1))
            .with_pin(fixture_pin(17));
        for (path, tag, accepted) in [
            ("D:/installer/seed.iso", 1, false),
            ("d:/INSTALLER/SETUP.ISO", 2, false),
            ("D:/installer/seed.iso", 2, true),
            ("D:/installer/setup.iso/seed.iso", 2, true),
            ("D:/installer", 2, true),
        ] {
            let second = artifact(UbuntuCidata, path)
                .with_identity(fixture_identity(tag))
                .with_pin(fixture_pin(17));
            let mut inputs = Vec::new();
            bind(&mut inputs, &first, UbuntuInstallIso, true).unwrap();
            assert_eq!(
                bind(&mut inputs, &second, UbuntuCidata, true).is_ok(),
                accepted,
                "{path}, identity {tag}"
            );
            assert_eq!(inputs.len(), 1 + usize::from(accepted));
        }
    }

    #[test]
    fn installer_cd_uses_a_read_only_raw_node_with_an_explicit_device_bus() {
        let path = LocalPath::parse("D:/VM media/setup.iso").unwrap();
        let mut args = vec!["-nodefaults".to_owned()];
        cd(&mut args, "installer", &path, "ide.1");
        assert_eq!(args.len(), 5);
        assert_eq!(args[..2], ["-nodefaults", "-blockdev"]);
        assert_eq!(
            serde_json::from_str::<Value>(&args[2]).unwrap(),
            json!({
                "driver": "raw", "node-name": "installer", "read-only": true,
                "file": {"driver": "file", "filename": r"D:\VM media\setup.iso", "read-only": true},
            })
        );
        assert_eq!(args[3..], ["-device", "ide-cd,drive=installer,bus=ide.1"]);
    }
}
