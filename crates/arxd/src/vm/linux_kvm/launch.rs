//! Ubuntu TEST boot recipe for the Linux x86-64 QEMU backend.

use super::{
    VmPolicy,
    linux_kvm_paused::Owner,
    qemu_args::{GUEST_PORT, GUEST_PORT_ID, MACHINE, NETWORK, block_path},
    qemu_img::inspect_header_name,
};
use serde_json::{Value, json};

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
#[path = "launch/native.rs"]
pub(super) mod native;

// Linux sockaddr_un.sun_path is 108 bytes, including the trailing NUL.
const MAX_SOCKET_PATH: usize = 107;
const MAX_PATH: usize = 4095;
const MIB: u64 = 1024 * 1024;
const QMP_SOCKET: &str = "qmp.sock";
const GUEST_SOCKET: &str = "guest.sock";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LaunchError {
    Path,
    SocketLength,
    RuntimeDirectory,
    SocketInUse,
    Resources,
    Asset,
    DiskHeader,
}

#[derive(Clone, Copy)]
enum Accelerator {
    Kvm,
    #[cfg(test)]
    FixtureTcg,
}

impl Accelerator {
    fn option(self) -> &'static str {
        match self {
            Self::Kvm => "kvm",
            #[cfg(test)]
            Self::FixtureTcg => "tcg",
        }
    }
}

pub(super) struct TestBoot<'a> {
    pub image: &'a str,
    pub code: &'a str,
    pub vars: &'a str,
    pub disk: &'a str,
    pub golden: Option<&'a str>,
    pub seed: &'a str,
    pub runtime_dir: &'a str,
    pub ram_mib: u32,
    pub vcpus: u32,
}

impl TestBoot<'_> {
    fn validate_paths(&self, policy: VmPolicy) -> Result<PrivateEndpoints, LaunchError> {
        if !(256..=8192).contains(&self.ram_mib)
            || u64::from(self.ram_mib) * MIB > policy.max_guest_ram
            || !(1..=4.min(policy.max_vcpus)).contains(&self.vcpus)
        {
            return Err(LaunchError::Resources);
        }
        let paths = [
            Some(self.image),
            Some(self.code),
            Some(self.vars),
            Some(self.disk),
            self.golden,
            Some(self.seed),
        ];
        for (index, path) in paths.into_iter().enumerate() {
            if let Some(path) = path {
                checked_path(path)?;
                if paths[..index].contains(&Some(path)) {
                    return Err(LaunchError::Path);
                }
            }
        }
        PrivateEndpoints::new(self.runtime_dir)
    }

    fn check_disks(
        &self,
        disk_header: &[u8],
        golden_header: Option<&[u8]>,
        policy: VmPolicy,
    ) -> Result<u64, LaunchError> {
        let size =
            inspect_header_name(disk_header, self.golden).map_err(|_| LaunchError::DiskHeader)?;
        if size > policy.disk_cap {
            return Err(LaunchError::DiskHeader);
        }
        match (self.golden, golden_header) {
            (None, None) => Ok(size),
            (Some(_), Some(header)) if inspect_header_name(header, None) == Ok(size) => Ok(size),
            _ => Err(LaunchError::DiskHeader),
        }
    }

    fn argv(&self, endpoints: &PrivateEndpoints, accelerator: Accelerator) -> Vec<String> {
        let mut args = [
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
            "-accel",
            accelerator.option(),
            // Connect QMP and attest actual KVM before continuing the guest.
            "-S",
            "-netdev",
            NETWORK,
            "-device",
            "virtio-net-pci,netdev=arxnet0",
            "-device",
            "virtio-serial-pci,id=arxserial",
        ]
        .map(str::to_owned)
        .to_vec();
        args.extend([
            "-machine".into(),
            format!("{MACHINE},pflash0=code,pflash1=vars"),
            "-smp".into(),
            self.vcpus.to_string(),
            "-m".into(),
            format!("{}M", self.ram_mib),
            "-qmp".into(),
            format!("unix:{},server=on,wait=off", endpoints.qmp),
            "-chardev".into(),
            format!("socket,id=arxguest,path={},server=on,wait=off", endpoints.guest),
            "-device".into(),
            format!("virtserialport,bus=arxserial.0,chardev=arxguest,id={GUEST_PORT_ID},name={GUEST_PORT}"),
        ]);
        block_path(&mut args, "raw", "code", self.code, true, None);
        block_path(&mut args, "raw", "vars", self.vars, false, None);
        if let Some(golden) = self.golden {
            block_path(
                &mut args,
                "qcow2",
                "golden",
                golden,
                true,
                Some(Value::Null),
            );
        }
        block_path(
            &mut args,
            "qcow2",
            "guestdisk",
            self.disk,
            false,
            Some(self.golden.map_or(Value::Null, |_| json!("golden"))),
        );
        block_path(&mut args, "raw", "seed", self.seed, true, None);
        args.extend(
            [
                "-device",
                "virtio-blk-pci,drive=guestdisk,bootindex=1",
                "-device",
                "ide-cd,drive=seed,bus=ide.0",
            ]
            .map(str::to_owned),
        );
        args
    }
}

struct PrivateEndpoints {
    root: String,
    qmp: String,
    guest: String,
}

impl PrivateEndpoints {
    fn new(root: &str) -> Result<Self, LaunchError> {
        checked_path(root)?;
        let qmp = format!("{root}/{QMP_SOCKET}");
        let guest = format!("{root}/{GUEST_SOCKET}");
        if qmp.len().max(guest.len()) > MAX_SOCKET_PATH {
            return Err(LaunchError::SocketLength);
        }
        Ok(Self {
            root: root.to_owned(),
            qmp,
            guest,
        })
    }

    fn check(
        &self,
        owner: Owner,
        inspect: &impl Fn(&str) -> Result<Option<DirectoryEntry>, LaunchError>,
    ) -> Result<(), LaunchError> {
        trusted_ancestors(&self.root, owner, inspect)?;
        let private = inspect(&self.root)?.is_some_and(|entry| {
            entry.directory && entry.uid == owner.uid && entry.mode & 0o7777 == 0o700
        });
        if !private {
            return Err(LaunchError::RuntimeDirectory);
        }
        for path in [&self.qmp, &self.guest] {
            if inspect(path)?.is_some() {
                return Err(LaunchError::SocketInUse);
            }
        }
        Ok(())
    }
}

pub(super) struct DirectoryEntry {
    directory: bool,
    uid: u32,
    mode: u32,
}

fn trusted_ancestors(
    name: &str,
    owner: Owner,
    inspect: &impl Fn(&str) -> Result<Option<DirectoryEntry>, LaunchError>,
) -> Result<(), LaunchError> {
    let parents = std::iter::once("/").chain(
        name.match_indices('/')
            .skip(1)
            .map(|(index, _)| &name[..index]),
    );
    for parent in parents {
        if !inspect(parent)?.is_some_and(|entry| {
            entry.directory && (entry.uid == 0 || entry.uid == owner.uid) && entry.mode & 0o022 == 0
        }) {
            return Err(LaunchError::Path);
        }
    }
    Ok(())
}

fn checked_path(path: &str) -> Result<(), LaunchError> {
    let components = path.strip_prefix('/').ok_or(LaunchError::Path)?;
    if path.len() > MAX_PATH
        || path.contains([',', ':', '\\'])
        || path.chars().any(char::is_control)
        || components
            .split('/')
            .any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(LaunchError::Path);
    }
    Ok(())
}

#[cfg(test)]
#[path = "launch/tests.rs"]
mod tests;
