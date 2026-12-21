//! The VM path fence and artifact custody in `arxd::vm::paths`: raw drive-local
//! spelling, reserved device names, root containment and overlap, artifact role
//! binding and writability, and the size-and-SHA-256 content pin.

use arxd::vm::paths::{Artifact, ArtifactPin, ArtifactRole, InvalidPath, LocalPath};
use sha2::{Digest, Sha256};
use std::io::{self, Read};

fn path(raw: &str) -> LocalPath {
    LocalPath::parse(raw).unwrap_or_else(|_| panic!("{raw:?} should parse"))
}

fn pin(content: &[u8]) -> ArtifactPin {
    ArtifactPin {
        size: content.len() as u64,
        sha256: Sha256::digest(content)
            .as_slice()
            .try_into()
            .expect("SHA-256 is 32 bytes"),
    }
}

#[test]
fn spelling_normalizes_separators_and_keeps_the_raw_case() {
    assert_eq!(
        path("D:/Test VM/disk.qcow2").as_str(),
        r"D:\Test VM\disk.qcow2"
    );
    assert_eq!(path(r"e:\vm\a b.c-d_e").as_str(), r"e:\vm\a b.c-d_e");
    assert_eq!(path("Z:/").as_str(), r"Z:\");
    assert_eq!(path("D:/vm"), path(r"D:\vm"));
}

#[test]
fn spelling_requires_a_drive_letter_root() {
    for raw in [
        "", "D", "D:", "D:vm", "1:/vm", "::/vm", "é:/vm", "/vm", r"\vm", "vm/disk",
    ] {
        assert_eq!(LocalPath::parse(raw), Err(InvalidPath), "{raw:?}");
    }
    for raw in ["a:/", "Z:/", r"D:\", "D:/x"] {
        assert!(LocalPath::parse(raw).is_ok(), "{raw:?}");
    }
}

#[test]
fn spelling_is_bounded_at_240_bytes() {
    let name = |len: usize| format!("D:/{}", "a".repeat(len - 3));
    assert_eq!(name(240).len(), 240);
    assert!(LocalPath::parse(&name(240)).is_ok());
    assert_eq!(LocalPath::parse(&name(241)), Err(InvalidPath));
    assert_eq!(LocalPath::parse(&name(4096)), Err(InvalidPath));
}

#[test]
fn every_component_must_be_a_plain_name() {
    for raw in [
        "D:/vm/",
        "D:/vm//disk",
        "D:/./vm",
        "D:/vm/..",
        "D:/vm/disk.",
        "D:/vm/disk ",
        "D:/vm/ ",
        "D:/vm/a:b",
        "D:/vm/a*b",
        "D:/vm/a?b",
        "D:/vm/a\"b",
        "D:/vm/a<b",
        "D:/vm/a|b",
        "D:/vm/a+b",
        "D:/vm/a=b",
        "D:/vm/a\tb",
        "D:/vm/é",
        "D:/bad:name/disk",
    ] {
        assert_eq!(LocalPath::parse(raw), Err(InvalidPath), "{raw:?}");
    }
    for raw in ["D:/vm/a b.c-d_e", "D:/vm/v1.2.3", "D:/A/B/C/D"] {
        assert!(LocalPath::parse(raw).is_ok(), "{raw:?}");
    }
}

#[test]
fn reserved_device_names_are_refused_in_any_case_and_with_any_extension() {
    for name in [
        "CON",
        "con",
        "Prn",
        "aux",
        "NUL",
        "nul.txt",
        "NUL .txt",
        "con.tar.gz",
        "COM1",
        "com9",
        "COM0",
        "LPT1",
        "lpt9.log",
        "LPT0",
    ] {
        assert_eq!(
            LocalPath::parse(&format!("D:/vm/{name}")),
            Err(InvalidPath),
            "{name:?}"
        );
        assert_eq!(path("D:/vm").join(name), Err(InvalidPath), "{name:?}");
    }
    // Only the exact device stems are reserved.
    for name in [
        "CONSOLE",
        "NULL",
        "AUXILIARY",
        "PRN1",
        "COM",
        "COM10",
        "COMX",
        "COM1X",
        "LPT",
        "LPT10",
        "LPTA",
        "xCOM1",
        "disk.CON",
        "a.NUL",
    ] {
        assert!(
            LocalPath::parse(&format!("D:/vm/{name}")).is_ok(),
            "{name:?}"
        );
        assert!(path("D:/vm").join(name).is_ok(), "{name:?}");
    }
}

#[test]
fn drive_roots_are_recognized_only_at_three_bytes() {
    assert!(path("D:/").is_drive_root());
    assert!(path(r"c:\").is_drive_root());
    assert!(!path("D:/a").is_drive_root());
    assert!(!path("D:/vm/disk").is_drive_root());
}

#[test]
fn containment_follows_whole_components_without_case() {
    let root = path("D:/Test VM");
    assert!(root.contains(&root));
    assert!(root.contains(&path("d:/test vm")));
    assert!(root.contains(&path("D:/Test VM/disk")));
    assert!(root.contains(&path("d:/TEST VM/slot/disk.qcow2")));
    for other in [
        "D:/Test VM backup",
        "D:/Test VMs/disk",
        "D:/Test",
        "D:/",
        "E:/Test VM",
        "E:/Test VM/disk",
    ] {
        assert!(!root.contains(&path(other)), "{other:?}");
    }
    assert!(!path("D:/Test VM/disk").contains(&root));
}

#[test]
fn a_drive_root_contains_only_its_own_drive() {
    let drive = path("D:/");
    assert!(drive.contains(&drive));
    assert!(drive.contains(&path("d:/")));
    assert!(drive.contains(&path("D:/vm")));
    assert!(drive.contains(&path("d:/VM/disk")));
    assert!(!drive.contains(&path("E:/")));
    assert!(!drive.contains(&path("E:/vm")));
    assert!(!path("D:/vm").contains(&drive));
}

#[test]
fn overlap_is_containment_in_either_direction() {
    let root = path("D:/vm");
    let child = path("D:/vm/slot");
    assert!(root.overlaps(&child));
    assert!(child.overlaps(&root));
    assert!(root.overlaps(&path("d:/VM")));
    assert!(path("D:/").overlaps(&child));
    assert!(child.overlaps(&path("D:/")));
    for other in ["D:/vm2", "D:/v", "D:/other/vm", "E:/vm", "E:/"] {
        assert!(!root.overlaps(&path(other)), "{other:?}");
        assert!(!path(other).overlaps(&root), "{other:?}");
    }
}

#[test]
fn join_appends_one_checked_component() {
    assert_eq!(
        path("D:/vm").join("disk.qcow2").unwrap().as_str(),
        r"D:\vm\disk.qcow2"
    );
    assert_eq!(path("D:/").join("vm").unwrap().as_str(), r"D:\vm");
    assert_eq!(
        path("D:/vm").join("slot").unwrap().join("disk").unwrap(),
        path("D:/vm/slot/disk")
    );
    assert!(path("D:/vm").contains(&path("D:/vm").join("disk").unwrap()));
    for name in [
        "",
        ".",
        "..",
        "a/b",
        r"a\b",
        "../x",
        r"..\x",
        "D:",
        "D:/x",
        "disk.",
        "disk ",
        "a:b",
        "a,b",
        "QEMU,tcx.bin",
        "a;b",
        "a=b",
        "é",
    ] {
        assert_eq!(path("D:/vm").join(name), Err(InvalidPath), "{name:?}");
        assert_eq!(path("D:/").join(name), Err(InvalidPath), "{name:?}");
    }
}

#[test]
fn join_keeps_the_length_bound() {
    let base = path(&format!("D:/{}", "a".repeat(230)));
    assert_eq!(base.as_str().len(), 233);
    assert_eq!(base.join("bcdef").unwrap().as_str().len(), 239);
    assert_eq!(base.join("bcdefg").unwrap().as_str().len(), 240);
    assert_eq!(base.join("bcdefgh"), Err(InvalidPath));
}

/// The custody decision for every role. The `match` has no wildcard, so a new
/// role cannot compile without a reviewed writability decision here.
fn reviewed_writable(role: ArtifactRole) -> bool {
    use ArtifactRole as R;
    match role {
        R::Vars
        | R::WindowsSetupVars
        | R::GuestDisk
        | R::StaticDisk
        | R::StaticVars
        | R::SnapshotStagingDisk
        | R::SnapshotStagingVars
        | R::ComposeBackupStaging
        | R::TestInstallDisk
        | R::Staging
        | R::Scratch => true,
        R::Qemu
        | R::PublicEgressQemu
        | R::PublicEgressPolicy
        | R::QemuImg
        | R::FirmwareCode
        | R::VarsSeed
        | R::SnapshotDisk
        | R::SnapshotVars
        | R::ComposeBackup
        | R::Golden
        | R::UbuntuInstallIso
        | R::UbuntuCidata
        | R::UbuntuKernel
        | R::UbuntuInitrd
        | R::ComposeDependencyMedium
        | R::WindowsInstallIso
        | R::WindowsAnswerSeed
        | R::WindowsDriverMedium
        | R::Dll
        | R::Data => false,
    }
}

const ROLES: [ArtifactRole; 31] = {
    use ArtifactRole as R;
    [
        R::Qemu,
        R::PublicEgressQemu,
        R::PublicEgressPolicy,
        R::QemuImg,
        R::FirmwareCode,
        R::VarsSeed,
        R::Vars,
        R::GuestDisk,
        R::StaticDisk,
        R::StaticVars,
        R::SnapshotDisk,
        R::SnapshotVars,
        R::SnapshotStagingDisk,
        R::SnapshotStagingVars,
        R::ComposeBackup,
        R::ComposeBackupStaging,
        R::Golden,
        R::TestInstallDisk,
        R::WindowsSetupVars,
        R::UbuntuInstallIso,
        R::UbuntuCidata,
        R::UbuntuKernel,
        R::UbuntuInitrd,
        R::ComposeDependencyMedium,
        R::WindowsInstallIso,
        R::WindowsAnswerSeed,
        R::WindowsDriverMedium,
        R::Staging,
        R::Scratch,
        R::Dll,
        R::Data,
    ]
};

#[test]
fn only_mutable_disk_vars_and_staging_roles_are_writable() {
    for role in ROLES {
        assert_eq!(role.writable(), reviewed_writable(role), "{role:?}");
    }
    assert_eq!(ROLES.iter().filter(|role| role.writable()).count(), 11);
    // Executables, policy, settled backups, sealed media and goldens stay read-only.
    for role in [
        ArtifactRole::Qemu,
        ArtifactRole::PublicEgressQemu,
        ArtifactRole::PublicEgressPolicy,
        ArtifactRole::ComposeBackup,
        ArtifactRole::Golden,
        ArtifactRole::SnapshotDisk,
        ArtifactRole::FirmwareCode,
    ] {
        assert!(!role.writable(), "{role:?}");
    }
}

#[test]
fn an_artifact_is_bound_to_one_role_and_never_a_drive_root() {
    assert_eq!(
        Artifact::new(ArtifactRole::Scratch, path("D:/")).map(|_| ()),
        Err(InvalidPath)
    );
    let disk = path("D:/vm/disk.qcow2");
    let artifact = Artifact::new(ArtifactRole::GuestDisk, disk.clone()).unwrap();
    assert_eq!(artifact.path_for(ArtifactRole::GuestDisk), Ok(&disk));
    for role in ROLES
        .into_iter()
        .filter(|role| *role != ArtifactRole::GuestDisk)
    {
        assert_eq!(artifact.path_for(role), Err(InvalidPath), "{role:?}");
    }
    let pinned = artifact.with_pin(pin(b"disk"));
    assert_eq!(pinned.path_for(ArtifactRole::GuestDisk), Ok(&disk));
    assert_eq!(pinned.path_for(ArtifactRole::StaticDisk), Err(InvalidPath));
}

#[test]
fn a_pin_accepts_only_the_exact_bytes() {
    let content = b"reviewed qemu build";
    let pinned = pin(content);
    let limit = 1 << 20;
    assert!(pinned.verify(&content[..], limit).unwrap());
    assert!(!pinned.verify(&b"reviewed qemu bui1d"[..], limit).unwrap());
    assert!(!pinned.verify(&content[..content.len() - 1], limit).unwrap());
    assert!(!pinned.verify(&b"reviewed qemu build!"[..], limit).unwrap());
    let padded = [&content[..], &[0u8; 4096][..]].concat();
    assert!(!pinned.verify(&padded[..], limit).unwrap());
    assert!(!pinned.verify(&b""[..], limit).unwrap());
    let mut wrong_size = pinned;
    wrong_size.size += 1;
    assert!(!wrong_size.verify(&content[..], limit).unwrap());
    let mut wrong_hash = pinned;
    wrong_hash.sha256[31] ^= 1;
    assert!(!wrong_hash.verify(&content[..], limit).unwrap());
}

#[test]
fn a_pin_is_bounded_by_the_caller_limit_and_never_empty() {
    let content = [7u8; 64];
    let pinned = pin(&content);
    assert!(pinned.verify(&content[..], 64).unwrap());
    assert!(pinned.verify(&content[..], 65).unwrap());
    assert!(pinned.verify(&content[..], u64::MAX).unwrap());
    assert!(!pinned.verify(&content[..], 63).unwrap());
    assert!(!pinned.verify(&content[..], 0).unwrap());
    // An empty pin is refused even when its digest is the empty digest.
    let empty = pin(b"");
    assert_eq!(empty.size, 0);
    assert!(!empty.verify(&b""[..], u64::MAX).unwrap());
    assert!(!empty.verify(&b""[..], 0).unwrap());
    let max = ArtifactPin {
        size: u64::MAX,
        sha256: [0; 32],
    };
    assert!(!max.verify(&content[..], u64::MAX).unwrap());
}

/// A reader that counts the bytes it hands out and then fails or never ends.
struct Source {
    served: u64,
    fail_after: Option<u64>,
}

impl Read for Source {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.fail_after.is_some_and(|limit| self.served >= limit) {
            return Err(io::Error::other("source failed"));
        }
        buffer.fill(7);
        self.served += buffer.len() as u64;
        Ok(buffer.len())
    }
}

#[test]
fn a_pin_reads_at_most_one_byte_past_its_size_and_surfaces_read_errors() {
    let pinned = pin(&[7u8; 64]);
    let mut endless = Source {
        served: 0,
        fail_after: None,
    };
    assert!(!pinned.verify(&mut endless, 1 << 20).unwrap());
    assert_eq!(endless.served, 65);
    let mut over_limit = Source {
        served: 0,
        fail_after: None,
    };
    assert!(!pinned.verify(&mut over_limit, 63).unwrap());
    assert_eq!(over_limit.served, 0);
    let mut failing = Source {
        served: 0,
        fail_after: Some(0),
    };
    assert_eq!(
        pinned
            .verify(&mut failing, 1 << 20)
            .unwrap_err()
            .to_string(),
        "source failed"
    );
}

/// Serves `content` in uneven pieces, with an interruption before each one.
struct Uneven<'a> {
    content: &'a [u8],
    interrupt: bool,
    largest: usize,
}

impl Read for Uneven<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.interrupt = !self.interrupt;
        if self.interrupt {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.largest = self.largest.max(buffer.len());
        let piece = buffer.len().min(100_003);
        self.content.read(&mut buffer[..piece])
    }
}

#[test]
fn a_pin_larger_than_its_buffer_survives_short_and_interrupted_reads() {
    const BUFFER: usize = 256 * 1024;
    let content: Vec<u8> = (0..=250_u8).cycle().take(3 * BUFFER + 17).collect();
    let pinned = pin(&content);
    let check = |content: &[u8]| {
        let mut source = Uneven {
            content,
            interrupt: false,
            largest: 0,
        };
        let matched = pinned.verify(&mut source, u64::MAX).unwrap();
        assert_eq!(source.largest, BUFFER, "one bounded buffer");
        matched
    };
    assert!(check(&content));
    assert!(!check(&content[..content.len() - 1]));
    let mut longer = content.clone();
    longer.push(0);
    assert!(!check(&longer));
    let mut altered = content.clone();
    altered[2 * BUFFER] ^= 1;
    assert!(!check(&altered));
}
