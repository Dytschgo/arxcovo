#![forbid(unsafe_code)]

use super::*;
use crate::vm::linux_storage::clone::writer::ClaimAllocation;
use std::os::unix::{fs::PermissionsExt, process::CommandExt};

#[test]
fn outer_role_accepts_only_the_pinned_nonreadable_directory() {
    let temp = crate::service::application::tests::private_temp();
    let flags = OFlags::DIRECTORY | OFlags::CLOEXEC;
    let open = |path, mode| fs::open(path, flags | mode, fs::Mode::empty()).unwrap();
    let read = open(temp.path(), OFlags::RDONLY);
    let pinned = directory_identity(read.as_fd()).unwrap();
    let path = open(temp.path(), OFlags::PATH);
    assert!(path_only_outer(&path, pinned).unwrap());
    assert!(!path_only_outer(&read, pinned).unwrap());
    let reopened = reopen_outer(&path, pinned).unwrap();
    assert_eq!(directory_identity(reopened.as_fd()).unwrap(), pinned);
    assert!(!fs::fcntl_getfl(&reopened).unwrap().contains(OFlags::PATH));
    assert_eq!(
        rustix::io::read(&path, &mut [0; 1]),
        Err(rustix::io::Errno::BADF)
    );
    let other = crate::service::application::tests::private_temp();
    let other = open(other.path(), OFlags::PATH);
    assert!(!path_only_outer(&other, pinned).unwrap());
    assert!(reopen_outer(&other, pinned).is_err());
    let backing = File::open("/dev/null").unwrap().into();
    assert!(!path_only_outer(&backing, pinned).unwrap());
}

#[test]
fn enrolled_outer_requires_root_primary_group_and_exact_mode() {
    let temp = tempfile::tempdir().unwrap();
    let directory = File::open(temp.path()).unwrap();
    let check = |uid, gid, mode| {
        let mut stat = fs::fstat(&directory).unwrap();
        (stat.st_uid, stat.st_gid, stat.st_mode) = (uid, gid, mode);
        outer_access(directory.as_fd(), &stat, 101)
    };
    assert!(check(0, 101, 0o040_750));
    assert!(!check(0, 102, 0o040_750));
    assert!(!check(0, 101, 0o040_711));
    assert!(!check(0, 101, 0o040_755));
    assert!(!check(100, 101, 0o040_750));
}

#[test]
fn outer_rejects_named_access_and_inherited_acls_at_mode_0750() {
    // Linux POSIX ACL xattr v2. The r-x mask preserves mode 0750.
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, perms, id) in [
        (1u16, 7u16, u32::MAX),
        (2, 5, 4242),
        (4, 5, u32::MAX),
        (16, 5, u32::MAX),
        (32, 0, u32::MAX),
    ] {
        acl.extend(tag.to_le_bytes());
        acl.extend(perms.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }

    for name in [c"system.posix_acl_access", c"system.posix_acl_default"] {
        let temp = tempfile::tempdir().unwrap();
        let directory = File::open(temp.path()).unwrap();
        let root_owned = rustix::process::geteuid().is_root();
        if root_owned {
            std::os::unix::fs::chown(temp.path(), None, Some(101)).unwrap();
        }
        directory
            .set_permissions(std::fs::Permissions::from_mode(0o750))
            .unwrap();
        let check = || {
            let mut stat = fs::fstat(&directory).unwrap();
            assert_eq!(stat.st_mode & 0o7777, 0o750);
            // Unprivileged runners still exercise the real mode and ACL xattrs.
            if !root_owned {
                (stat.st_uid, stat.st_gid) = (0, 101);
            }
            outer_access(directory.as_fd(), &stat, 101)
        };
        assert!(check());
        fs::fsetxattr(&directory, name, &acl, fs::XattrFlags::empty()).unwrap();
        assert!(!check());
    }
}

const DAC_FIXTURE: &str = "ARX_WRITER_OUTER_DAC_FIXTURE";

#[test]
fn outer_reopen_obeys_installing_owner_dac() {
    if let Some(root) = std::env::var_os(DAC_FIXTURE) {
        assert!(!rustix::process::geteuid().is_root());
        check_outer_layout(std::path::Path::new(&root), true);
        return;
    }
    let temp = crate::service::application::tests::private_temp();
    let root = temp.path();
    let is_root = rustix::process::geteuid().is_root();
    std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755)).unwrap();
    for (leaf, mode) in [
        ("readable", 0o750),
        ("wrong-group", if is_root { 0o750 } else { 0o000 }),
        ("search-only", if is_root { 0o711 } else { 0o111 }),
    ] {
        let path = root.join(leaf);
        std::fs::create_dir(&path).unwrap();
        if is_root && leaf == "readable" {
            std::os::unix::fs::chown(&path, None, Some(65_534)).unwrap();
        }
        if is_root && leaf == "wrong-group" {
            std::os::unix::fs::chown(&path, None, Some(65_533)).unwrap();
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    if is_root {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                concat!(module_path!(), "::outer_reopen_obeys_installing_owner_dac")
                    .trim_start_matches("arxd::"),
            ])
            .env(DAC_FIXTURE, root)
            .gid(65_534)
            .uid(65_534)
            .output()
            .unwrap();
        assert!(
            child.status.success() && String::from_utf8_lossy(&child.stdout).contains("1 passed"),
            "{child:?}"
        );
    } else {
        check_outer_layout(root, false);
    }
}

fn check_outer_layout(root: &std::path::Path, root_owned: bool) {
    for (leaf, readable) in [
        ("readable", true),
        ("search-only", false),
        ("wrong-group", false),
    ] {
        let path = fs::open(
            root.join(leaf),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            fs::Mode::empty(),
        )
        .unwrap();
        let pin = directory_identity(path.as_fd()).unwrap();
        assert!(path_only_outer(&path, pin).unwrap());
        let result = if root_owned {
            reopen_enrolled_outer(&path, pin, rustix::process::getgid().as_raw())
        } else {
            reopen_outer(&path, pin)
        };
        if readable {
            assert_eq!(directory_identity(result.unwrap().as_fd()).unwrap(), pin);
        } else {
            assert_eq!(
                result.unwrap_err().downcast_ref::<rustix::io::Errno>(),
                Some(&rustix::io::Errno::ACCESS)
            );
        }
    }
}

#[test]
fn vm_bundle_serializes_one_scope_and_refuses_a_probe_manifest() {
    let vm = [3; 16];
    let profile = ProfilePins {
        binding: [1; 32],
        journal: [2; 32],
        issuer: [4; 16],
        invocation: [5; 16],
        boot: [6; 16],
        workspace: (1, (7, 1), 20),
        outer: (2, (7, 2), 21),
        outer_fsid: [7; 16],
        metadata_profile: 1,
        ext4_uuid: [8; 16],
        workspace_incarnation: [9; 16],
        owner: (1000, 1000),
        scope: (vm, 2001, [10; 16], 1, 4096),
        limits: (8, 65_536),
        obligated_bytes: 0,
        metadata_floor: 4096,
    };
    let local = ScopedProfile {
        version: 1,
        ticket: Ticket {
            supervisor: profile.invocation,
            helper: [11; 16],
            scope: vm,
            activation: Activation {
                epoch: 2,
                lease: [12; 16],
                generation: 1,
                previous_boot: None,
                cleanup: None,
            },
        },
        profile,
        allocation: None,
        facts: GrantFacts {
            unlinked_bytes: 0,
            reserved_bytes: 0,
            live_inodes: 1,
            peak: ClaimAllocation {
                live_objects: 4,
                charged_bytes: 4096,
            },
            legacy_mounts: [1, 2],
            backing: [13; 16],
        },
        volume_socket: (1, 2),
        quota_socket: (1, 3),
        metadata_margin_bytes: 256 << 20,
        quota_key_sha256: [14; 32],
    };
    let mut manifest = serde_json::to_value(local).unwrap();
    assert_eq!(
        serde_json::from_value::<ScopedProfile>(manifest.clone())
            .unwrap()
            .profile
            .scope
            .0,
        vm
    );
    assert!(manifest.get("stage").is_none() && manifest.get("designated_probe").is_none());
    manifest["designated_probe"] = serde_json::json!(([31; 16], 2002, [32; 16]));
    assert!(serde_json::from_value::<ScopedProfile>(manifest).is_err());
}

#[test]
fn a_reconciliation_missing_any_part_of_its_proof_refuses() {
    type Change = fn(&mut Reconciled);
    let parts: [(&str, Change); 6] = [
        ("complete", |_| {}),
        ("supervisor", |proof| proof.supervisor = [9; 16]),
        ("challenge", |proof| proof.challenge = [9; 16]),
        ("leases", |proof| proof.previous_leases_revoked = false),
        ("observers", |proof| proof.observers_drained = false),
        ("references", |proof| proof.references_closed = false),
    ];
    for (part, change) in parts {
        let flags = net::SocketFlags::CLOEXEC;
        let (near, far) =
            net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None).unwrap();
        let live = [&near, &far].map(|socket| {
            sockopt::set_socket_passcred(socket, true).unwrap();
            LivePeer::pin(sockopt::socket_peercred(socket).unwrap()).unwrap()
        });
        let [peer, manager] = live;
        // `from_activation` accepts only a root peer, which the runner's own socket is not.
        let port = ResourcePort {
            socket: near.as_fd(),
            peer,
        };
        let by = Instant::now() + std::time::Duration::from_secs(5);
        let swept = std::thread::scope(|scope| {
            let provisioner = scope.spawn(|| {
                let (command, []): (ResourceCommand, _) =
                    manager::receive(&far, &manager, by).unwrap();
                let ResourceCommand::Reconcile {
                    supervisor,
                    challenge,
                } = command
                else {
                    panic!("one reconciliation")
                };
                let mut proof = Reconciled {
                    supervisor,
                    challenge,
                    previous_leases_revoked: true,
                    observers_drained: true,
                    references_closed: true,
                };
                change(&mut proof);
                manager::send_record(&far, &proof, &[], by).unwrap();
            });
            let swept = port.reconcile([5; 16], by);
            provisioner.join().unwrap();
            swept
        });
        assert_eq!(swept.is_ok(), part == "complete", "{part}: {swept:?}");
    }
}
