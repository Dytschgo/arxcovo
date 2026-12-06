use serde_json::Value;

use super::{
    Accelerator, DirectoryEntry, LaunchError, Owner, PrivateEndpoints, TestBoot, VmPolicy,
};
use crate::vm::qemu_img::CLUSTER;

const OWNER: Owner = Owner {
    uid: 1000,
    gid: 1000,
};
const RUNTIME: &str = "/run/arx-test/slot-0";

pub(super) fn boot() -> TestBoot<'static> {
    TestBoot {
        image: "/opt/arx/bin/qemu-system-x86_64",
        code: "/opt/arx/share/OVMF_CODE.fd",
        vars: "/var/lib/arx/slot-0/vars.fd",
        disk: "/var/lib/arx/slot-0/disk.qcow2",
        golden: Some("/var/lib/arx/golden/ubuntu.qcow2"),
        seed: "/var/lib/arx/slot-0/seed.iso",
        runtime_dir: RUNTIME,
        ram_mib: 4096,
        vcpus: 2,
    }
}

fn option<'a>(args: &'a [String], name: &str) -> &'a str {
    let mut values = args.windows(2).filter(|pair| pair[0] == name);
    let first = values.next().unwrap();
    assert!(values.next().is_none(), "repeated option {name}");
    &first[1]
}

#[test]
fn kvm_recipe_uses_only_private_channels_and_an_isolated_network() {
    let boot = boot();
    let endpoints = boot.validate_paths(VmPolicy::default()).unwrap();
    let args = boot.argv(&endpoints, Accelerator::Kvm);
    assert_eq!(option(&args, "-accel"), "kvm");
    assert_eq!(
        option(&args, "-machine"),
        "pc-q35-11.1,pflash0=code,pflash1=vars"
    );
    assert_eq!(
        option(&args, "-qmp"),
        "unix:/run/arx-test/slot-0/qmp.sock,server=on,wait=off"
    );
    assert_eq!(
        option(&args, "-chardev"),
        "socket,id=arxguest,path=/run/arx-test/slot-0/guest.sock,server=on,wait=off"
    );
    assert_eq!(
        option(&args, "-netdev"),
        "user,id=arxnet0,restrict=on,ipv6=off"
    );
    assert_eq!(option(&args, "-serial"), "none");
    assert_eq!(option(&args, "-monitor"), "none");
    assert_eq!(option(&args, "-smp"), "2");
    assert_eq!(option(&args, "-m"), "4096M");
    assert!(args.iter().any(|arg| arg == "-S"));
    assert!(args.iter().any(|arg| {
        arg == "virtserialport,bus=arxserial.0,chardev=arxguest,id=arxguestport,name=org.arxcovo.agent.0"
    }));
    assert!(args.iter().any(|arg| arg == "ide-cd,drive=seed,bus=ide.0"));
    for prohibited in ["tcg", "hostfwd", "guestfwd", "tcp:", "-incoming"] {
        assert!(
            args.iter().all(|arg| !arg.contains(prohibited)),
            "{prohibited}"
        );
    }

    let fixture = boot.argv(&endpoints, Accelerator::FixtureTcg);
    assert_eq!(option(&fixture, "-accel"), "tcg");
    assert_eq!(fixture.iter().zip(&args).filter(|(a, b)| a != b).count(), 1);
}

#[test]
fn kvm_recipe_opens_only_the_explicit_block_graph() {
    let mut boot = boot();
    let endpoints = boot.validate_paths(VmPolicy::default()).unwrap();
    for golden in [boot.golden, None] {
        boot.golden = golden;
        let args = boot.argv(&endpoints, Accelerator::Kvm);
        let nodes: Vec<Value> = args
            .windows(2)
            .filter(|pair| pair[0] == "-blockdev")
            .map(|pair| serde_json::from_str(&pair[1]).unwrap())
            .collect();

        let mut expected = vec![
            ("code", boot.code, true, "raw"),
            ("vars", boot.vars, false, "raw"),
        ];
        if let Some(path) = golden {
            expected.push(("golden", path, true, "qcow2"));
        }
        expected.extend([
            ("guestdisk", boot.disk, false, "qcow2"),
            ("seed", boot.seed, true, "raw"),
        ]);
        assert_eq!(nodes.len(), expected.len());
        for (node, (name, path, read_only, driver)) in nodes.iter().zip(expected) {
            assert_eq!(node["node-name"], name);
            assert_eq!(node["driver"], driver);
            assert_eq!(node["file"]["filename"], path);
            assert_eq!(node["file"]["driver"], "file");
            assert_eq!(node["read-only"], read_only);
            assert_eq!(node["file"]["read-only"], read_only);
            if name == "guestdisk" && golden.is_some() {
                assert_eq!(node["backing"], "golden");
            } else if driver == "qcow2" {
                assert_eq!(node.get("backing"), Some(&Value::Null));
            }
        }
    }
}

#[test]
fn rejects_noncanonical_paths_and_option_injection() {
    for path in [
        "run/slot",
        "/",
        "//run/slot",
        "/run/slot/",
        "/run//slot",
        "/run/a/../slot",
        "/run/./slot",
        "/run/slot,server=off",
        "/run/slot\0suffix",
        "/run/slot\nsuffix",
        "/run/slot\u{0085}suffix",
        "/run/slot:other",
        "/run/slot\\other",
    ] {
        assert_eq!(
            PrivateEndpoints::new(path).err(),
            Some(LaunchError::Path),
            "{path:?}"
        );
        let mut boot = boot();
        boot.seed = path;
        assert_eq!(
            boot.validate_paths(VmPolicy::default()).err(),
            Some(LaunchError::Path)
        );
    }
    let mut boot = boot();
    boot.vars = boot.code;
    assert_eq!(
        boot.validate_paths(VmPolicy::default()).err(),
        Some(LaunchError::Path)
    );
}

#[test]
fn socket_limit_counts_bytes_and_the_longest_basename() {
    let root = format!("/{}a", "é".repeat(47));
    let endpoints = PrivateEndpoints::new(&root).unwrap();
    assert_eq!(endpoints.guest.len(), 107);
    assert_eq!(endpoints.qmp.len(), 105);
    let one_too_long = format!("{root}a");
    assert_eq!(
        PrivateEndpoints::new(&one_too_long).err(),
        Some(LaunchError::SocketLength)
    );
}

fn directory(uid: u32, mode: u32) -> DirectoryEntry {
    DirectoryEntry {
        directory: true,
        uid,
        mode,
    }
}

#[test]
fn runtime_directory_requires_a_private_owner_and_trusted_ancestry() {
    let endpoints = PrivateEndpoints::new(RUNTIME).unwrap();
    let check = |path_to_change, replacement: &dyn Fn() -> Option<DirectoryEntry>| {
        endpoints.check(OWNER, &|path| {
            Ok(if path == path_to_change {
                replacement()
            } else if path == RUNTIME {
                Some(directory(OWNER.uid, 0o700))
            } else if ["/", "/run", "/run/arx-test"].contains(&path) {
                Some(directory(0, 0o755))
            } else {
                None
            })
        })
    };
    assert_eq!(check("", &|| None), Ok(()));
    for path in ["/run/arx-test", RUNTIME] {
        // symlink_metadata reports a link as a non-directory, even when its
        // target is a directory owned by the expected uid.
        let link = || {
            Some(DirectoryEntry {
                directory: false,
                uid: OWNER.uid,
                mode: 0o700,
            })
        };
        assert!(check(path, &link).is_err());
    }
    assert_eq!(
        check("/run/arx-test", &|| Some(directory(0, 0o1777))),
        Err(LaunchError::Path)
    );
    assert_eq!(
        check("/run/arx-test", &|| Some(directory(1500, 0o755))),
        Err(LaunchError::Path)
    );
    for (uid, mode) in [(1500, 0o700), (OWNER.uid, 0o750), (OWNER.uid, 0o2700)] {
        assert_eq!(
            check(RUNTIME, &|| Some(directory(uid, mode))),
            Err(LaunchError::RuntimeDirectory)
        );
    }
    for path in [&endpoints.qmp, &endpoints.guest] {
        assert_eq!(
            check(path.as_str(), &|| Some(directory(OWNER.uid, 0o700))),
            Err(LaunchError::SocketInUse)
        );
    }
}

#[test]
fn refuses_out_of_policy_ram_and_cpu_including_zero() {
    let policy = VmPolicy {
        max_guest_ram: 1024 * 1024 * 1024,
        max_vcpus: 2,
        ..VmPolicy::default()
    };
    for (ram_mib, vcpus) in [(0, 1), (255, 1), (1025, 1), (1024, 0), (1024, 3)] {
        let boot = TestBoot {
            ram_mib,
            vcpus,
            ..boot()
        };
        assert_eq!(
            boot.validate_paths(policy).err(),
            Some(LaunchError::Resources)
        );
    }
    for (ram_mib, vcpus) in [(256, 1), (1024, 2)] {
        let boot = TestBoot {
            ram_mib,
            vcpus,
            ..boot()
        };
        assert!(boot.validate_paths(policy).is_ok());
    }
}

pub(super) fn header(size: u64, backing: Option<&str>) -> Vec<u8> {
    let mut bytes = vec![0; CLUSTER];
    bytes[..4].copy_from_slice(b"QFI\xfb");
    bytes[4..8].copy_from_slice(&3_u32.to_be_bytes());
    bytes[20..24].copy_from_slice(&16_u32.to_be_bytes());
    bytes[24..32].copy_from_slice(&size.to_be_bytes());
    bytes[96..100].copy_from_slice(&4_u32.to_be_bytes());
    bytes[100..104].copy_from_slice(&104_u32.to_be_bytes());
    if let Some(backing) = backing {
        bytes[8..16].copy_from_slice(&128_u64.to_be_bytes());
        bytes[16..20].copy_from_slice(&u32::try_from(backing.len()).unwrap().to_be_bytes());
        bytes[104..108].copy_from_slice(&0xe279_2aca_u32.to_be_bytes());
        bytes[108..112].copy_from_slice(&5_u32.to_be_bytes());
        bytes[112..117].copy_from_slice(b"qcow2");
        bytes[128..128 + backing.len()].copy_from_slice(backing.as_bytes());
    }
    bytes
}

#[test]
fn checks_embedded_backing_and_refuses_external_data_and_unbounded_disks() {
    let boot = boot();
    let policy = VmPolicy::default();
    let size = policy.disk_cap;
    let golden = header(size, None);
    let linked = header(size, boot.golden);
    assert_eq!(boot.check_disks(&linked, Some(&golden), policy), Ok(size));
    for bad_disk in [
        header(size, Some("/var/lib/arx/elsewhere.qcow2")),
        header(size + 1, boot.golden),
        header(size, None),
        {
            let mut external_data = linked.clone();
            external_data[79] = 4;
            external_data
        },
    ] {
        assert_eq!(
            boot.check_disks(&bad_disk, Some(&golden), policy),
            Err(LaunchError::DiskHeader)
        );
    }
    assert_eq!(
        boot.check_disks(&linked, None, policy),
        Err(LaunchError::DiskHeader)
    );
    assert_eq!(
        boot.check_disks(&linked, Some(&header(size - 1, None)), policy),
        Err(LaunchError::DiskHeader)
    );
    assert_eq!(
        TestBoot {
            golden: None,
            ..boot
        }
        .check_disks(&golden, None, policy),
        Ok(size)
    );
}
