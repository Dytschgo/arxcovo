//! Required v2 pins (carried into v3), with a coherent fixture and refusal cases.
#![forbid(unsafe_code)]

use super::{
    super::{
        AssetPin, Assets, Cutoffs, Golden, HostPins, HostPolicy, Identities, Role, Stage, Storage,
        Workload,
    },
    ARXD, B1, closure_hex, fresh, hx, read, set, stage,
};
use crate::service::launch::ActorLeaf;
use crate::service::{
    linux_test_vm_enrollment::tests::{GID, UID},
    native::linux_test_selection::{Error, tests::ConfigFixture},
};
use serde_json::{Value, json};

pub(super) fn custody() -> Value {
    let dir = |path, mount, device_major, device_minor, inode| {
        json!({"path": path, "directory": {"mount": mount, "device_major": device_major,
            "device_minor": device_minor, "inode": inode}})
    };
    let backing = |leaf, inode, tag| {
        json!({"leaf": leaf, "inode": inode, "generation": hx(tag, 4),
            "incarnation": hx(tag, 16)})
    };
    json!({
        "authority_revision": hx(0x81, 16),
        "hard_bound": {"revision": hx(0x82, 16), "filesystem": "ext4", "bytes": 96_u64 << 30},
        "filesystem_scope": {"filesystem_bytes": 90_u64 << 30, "workspace_inode_floor": 24},
        "outer": {"tree": 256, "uuid": hx(0x83, 16), "incarnation": hx(0x84, 16),
            "mount_root": "/", "mountpoint": "/srv/outer", "mount_flags": "rw,nodev",
            "super_flags": "rw", "pending_metadata": 4096},
        "golden_dir": dir("/srv/golden", 42, 7, 4, 2),
        "backing": {"workspace": backing("workspace.ext4", 1000, 0x85),
            "golden": backing("golden.ext4", 1001, 0x86)},
        "loop_device": {"path": "/dev/loop3", "rdev_major": 7, "rdev_minor": 3},
        "state_dir": dir("/var/lib/arxcovo", 38, 8, 1, 123),
        "quota_view": dir("/srv/quota-view", 43, 7, 3, 4242),
        "designated_probe": {"scope": {"id": hx(0x87, 16), "gid": GID + 101,
            "anchor": hx(0x88, 16), "baseline_objects": 1, "baseline_bytes": 4096},
            "claim_bytes": 2_u64 << 20, "charge_bytes": 1_u64 << 20, "over_budget_bytes": 1_u64 << 30},
        "metadata_margin_bytes": 64_u64 << 20,
        "trim": {"mount_unit": "srv-test.mount", "unit_sha256": hx(0x89, 32)},
    })
}

pub(super) fn publisher() -> Value {
    json!({"binary":hx(1,32),"service":hx(2,32),"socket":hx(3,32),"kernel":hx(4,32),
            "initramfs":hx(5,32),"resolver":hx(6,32),"agents":["owner-agent.service"],
            "cpus":"0-1","tasks":64,"inodes":10,"external_overhead":134217728,"management":"192.168.20.2","lan":"192.168.30.2","lan6":"fd00::2"})
}

pub(super) fn guest() -> Value {
    json!({
        "publisher": publisher(),
        "asset_anchor": {"path": "/usr/lib/arxcovo/test-assets",
            "directory": {"mount": 30, "device_major": 8, "device_minor": 1, "inode": 125}},
        "leaves": {"qemu": "qemu-system-x86_64", "seabios": "bios.bin",
            "ovmf_code": "OVMF_CODE.fd", "bootstrap": "arxd"},
        "launcher_argv": ["--linux-test-bootstrap"],
        "network_namespace": {"path": "/run/netns/arxcovo", "inode": 123,
            "device_major": 0, "device_minor": 4},
    })
}

/// The staged paused-qualifier budget: `-m 256M` plus the fixed 256 MiB overhead, no swap,
/// 64 tasks (ADR 0100 X05 addendum).
pub(super) fn qualifier() -> Value {
    json!({"charge_bytes": 512_u64 << 20,
        "limits": {"pids": 64, "memory": 512_u64 << 20, "swap": 0}})
}

#[test]
fn stage_v2_refuses_each_old_record_and_the_complete_v1_set() {
    let pair = ConfigFixture::new();
    for old in ["host", "release", "preparation", "all"] {
        stage(
            &pair,
            &set(None, |name, record| {
                if old == name || old == "all" {
                    record["version"] = 1.into();
                }
                if old == "all" && name == "host" {
                    record.as_object_mut().unwrap().remove("guest");
                    record.as_object_mut().unwrap().remove("custody");
                    let golden = record["golden"].as_object_mut().unwrap();
                    golden.remove("disk_length");
                    golden.remove("vars_length");
                }
            }),
        );
        assert_eq!(read(&pair, &fresh).err(), Some(Error::Config), "{old}");
    }
}

#[test]
fn stage_v2_refuses_missing_invalid_and_unknown_pins() {
    let pair = ConfigFixture::new();
    for (parent, key, value) in [
        ("", "custody", None),
        ("", "guest", None),
        ("", "qualifier", None),
        ("/qualifier", "limits", None),
        ("/qualifier", "extra", Some(json!(1))),
        ("/qualifier/limits", "extra", Some(json!(1))),
        ("/qualifier/limits", "pids", Some(json!(0))),
        ("/qualifier/limits", "memory", Some(json!(0))),
        ("/qualifier/limits", "swap", Some(json!(4096))),
        (
            "/qualifier",
            "charge_bytes",
            Some(json!((512_u64 << 20) - 1)),
        ),
        (
            "/qualifier",
            "charge_bytes",
            Some(json!((512_u64 << 20) + 1)),
        ),
        ("/qualifier", "charge_bytes", Some(json!(1_u64 << 63))),
        ("/qualifier/limits", "memory", Some(json!(1_u64 << 63))),
        ("/golden", "disk_length", None),
        ("/golden", "vars_length", Some(json!(0))),
        ("/golden", "disk_length", Some(json!((96_u64 << 30) + 1))),
        ("/golden", "vars_length", Some(json!((96_u64 << 30) + 1))),
        ("/custody", "quota_view", None),
        ("/custody", "helper_pid", Some(json!(1234))),
        (
            "/custody",
            "helper_endpoint",
            Some(json!("/run/arxcovo/writer.sock")),
        ),
        ("/custody", "authority_revision", Some(json!(hx(0, 16)))),
        ("/custody/hard_bound", "filesystem", Some(json!("xfs"))),
        (
            "/custody/filesystem_scope",
            "workspace_inode_floor",
            Some(json!(0)),
        ),
        (
            "/custody/outer",
            "mount_flags",
            Some(json!("x".repeat(257))),
        ),
        (
            "/custody/backing/workspace",
            "leaf",
            Some(json!("../image")),
        ),
        ("/custody/backing/golden", "generation", Some(json!("00"))),
        ("/custody/loop_device", "path", Some(json!("/dev/loop03"))),
        ("/custody/loop_device", "rdev_minor", Some(json!(4))),
        ("/custody/state_dir", "path", Some(json!("relative"))),
        ("/custody/quota_view/directory", "mount", Some(json!(41))),
        (
            "/custody/designated_probe/scope",
            "gid",
            Some(json!(GID + 100)),
        ),
        (
            "/custody/designated_probe",
            "charge_bytes",
            Some(json!(4095)),
        ),
        (
            "/custody/designated_probe",
            "over_budget_bytes",
            Some(json!(4096)),
        ),
        (
            "/custody",
            "metadata_margin_bytes",
            Some(json!((64_u64 << 20) - 1)),
        ),
        (
            "/custody/trim",
            "mount_unit",
            Some(json!("../../trim.mount")),
        ),
        ("/guest", "asset_anchor", None),
        ("/guest", "leaves", None),
        ("/guest/leaves", "qemu", None),
        ("/guest/leaves", "seabios", None),
        ("/guest/leaves", "ovmf_code", None),
        ("/guest/leaves", "bootstrap", None),
        ("/guest/leaves", "qemu", Some(json!("bin/qemu"))),
        ("/guest", "launcher_argv", Some(json!(vec!["x"; 17]))),
        ("/guest", "launcher_argv", Some(json!(["bad\0argument"]))),
        (
            "/guest/network_namespace",
            "path",
            Some(json!("/run/netns/sub/net")),
        ),
        ("/guest/network_namespace", "extra", Some(json!(true))),
    ] {
        stage(
            &pair,
            &set(None, |name, record| {
                if name == "host" {
                    let object = record.pointer_mut(parent).unwrap().as_object_mut().unwrap();
                    if let Some(value) = value.clone() {
                        object.insert(key.to_owned(), value);
                    } else {
                        object.remove(key).unwrap();
                    }
                }
            }),
        );
        assert_eq!(
            read(&pair, &fresh).err(),
            Some(Error::Config),
            "{parent}/{key}"
        );
    }
}

#[test]
#[cfg(all(
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
fn stage_v2_transfers_the_custody_and_golden_pins() {
    use super::super::super::PrivateStage;

    let pair = ConfigFixture::new();
    stage(&pair, &set(None, |_, _| {}));
    let stage = PrivateStage(read(&pair, &fresh).unwrap().unwrap());
    let pins = stage.custody_pins();
    assert_eq!(pins.authority_revision, [0x81; 16]);
    assert_eq!(pins.backing[0].generation, [0x85; 4]);
    assert_eq!(pins.quota_view.identity, (43, (7, 3), 4242));
    assert_eq!(pins.designated_probe.scope.1, GID + 101);
    assert_eq!(pins.trim.unit_sha256, [0x89; 32]);
    let [disk, vars] = pins.golden_media;
    assert_eq!((disk.size, disk.sha256), (8192, [0xb4; 32]));
    assert_eq!((vars.size, vars.sha256), (4096, [0xb5; 32]));
}

#[test]
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
fn stage_transfers_the_qualifier_pins_and_its_budget_matches_the_reviewed_argv() {
    use super::super::super::PrivateStage;
    use crate::vm::linux_storage::native::installed::{QualifierBudget, derived_budget};

    let pair = ConfigFixture::new();
    stage(&pair, &set(None, |_, _| {}));
    let stage = PrivateStage(read(&pair, &fresh).unwrap().unwrap());
    let pins = stage.qualifier_pins();
    assert_eq!(
        pins.asset_root.path,
        std::path::Path::new("/usr/lib/arxcovo/test-assets")
    );
    assert_eq!(pins.asset_root.identity, (30, (8, 1), 125));
    let (qemu, seabios) = (&pins.qemu, &pins.seabios);
    assert_eq!(
        (qemu.0.as_str(), qemu.1.size, qemu.1.sha256, qemu.2),
        ("qemu-system-x86_64", 4096, [0xa1; 32], [0xa2; 32])
    );
    assert_eq!(
        (
            seabios.0.as_str(),
            seabios.1.size,
            seabios.1.sha256,
            seabios.2
        ),
        ("bios.bin", 4096, [0xa3; 32], [0xa4; 32])
    );
    assert_eq!(pins.enrollment_generation, 7);
    let staged = QualifierBudget {
        charge_bytes: 512 << 20,
        pids: 64,
        memory: 512 << 20,
        swap: 0,
    };
    assert_eq!(pins.budget, staged);
    assert_eq!(
        derived_budget(),
        Some(staged),
        "the fixture is the reviewed budget"
    );
}

/// Every pinned golden field, including the sealed disk and VARS digests.
fn assert_golden(golden: &Golden) {
    let Golden {
        recipe,
        template,
        generation,
        media_generation,
        disk_sha256,
        vars_sha256,
        ..
    } = golden;
    assert_eq!(
        (recipe.0, template.0, generation.0, *media_generation),
        ([0xb1; 32], [0xb2; 16], [0xb3; 16], 3)
    );
    assert_eq!((disk_sha256.0, vars_sha256.0), ([0xb4; 32], [0xb5; 32]));
}

/// Every pinned host, release and preparation field is carried into the stage.
pub(super) fn assert_pins(got: &Stage) {
    let HostPins {
        identities:
            Identities {
                owner_uid,
                owner_gid,
                service_unit,
                actor_leaf,
                roles,
            },
        assets:
            Assets {
                qemu,
                seabios,
                ovmf_code,
                bootstrap,
                b1_attestor,
                qualifier_closure,
                guest_closure,
                launch_closure,
                p0_manager,
                writer_manager,
                publisher,
            },
        golden,
        storage:
            Storage {
                quota_bytes,
                quota_objects,
                probe_bytes,
                probe_objects,
            },
        workload,
        policy:
            HostPolicy {
                workload: workload_policy,
                network,
                hierarchy,
            },
        ..
    } = &got.host_pins;
    let Workload {
        vcpus,
        guest_ram_mib,
        overhead_ram_mib,
        image_bytes,
        metadata_bytes,
        staging_bytes,
    } = *workload;
    assert_eq!((vcpus, guest_ram_mib, overhead_ram_mib), (2, 2048, 256));
    assert_eq!(
        (image_bytes, metadata_bytes, staging_bytes),
        (1 << 28, 1 << 20, 0)
    );
    assert_eq!((*owner_uid, *owner_gid), (UID, GID));
    assert_eq!(*actor_leaf, ActorLeaf::FIXED);
    assert_eq!(service_unit, "arxd.service");
    assert_eq!(roles.len(), 5);
    assert!(roles.contains(&Role::Watchdog));
    for (pin, byte) in [
        (qemu, 0xa1),
        (seabios, 0xa3),
        (ovmf_code, 0xa5),
        (bootstrap, 0xa7),
        (b1_attestor, B1),
    ] {
        let AssetPin {
            length,
            sha256,
            verity_sha256,
        } = pin;
        assert_eq!(
            (*length, sha256.0, verity_sha256.0),
            (4096, [byte; 32], [byte + 1; 32])
        );
    }
    assert_eq!(
        (qualifier_closure.0, guest_closure.0),
        ([0xa9; 32], [0xaa; 32])
    );
    assert!(publisher.valid());
    assert_eq!(p0_manager.values(), ([ARXD; 32], 0x80005));
    assert_eq!(writer_manager.values(), ([ARXD; 32], 0x80004));
    assert_eq!(hex::encode(launch_closure.0), closure_hex(B1, ARXD));
    assert_golden(golden);
    assert_eq!(
        (*quota_bytes, *quota_objects, *probe_bytes, *probe_objects),
        (1 << 30, 4096, 1 << 20, 8)
    );
    assert_eq!(
        (workload_policy.0, network.0, hierarchy.0),
        ([0xc1; 32], [0xc2; 32], [0xc3; 32])
    );
    let Cutoffs {
        qualify,
        activate,
        revoke,
    } = got.cutoffs;
    assert_eq!((qualify, activate, revoke), (60_000, 15_000, 15_000));
    assert_eq!(got.expected_elf, [ARXD; 32]);
}
