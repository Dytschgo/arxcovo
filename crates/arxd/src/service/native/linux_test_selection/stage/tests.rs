//! Private stage set: one coherent generation, strict schemas, the inactive public preimage,
//! one-use preparation and fail-closed leaves. Startup never reads it.
#![forbid(unsafe_code)]

use std::{
    fs::{self, File},
    os::{
        fd::AsFd,
        unix::fs::{PermissionsExt, symlink},
    },
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    super::{
        INVENTORY, NativeResolver,
        tests::{ConfigFixture, fixture_protection, write},
        verify_child,
    },
    AssetPin, Assets, Cutoffs, Error, Expected, Golden, HostPins, HostPolicy, Identities, NAMES,
    Preimage, Role, Stage, Storage, Workload, parse_stage, read_set, read_stage,
};
use crate::{
    service::{
        config::tests::FakeResolver,
        linux_test_vm_enrollment::tests::{GID, PRINCIPAL, UID, enabled},
    },
    unix_ffi::{effective_uid, flock},
};

const INVOCATION: [u8; 16] = [0x1a; 16];
const BOOT: [u8; 16] = [0x1b; 16];
const NONCE: [u8; 32] = [0x1c; 32];

fn hx(byte: u8, len: usize) -> String {
    hex::encode(vec![byte; len])
}

fn asset(byte: u8) -> Value {
    json!({"length": 4096, "sha256": hx(byte, 32), "verity_sha256": hx(byte + 1, 32)})
}

fn pin(bytes: &[u8]) -> Value {
    json!({"length": bytes.len(), "sha256": hex::encode(Sha256::digest(bytes))})
}

/// A coherent stage set against `public`; `edit` adjusts each record before it is pinned.
pub(super) fn set(public: Option<&[u8]>, edit: impl Fn(&str, &mut Value)) -> [Vec<u8>; 5] {
    let candidate = serde_json::to_vec(&enabled()).unwrap();
    let distribution = serde_json::to_vec(&json!({
        "distribution": "qemu-11.1.4-1-arch-linux-x86_64",
        "package": "qemu-system-x86",
        "package_release": "11.1.4-1",
        "machine": "pc-q35-11.1",
        "accelerator": "kvm",
        "assets": "covered by the digest",
    }))
    .unwrap();
    let preimage = public.map_or(json!("absent"), |b| json!({"disabled": pin(b)}));
    let finish = |name: &str, mut value: Value| {
        edit(name, &mut value);
        serde_json::to_vec(&value).unwrap()
    };
    let host = finish(
        "host",
        json!({"version": 1, "deployment": hx(0xd0, 16), "host": hx(0xd1, 16),
            "enrollment_generation": 7, "distribution": pin(&distribution),
            "identities": {"owner_uid": UID, "owner_gid": GID,
                "actor_unit": "arxcovo-linux-test-actor.service", "service_unit": "arxd.service",
                "roles": ["qualifier", "guest", "storage", "observer", "watchdog"]},
            "assets": {"qemu": asset(0xa1), "seabios": asset(0xa3), "ovmf_code": asset(0xa5),
                "bootstrap": asset(0xa7), "qualifier_closure": hx(0xa9, 32),
                "guest_closure": hx(0xaa, 32)},
            "golden": {"recipe": hx(0xb1, 32), "template": hx(0xb2, 16),
                "generation": hx(0xb3, 16), "media_generation": 3,
                "disk_sha256": hx(0xb4, 32), "vars_sha256": hx(0xb5, 32)},
            "storage": {"quota_bytes": 1_u64 << 30, "quota_objects": 4096,
                "probe_bytes": 1_u64 << 20, "probe_objects": 8},
            "storage_profile": super::profile::tests::profile_json(),
            "workload": {"vcpus": 2, "guest_ram_mib": 2048, "overhead_ram_mib": 256,
                "image_bytes": 1_u64 << 28, "metadata_bytes": 1_u64 << 20, "staging_bytes": 0},
            "policy": {"workload": hx(0xc1, 32), "network": hx(0xc2, 32),
                "hierarchy": hx(0xc3, 32)}}),
    );
    let release = finish(
        "release",
        json!({"version": 1, "transaction": hx(0xe0, 16), "deployment": hx(0xd0, 16),
            "candidate": pin(&candidate), "host": pin(&host), "expected_elf": hx(0xe4, 32),
            "source_revision": hx(0xe1, 32), "policy_fingerprint": hx(0xe2, 32),
            "recovery_key": hx(0xe3, 32), "clock_domain": "clock_monotonic",
            "cutoffs": {"qualify_ms": 60_000, "activate_ms": 15_000, "revoke_ms": 15_000},
            "public_preimage": preimage}),
    );
    let preparation = finish(
        "preparation",
        json!({"version": 1, "purpose": "prepare", "transaction": hx(0xe0, 16),
            "deployment": hx(0xd0, 16), "release": pin(&release),
            "candidate_sha256": hex::encode(Sha256::digest(&candidate)),
            "nonce": hex::encode(NONCE), "invocation": hex::encode(INVOCATION),
            "boot": hex::encode(BOOT), "public_preimage": preimage,
            "enrolled_peer": {"uid": UID, "gid": GID, "principal": PRINCIPAL},
            "deadline_utc_ms": 1_000, "deadline_monotonic_ms": 2_000}),
    );
    [candidate, distribution, host, release, preparation]
}

pub(super) fn stage(pair: &ConfigFixture, files: &[Vec<u8>; 5]) {
    for (name, bytes) in NAMES.iter().zip(files) {
        write(&pair.dir.join(name.to_str().unwrap()), bytes);
    }
}

pub(super) fn read(
    pair: &ConfigFixture,
    consumed: &dyn Fn(&[u8; 32]) -> bool,
) -> Result<Option<Stage>, Error> {
    let resolver = FakeResolver::default();
    let expected = Expected {
        layout: &pair.layout,
        resolver: &resolver,
        invocation: INVOCATION,
        boot: BOOT,
        consumed,
    };
    read_set(
        &pair.parent,
        fixture_protection,
        || verify_child(&pair.root, &pair.parent, c"arxcovo"),
        |inventory, public, set| parse_stage(&expected, inventory, public, set),
    )
}

pub(super) fn fresh(_: &[u8; 32]) -> bool {
    false
}

#[test]
fn stage_reads_one_coherent_generation() {
    let pair = ConfigFixture::new();
    // Absent set: no stage. Lock contention refuses before any read.
    let writer = File::open(&pair.dir).unwrap();
    flock(writer.as_fd(), libc::LOCK_EX | libc::LOCK_NB).unwrap();
    assert_eq!(read(&pair, &fresh).err(), Some(Error::Layout));
    drop(writer);
    assert!(read(&pair, &fresh).unwrap().is_none());

    let files = set(None, |_, _| {});
    stage(&pair, &files);
    let got = read(&pair, &fresh).unwrap().unwrap();
    assert_eq!(
        got.candidate.paths(),
        ("/srv/test", "/srv/golden/ubuntu.qcow2")
    );
    assert_eq!(got.distribution.pin().machine, "pc-q35-11.1");
    assert_eq!(got.host, ([0xd1; 16], 7));
    assert_eq!(got.release, ([0xe1; 32], [0xe2; 32], [0xe3; 32]));
    assert_eq!(got.preimage, Preimage::Absent);
    assert_pins(&got);
    let p = got.preparation;
    assert_eq!(
        (p.nonce, p.transaction_id, p.deployment_id),
        (NONCE, [0xe0; 16], [0xd0; 16])
    );
    let digest = |b: &[u8]| -> [u8; 32] { Sha256::digest(b).into() };
    assert_eq!(
        (p.release_digest, p.candidate_digest),
        (digest(&files[3]), digest(&files[0]))
    );
    assert_eq!((p.deadline_utc_ms, p.deadline_monotonic_ms), (1_000, 2_000));
    assert_ne!(got.digest, [0; 32]);

    // A disabled public selection is pinned byte-exactly.
    let disabled = br#"{"enabled":false}"#;
    pair.write_selection(disabled);
    assert_eq!(read(&pair, &fresh).err(), Some(Error::Config));
    stage(&pair, &set(Some(disabled), |_, _| {}));
    let absent_digest = got.digest;
    let got = read(&pair, &fresh).unwrap().unwrap();
    assert!(matches!(got.preimage, Preimage::Disabled(_)));
    assert_ne!(got.digest, absent_digest);
    // The production entry refuses a fixture parent the service user does not own as root.
    if effective_uid() != 0 {
        let expected = Expected {
            layout: &pair.layout,
            resolver: &NativeResolver,
            invocation: INVOCATION,
            boot: BOOT,
            consumed: &fresh,
        };
        assert!(read_stage(&expected).is_err());
    }
}

pub(super) type Edit = fn(&str, &mut Value);

pub(super) fn reject_all(cases: &[(&str, Option<&[u8]>, Edit)]) {
    let pair = ConfigFixture::new();
    for &(name, public, edit) in cases {
        let path = pair.dir.join("linux-test-vm.json");
        match public {
            Some(bytes) => pair.write_selection(bytes),
            None if path.exists() => fs::remove_file(&path).unwrap(),
            None => {}
        }
        stage(&pair, &set(public, edit));
        assert_eq!(read(&pair, &fresh).err(), Some(Error::Config), "{name}");
    }
}

#[test]
fn stage_rejects_mixed_host_pins() {
    reject_all(&[
        ("root owner", None, |n, v| {
            if n == "host" {
                v["identities"]["owner_uid"] = 0.into();
            }
        }),
        ("owner differs from candidate", None, |n, v| {
            if n == "host" {
                v["identities"]["owner_gid"] = (GID + 1).into();
            }
        }),
        ("duplicate role", None, |n, v| {
            if n == "host" {
                v["identities"]["roles"][4] = "guest".into();
            }
        }),
        ("missing role", None, |n, v| {
            if n == "host" {
                v["identities"]["roles"].as_array_mut().unwrap().pop();
            }
        }),
        ("arbitrary role", None, |n, v| {
            if n == "host" {
                v["identities"]["roles"][0] = "shell".into();
            }
        }),
        ("foreign actor unit", None, |n, v| {
            if n == "host" {
                v["identities"]["actor_unit"] = "owner-shell.service".into();
            }
        }),
        ("zero asset length", None, |n, v| {
            if n == "host" {
                v["assets"]["seabios"]["length"] = 0.into();
            }
        }),
        ("probe at quota", None, |n, v| {
            if n == "host" {
                v["storage"]["probe_objects"] = 4096.into();
            }
        }),
        ("zero workload vcpus", None, |n, v| {
            if n == "host" {
                v["workload"]["vcpus"] = 0.into();
            }
        }),
    ]);
}

#[test]
fn stage_rejects_mixed_generation_and_reuse() {
    let disabled: &[u8] = br#"{"enabled":false}"#;
    reject_all(&[
        ("boottime clock domain", None, |n, v| {
            if n == "release" {
                v["clock_domain"] = "clock_boottime".into();
            }
        }),
        ("qualify cutoff over budget", None, |n, v| {
            if n == "release" {
                v["cutoffs"]["qualify_ms"] = 60_001.into();
            }
        }),
        ("foreign enrolled peer", None, |n, v| {
            if n == "preparation" {
                v["enrolled_peer"]["uid"] = (UID + 1).into();
            }
        }),
        ("release deployment", None, |n, v| {
            if n == "release" {
                v["deployment"] = hx(0xd9, 16).into();
            }
        }),
        ("preparation transaction", None, |n, v| {
            if n == "preparation" {
                v["transaction"] = hx(0xe9, 16).into();
            }
        }),
        ("bad distribution digest", None, |n, v| {
            if n == "host" {
                v["distribution"]["sha256"] = hx(0x99, 32).into();
            }
        }),
        ("stale host pin", None, |n, v| {
            if n == "release" {
                v["host"]["length"] = 1.into();
            }
        }),
        ("preimage disagrees", Some(disabled), |n, v| {
            if n == "preparation" {
                v["public_preimage"] = "absent".into();
            }
        }),
        ("wrong invocation", None, |n, v| {
            if n == "preparation" {
                v["invocation"] = hx(0x2a, 16).into();
            }
        }),
        ("unsupported version", None, |n, v| {
            if n == "host" {
                v["version"] = 2.into();
            }
        }),
        ("zero nonce", None, |n, v| {
            if n == "preparation" {
                v["nonce"] = hx(0, 32).into();
            }
        }),
        ("uppercase identity", None, |n, v| {
            if n == "preparation" {
                v["nonce"] = hx(0x1c, 32).to_uppercase().into();
            }
        }),
        ("zero utc deadline", None, |n, v| {
            if n == "preparation" {
                v["deadline_utc_ms"] = 0.into();
            }
        }),
        ("negative monotonic deadline", None, |n, v| {
            if n == "preparation" {
                v["deadline_monotonic_ms"] = (-1).into();
            }
        }),
        ("unknown field", None, |n, v| {
            if n == "release" {
                v["observed_clearance"] = true.into();
            }
        }),
    ]);
}

#[test]
fn stage_rejects_reuse_swap_and_conflicting_public() {
    let pair = ConfigFixture::new();
    // A swapped candidate, a conflicting or enabled public selection, and reuse all refuse.
    let mut files = set(None, |_, _| {});
    stage(&pair, &files);
    assert!(read(&pair, &fresh).unwrap().is_some());
    assert_eq!(
        read(&pair, &|n| *n == NONCE).err(),
        Some(Error::Config),
        "nonce reuse"
    );
    pair.write_selection(br#"{"enabled": false}"#);
    assert_eq!(
        read(&pair, &fresh).err(),
        Some(Error::Config),
        "other preimage"
    );
    pair.write_selection(&serde_json::to_vec(&enabled()).unwrap());
    assert_eq!(
        read(&pair, &fresh).err(),
        Some(Error::Config),
        "enabled public"
    );
    fs::remove_file(pair.dir.join("linux-test-vm.json")).unwrap();
    files[0].push(b' ');
    stage(&pair, &files);
    assert_eq!(
        read(&pair, &fresh).err(),
        Some(Error::Config),
        "candidate swap"
    );
}

#[test]
fn stage_wire_is_strict_bounded_and_complete() {
    let pair = ConfigFixture::new();
    // Strict wire: duplicate keys, trailing data, and the 16,384-byte bound.
    let base = set(None, |_, _| {});
    stage(&pair, &base);
    let prep = pair.dir.join("linux-test-preparation.json");
    let mut duplicate = br#"{"version":1,"#.to_vec();
    duplicate.extend_from_slice(&base[4][1..]);
    let mut trailing = base[4].clone();
    trailing.extend_from_slice(b"null");
    let mut exact = base[4].clone();
    exact.resize(16_384, b' ');
    write(&prep, &exact);
    assert!(read(&pair, &fresh).unwrap().is_some());
    exact.push(b' ');
    for bad in [duplicate, trailing, exact] {
        write(&prep, &bad);
        assert_eq!(read(&pair, &fresh).err(), Some(Error::Config));
    }
    // A partial set is unavailable, never a default.
    fs::remove_file(&prep).unwrap();
    assert_eq!(read(&pair, &fresh).err(), Some(Error::Config), "partial");
}

#[test]
fn stage_leaves_fail_closed_and_startup_never_reads_them() {
    let pair = ConfigFixture::new();
    let files = set(None, |_, _| {});
    stage(&pair, &files);
    let prep = pair.dir.join("linux-test-preparation.json");
    // Ordinary startup ignores even a corrupt private set.
    write(&prep, b"not json");
    assert!(pair.read().unwrap().1.is_none());

    fs::remove_file(&prep).unwrap();
    symlink("linux-test-release.json", &prep).unwrap();
    assert_eq!(read(&pair, &fresh).err(), Some(Error::Layout), "symlink");
    fs::remove_file(&prep).unwrap();
    rustix::fs::mknodat(
        &pair.parent,
        "linux-test-preparation.json",
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::RUSR,
        0,
    )
    .unwrap();
    assert_eq!(read(&pair, &fresh).err(), Some(Error::Layout), "fifo");
    fs::remove_file(&prep).unwrap();
    fs::hard_link(pair.dir.join("linux-test-host.json"), &prep).unwrap();
    assert_eq!(read(&pair, &fresh).err(), Some(Error::Layout), "hard link");
    fs::remove_file(&prep).unwrap();
    write(&prep, &files[4]);
    fs::set_permissions(&prep, fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(read(&pair, &fresh).err(), Some(Error::Permissions), "mode");
    write(&prep, &files[4]);
    assert!(read(&pair, &fresh).unwrap().is_some());

    // A leaf or the inventory replaced while parsing refuses the whole generation.
    for name in ["linux-test-host.json", INVENTORY.to_str().unwrap()] {
        let path = pair.dir.join(name);
        let loaded = read_set(
            &pair.parent,
            fixture_protection,
            || verify_child(&pair.root, &pair.parent, c"arxcovo"),
            |_, _, _| {
                let bytes = fs::read(&path).unwrap();
                fs::rename(&path, path.with_extension("old")).unwrap();
                write(&path, &bytes);
                Ok(())
            },
        );
        assert_eq!(loaded, Err(Error::Layout), "{name}");
    }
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
    } = golden;
    assert_eq!(
        (recipe.0, template.0, generation.0, *media_generation),
        ([0xb1; 32], [0xb2; 16], [0xb3; 16], 3)
    );
    assert_eq!((disk_sha256.0, vars_sha256.0), ([0xb4; 32], [0xb5; 32]));
}

/// Every pinned host, release and preparation field is carried into the stage.
fn assert_pins(got: &Stage) {
    let HostPins {
        identities:
            Identities {
                owner_uid,
                owner_gid,
                actor_unit,
                service_unit,
                roles,
            },
        assets:
            Assets {
                qemu,
                seabios,
                ovmf_code,
                bootstrap,
                qualifier_closure,
                guest_closure,
            },
        golden,
        storage:
            Storage {
                quota_bytes,
                quota_objects,
                probe_bytes,
                probe_objects,
            },
        profile: _,
        workload,
        policy:
            HostPolicy {
                workload: workload_policy,
                network,
                hierarchy,
            },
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
    assert_eq!(actor_unit, "arxcovo-linux-test-actor.service");
    assert_eq!(service_unit, "arxd.service");
    assert_eq!(roles.len(), 5);
    assert!(roles.contains(&Role::Watchdog));
    for (pin, byte) in [
        (qemu, 0xa1),
        (seabios, 0xa3),
        (ovmf_code, 0xa5),
        (bootstrap, 0xa7),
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
    assert_eq!(got.expected_elf, [0xe4; 32]);
}
