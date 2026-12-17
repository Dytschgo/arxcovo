//! Private stage set: one coherent generation, strict schemas, the inactive public preimage,
//! one-use preparation and fail-closed leaves. Startup never reads it.
#![forbid(unsafe_code)]

#[path = "tests/v2.rs"]
mod v2;
#[path = "tests/v3.rs"]
mod v3;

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
        super::NativeResolver,
        INVENTORY,
        tests::{ConfigFixture, fixture_protection, write},
        verify_child,
    },
    Error, Expected, NAMES, Preimage, Stage, VERSION, parse_stage, read_set, read_stage,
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

/// The B1 asset digest and release `arxd` ELF of the coherent fixture.
pub(super) const B1: u8 = 0xab;
pub(super) const ARXD: u8 = 0xe4;

/// Lowercase hex of the canonical launch closure over two fixture digests.
pub(super) fn closure_hex(b1: u8, arxd: u8) -> String {
    hex::encode(crate::service::launch::closure::launch_closure(
        &[b1; 32],
        &[arxd; 32],
    ))
}

fn pin(bytes: &[u8]) -> Value {
    json!({"length": bytes.len(), "sha256": hex::encode(Sha256::digest(bytes))})
}

/// A coherent stage set against `public`; `edit` adjusts each record before it is pinned.
pub(super) fn set(public: Option<&[u8]>, edit: impl Fn(&str, &mut Value)) -> [Vec<u8>; 5] {
    set_for_release("11.1.4-1", public, edit)
}

/// [`set`] with the enrolled distribution receipt naming Arch `release`.
fn set_for_release(
    release: &str,
    public: Option<&[u8]>,
    edit: impl Fn(&str, &mut Value),
) -> [Vec<u8>; 5] {
    let candidate = serde_json::to_vec(&enabled()).unwrap();
    let distribution = serde_json::to_vec(&json!({
        "distribution": format!("qemu-{release}-arch-linux-x86_64"),
        "package": "qemu-system-x86",
        "package_release": release,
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
        json!({"version": VERSION, "deployment": hx(0xd0, 16), "host": hx(0xd1, 16),
            "enrollment_generation": 7, "distribution": pin(&distribution),
            "identities": {"owner_uid": UID, "owner_gid": GID,
                "service_unit": "arxd.service", "actor_leaf": "actor/process",
                "roles": ["qualifier", "guest", "storage", "observer", "watchdog"]},
            "assets": {"qemu": asset(0xa1), "seabios": asset(0xa3), "ovmf_code": asset(0xa5),
                "bootstrap": asset(0xa7), "b1_attestor": asset(B1),
                "qualifier_closure": hx(0xa9, 32), "guest_closure": hx(0xaa, 32),
                "launch_closure": closure_hex(B1, ARXD),
                "publisher": v2::publisher(),
                "p0_manager": {"sha256": hx(ARXD, 32), "capability_bounding_set": 0x80005},
                "writer_manager": {"sha256": hx(ARXD, 32), "capability_bounding_set": 0x80004}},
            "golden": {"recipe": hx(0xb1, 32), "template": hx(0xb2, 16),
                "generation": hx(0xb3, 16), "media_generation": 3,
                "disk_length": 8192, "vars_length": 4096,
                "disk_sha256": hx(0xb4, 32), "vars_sha256": hx(0xb5, 32)},
            "storage": {"quota_bytes": 1_u64 << 30, "quota_objects": 4096,
                "probe_bytes": 1_u64 << 20, "probe_objects": 8},
            "storage_profile": super::profile::tests::profile_json(),
            "custody": v2::custody(), "guest": v2::guest(), "qualifier": v2::qualifier(),
            "workload": {"vcpus": 2, "guest_ram_mib": 2048, "overhead_ram_mib": 256,
                "image_bytes": 1_u64 << 28, "metadata_bytes": 1_u64 << 20, "staging_bytes": 0},
            "policy": {"workload": hx(0xc1, 32), "network": hx(0xc2, 32),
                "hierarchy": hx(0xc3, 32)}}),
    );
    let release = finish(
        "release",
        json!({"version": VERSION, "transaction": hx(0xe0, 16), "deployment": hx(0xd0, 16),
            "candidate": pin(&candidate), "host": pin(&host), "expected_elf": hx(ARXD, 32),
            "source_revision": hx(0xe1, 32), "policy_fingerprint": hx(0xe2, 32),
            "recovery_key": hx(0xe3, 32), "clock_domain": "clock_monotonic",
            "cutoffs": {"qualify_ms": 60_000, "activate_ms": 15_000, "revoke_ms": 15_000},
            "public_preimage": preimage}),
    );
    let preparation = finish(
        "preparation",
        json!({"version": VERSION, "purpose": "prepare", "transaction": hx(0xe0, 16),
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

#[cfg(all(
    target_arch = "x86_64",
    target_pointer_width = "64",
    any(target_env = "gnu", target_env = "musl")
))]
impl ConfigFixture {
    pub(in crate::service) fn private_stage(&self) -> super::super::PrivateStage {
        stage(self, &set(None, |_, _| {}));
        let parsed = read(self, &fresh).unwrap().unwrap();
        flock(self.parent.as_fd(), libc::LOCK_UN).unwrap();
        super::super::PrivateStage(parsed)
    }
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
    v2::assert_pins(&got);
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
        ("foreign service unit", None, |n, v| {
            if n == "host" {
                v["identities"]["service_unit"] = "owner-shell.service".into();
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
                v["version"] = (u64::from(VERSION) + 1).into();
            }
        }),
        ("version-1 host record", None, |n, v| {
            if n == "host" {
                v["version"] = 1.into();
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
    let mut duplicate = format!(r#"{{"version":{VERSION},"#).into_bytes();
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

#[test]
fn stage_carries_each_enrolled_arch_release_and_refuses_any_other() {
    use super::super::PrivateStage;
    use crate::vm::qemu_distribution::{ARCH_LINUX_X86_64_KVM, ARCH_LINUX_X86_64_KVM_11_1_2};

    let pair = ConfigFixture::new();
    let mut generations = Vec::new();
    for (release, pin) in [
        ("11.1.4-1", ARCH_LINUX_X86_64_KVM),
        ("11.1.2-1", ARCH_LINUX_X86_64_KVM_11_1_2),
    ] {
        stage(&pair, &set_for_release(release, None, |_, _| {}));
        let got = read(&pair, &fresh).unwrap().unwrap();
        assert_eq!(got.distribution.pin(), pin, "{release}");
        generations.push(PrivateStage(got).asset_generation());
    }
    // The asset generation binds the enrolled release, so receipts cannot cross.
    assert_ne!(generations[0], generations[1]);

    for release in ["11.1.2-2", "11.1.3-1", "11.1.4-2"] {
        stage(&pair, &set_for_release(release, None, |_, _| {}));
        assert_eq!(read(&pair, &fresh).err(), Some(Error::Config), "{release}");
    }
}
