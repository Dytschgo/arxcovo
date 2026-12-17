//! Stage v4 (ADR 0104): one version across host, release and preparation, the fixed
//! relative actor leaf, the full B1 asset pin and the canonical launch closure.
#![forbid(unsafe_code)]

use super::{
    super::{NAMES, VERSION},
    ARXD, B1, Edit, closure_hex, fresh, hx, read, reject_all, set, stage,
};
use crate::service::{
    launch::{ActorLeaf, ImagePin, LaunchPins},
    native::linux_test_selection::{Error, tests::ConfigFixture},
    release_manifest::Manifest,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn host(edit: impl Fn(&mut Value)) -> [Vec<u8>; 5] {
    set(None, |name, record| {
        if name == "host" {
            edit(record);
        }
    })
}

fn refuses(files: &[Vec<u8>; 5], what: &str) {
    let pair = ConfigFixture::new();
    stage(&pair, files);
    assert_eq!(read(&pair, &fresh).err(), Some(Error::Config), "{what}");
}

#[test]
fn stage_v4_is_the_only_version_and_refuses_every_mixed_or_legacy_triple() {
    assert_eq!(VERSION, 4);
    let names = ["host", "release", "preparation"];
    // Every nonempty subset of the three records held back at an earlier or unknown version.
    for old in [1_u8, 2, 3, 5] {
        for mask in 1..8_u8 {
            let files = set(None, |name, record| {
                let i = names.iter().position(|n| *n == name);
                if i.is_some_and(|i| mask & (1 << i) != 0) {
                    record["version"] = old.into();
                }
            });
            refuses(&files, &format!("v{old} mask {mask:03b}"));
        }
    }
    // A complete v2 triple in the retired shape: actor unit, no leaf, B1 or closure.
    refuses(
        &set(None, |name, record| {
            if names.contains(&name) {
                record["version"] = 2.into();
            }
            if name == "host" {
                let ids = record["identities"].as_object_mut().unwrap();
                ids.remove("actor_leaf");
                ids.insert(
                    "actor_unit".into(),
                    "arxcovo-linux-test-actor.service".into(),
                );
                let assets = record["assets"].as_object_mut().unwrap();
                assets.remove("b1_attestor");
                assets.remove("launch_closure");
            }
        }),
        "legacy v2 triple",
    );
}

#[test]
fn stage_v4_refuses_the_retired_actor_unit() {
    refuses(
        &host(|h| h["identities"]["actor_unit"] = "arxcovo-linux-test-actor.service".into()),
        "actor unit beside the leaf",
    );
    refuses(
        &host(|h| {
            let ids = h["identities"].as_object_mut().unwrap();
            ids.remove("actor_leaf");
            ids.insert("actor_unit".into(), "arxd.service".into());
        }),
        "actor unit instead of the leaf",
    );
}

#[test]
fn stage_v4_refuses_any_other_actor_leaf() {
    for leaf in [
        json!(""),
        json!("/actor/process"),
        json!("/sys/fs/cgroup/system.slice/arxd.service/actor/process"),
        json!("actor/process/"),
        json!("actor//process"),
        json!("./actor/process"),
        json!("actor/./process"),
        json!("actor/../process"),
        json!("actor"),
        json!("process"),
        json!("supervisor"),
        json!(".control"),
        json!("actor/workloads"),
        json!("actor/process/x"),
        json!("arxd.service/actor/process"),
        json!("ACTOR/PROCESS"),
        json!(["actor", "process"]),
        json!(7),
        Value::Null,
    ] {
        let what = format!("leaf {leaf}");
        refuses(
            &host(|h| h["identities"]["actor_leaf"] = leaf.clone()),
            &what,
        );
    }
    refuses(
        &host(|h| {
            h["identities"]
                .as_object_mut()
                .unwrap()
                .remove("actor_leaf");
        }),
        "missing leaf",
    );
}

#[test]
fn stage_v4_refuses_a_missing_or_partial_b1_attestor() {
    let cases: [(&str, Option<&[u8]>, Edit); 8] = [
        ("missing", None, |n, v| {
            if n == "host" {
                v["assets"].as_object_mut().unwrap().remove("b1_attestor");
            }
        }),
        ("zero length", None, |n, v| {
            if n == "host" {
                v["assets"]["b1_attestor"]["length"] = 0.into();
            }
        }),
        ("no length", None, |n, v| {
            if n == "host" {
                v["assets"]["b1_attestor"]
                    .as_object_mut()
                    .unwrap()
                    .remove("length");
            }
        }),
        ("no verity", None, |n, v| {
            if n == "host" {
                v["assets"]["b1_attestor"]
                    .as_object_mut()
                    .unwrap()
                    .remove("verity_sha256");
            }
        }),
        ("zero verity", None, |n, v| {
            if n == "host" {
                v["assets"]["b1_attestor"]["verity_sha256"] = hx(0, 32).into();
            }
        }),
        ("uppercase digest", None, |n, v| {
            if n == "host" {
                v["assets"]["b1_attestor"]["sha256"] = hx(B1, 32).to_uppercase().into();
            }
        }),
        ("extra field", None, |n, v| {
            if n == "host" {
                v["assets"]["b1_attestor"]["path"] = "/usr/local/libexec/arxcovo/b1".into();
            }
        }),
        // A different B1 than the one the closure covers.
        ("other image", None, |n, v| {
            if n == "host" {
                v["assets"]["b1_attestor"]["sha256"] = hx(0xac, 32).into();
            }
        }),
    ];
    reject_all(&cases);
}

#[test]
fn stage_v4_refuses_a_substituted_or_malformed_launch_closure() {
    let cases: [(&str, Option<&[u8]>, Edit); 9] = [
        ("missing", None, |n, v| {
            if n == "host" {
                v["assets"]
                    .as_object_mut()
                    .unwrap()
                    .remove("launch_closure");
            }
        }),
        ("zero", None, |n, v| {
            if n == "host" {
                v["assets"]["launch_closure"] = hx(0, 32).into();
            }
        }),
        ("uppercase", None, |n, v| {
            if n == "host" {
                v["assets"]["launch_closure"] = closure_hex(B1, ARXD).to_uppercase().into();
            }
        }),
        ("short", None, |n, v| {
            if n == "host" {
                v["assets"]["launch_closure"] = closure_hex(B1, ARXD)[2..].into();
            }
        }),
        ("swapped roles", None, |n, v| {
            if n == "host" {
                v["assets"]["launch_closure"] = closure_hex(ARXD, B1).into();
            }
        }),
        ("other arxd", None, |n, v| {
            if n == "host" {
                v["assets"]["launch_closure"] = closure_hex(B1, 0xe5).into();
            }
        }),
        ("qualifier closure reused", None, |n, v| {
            if n == "host" {
                v["assets"]["launch_closure"] = hx(0xa9, 32).into();
            }
        }),
        ("raw image digest", None, |n, v| {
            if n == "host" {
                v["assets"]["launch_closure"] = hx(B1, 32).into();
            }
        }),
        // The release pins a different arxd than the closure covers.
        ("release elf", None, |n, v| {
            if n == "release" {
                v["expected_elf"] = hx(0xe5, 32).into();
            }
        }),
    ];
    reject_all(&cases);
}

#[test]
fn stage_v4_recomputed_pins_for_new_images_are_accepted() {
    // A coherent restage for other images: B1, its closure and the release ELF together.
    let pair = ConfigFixture::new();
    stage(
        &pair,
        &set(None, |name, record| match name {
            "host" => {
                record["assets"]["b1_attestor"]["sha256"] = hx(0x5b, 32).into();
                record["assets"]["launch_closure"] = closure_hex(0x5b, 0x5e).into();
                for manager in ["p0_manager", "writer_manager"] {
                    record["assets"][manager]["sha256"] = hx(0x5e, 32).into();
                }
            }
            "release" => record["expected_elf"] = hx(0x5e, 32).into(),
            _ => {}
        }),
    );
    let got = read(&pair, &fresh).unwrap().unwrap();
    assert_eq!(
        (got.launch.b1_attestor.sha256, got.launch.arxd),
        ([0x5b; 32], [0x5e; 32])
    );
}

#[test]
fn manager_pins_are_required_and_name_the_release_image() {
    for name in ["p0_manager", "writer_manager"] {
        refuses(
            &host(|h| {
                h["assets"].as_object_mut().unwrap().remove(name);
            }),
            name,
        );
        refuses(
            &host(|h| h["assets"][name]["sha256"] = hx(1, 32).into()),
            name,
        );
        refuses(
            &host(|h| {
                h["assets"][name]
                    .as_object_mut()
                    .unwrap()
                    .remove("capability_bounding_set");
            }),
            name,
        );
    }
}

#[test]
fn manager_pins_refuse_any_mask_but_the_exact_unit_bound() {
    // The fixture's exact masks stage; anything wider, narrower or swapped refuses.
    let pair = ConfigFixture::new();
    stage(&pair, &host(|_| {}));
    assert!(read(&pair, &fresh).unwrap().is_some());
    for (name, exact) in [("p0_manager", 0x80005_u64), ("writer_manager", 0x80004)] {
        for wrong in [
            0,
            16,
            32,
            exact & !1,
            exact | 1,
            exact | 2,
            exact | (1 << 21),
            exact ^ 1,
            u64::MAX,
        ] {
            if wrong == exact {
                continue;
            }
            refuses(
                &host(|h| h["assets"][name]["capability_bounding_set"] = wrong.into()),
                &format!("{name} {wrong:#x}"),
            );
        }
    }
    // Swapping the two bounds refuses too.
    refuses(
        &host(|h| {
            h["assets"]["p0_manager"]["capability_bounding_set"] = 0x80004_u64.into();
            h["assets"]["writer_manager"]["capability_bounding_set"] = 0x80005_u64.into();
        }),
        "swapped manager bounds",
    );
}

#[test]
fn stage_v4_carries_the_typed_launch_tuple() {
    use super::super::super::PrivateStage;

    let pair = ConfigFixture::new();
    stage(&pair, &set(None, |_, _| {}));
    let launch = PrivateStage(read(&pair, &fresh).unwrap().unwrap()).launch();
    let expected = LaunchPins {
        actor_leaf: ActorLeaf::FIXED,
        b1_attestor: ImagePin {
            length: 4096,
            sha256: [B1; 32],
            verity_sha256: [B1 + 1; 32],
        },
        arxd: [ARXD; 32],
        launch_closure: hex::decode(closure_hex(B1, ARXD))
            .unwrap()
            .try_into()
            .unwrap(),
    };
    assert_eq!(launch, expected);
    assert_eq!(launch.actor_leaf.as_str(), "actor/process");
    let release = Manifest {
        b1: [B1; 32],
        lookup: [0x10; 32],
        arxd: [ARXD; 32],
    };
    assert!(launch.matches_release(&release));
    assert!(!launch.matches_release(&Manifest {
        arxd: [0xe5; 32],
        ..release
    }));
}

/// Pads the host record to `len` bytes with trailing JSON whitespace and repins the chain.
fn padded_host(len: usize) -> [Vec<u8>; 5] {
    let mut files = set(None, |_, _| {});
    let pin =
        |bytes: &[u8]| json!({"length": bytes.len(), "sha256": hex::encode(Sha256::digest(bytes))});
    files[2].resize(len, b' ');
    let mut release: Value = serde_json::from_slice(&files[3]).unwrap();
    release["host"] = pin(&files[2]);
    files[3] = serde_json::to_vec(&release).unwrap();
    let mut prep: Value = serde_json::from_slice(&files[4]).unwrap();
    prep["release"] = pin(&files[3]);
    files[4] = serde_json::to_vec(&prep).unwrap();
    files
}

#[test]
fn stage_v4_host_record_keeps_the_16_kib_bound() {
    assert_eq!(NAMES.len(), 5);
    let pair = ConfigFixture::new();
    stage(&pair, &padded_host(16_384));
    assert!(read(&pair, &fresh).unwrap().is_some());
    stage(&pair, &padded_host(16_385));
    assert_eq!(read(&pair, &fresh).err(), Some(Error::Config));
}

#[test]
fn publisher_is_required_strict_and_agrees_with_the_standalone_reader() {
    for section in ["assets", "guest"] {
        refuses(
            &host(|h| {
                h[section].as_object_mut().unwrap().remove("publisher");
            }),
            section,
        );
        for field in super::v2::publisher().as_object().unwrap().keys() {
            refuses(
                &host(|h| {
                    h[section]["publisher"]
                        .as_object_mut()
                        .unwrap()
                        .remove(field);
                }),
                field,
            );
        }
        refuses(
            &host(|h| h[section]["publisher"]["path"] = "other".into()),
            "unknown",
        );
        refuses(
            &host(|h| h[section]["publisher"]["kernel"] = hx(9, 32).into()),
            "split pins",
        );
    }
    refuses(
        &host(|h| {
            for section in ["assets", "guest"] {
                h[section]["publisher"]["binary"] = hx(0, 32).into();
            }
        }),
        "zero digest",
    );
    for (field, invalid) in [("agents", json!(["*.service"])), ("lan", json!("10.0.2.2"))] {
        refuses(
            &host(|h| {
                for section in ["assets", "guest"] {
                    h[section]["publisher"][field].clone_from(&invalid);
                }
            }),
            field,
        );
    }
}
