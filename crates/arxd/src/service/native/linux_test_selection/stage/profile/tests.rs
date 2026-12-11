//! Storage profile and golden media pins: carried exactly, strictly typed, refused when
//! incoherent with the limits, the owner or the enrolled workspace.
#![forbid(unsafe_code)]

use serde_json::{Value, json};

use super::{
    super::tests::{Edit, fresh, read, reject_all, set, stage},
    PrivateStage, ProfileValues,
};
use crate::service::{
    linux_test_vm_enrollment::tests::GID, native::linux_test_selection::tests::ConfigFixture,
};

fn hx(byte: u8, len: usize) -> String {
    hex::encode(vec![byte; len])
}

/// A coherent storage profile for the fixture's enrolled workspace `/srv/test`.
pub(in super::super) fn profile_json() -> Value {
    json!({"binding": hx(0x71, 32), "journal": hx(0x72, 32), "issuer": hx(0x73, 16),
        "workspace": {"mount": 41, "device_major": 7, "device_minor": 3, "inode": 4242},
        "outer": {"mount": 40, "device_major": 0, "device_minor": 51, "inode": 256},
        "outer_fsid": hx(0x74, 16), "metadata_profile": 2, "ext4_uuid": hx(0x75, 16),
        "workspace_incarnation": hx(0x76, 16),
        "scope": {"id": hx(0x77, 16), "gid": GID + 100, "anchor": hx(0x78, 16),
            "baseline_objects": 3, "baseline_bytes": 12_288},
        "obligated_bytes": 1_u64 << 30, "metadata_floor": 1_u64 << 28,
        "roles": {"outer": "/srv/outer", "anchor": "claims", "runtime": "runtime"}})
}

#[test]
fn stage_carries_the_storage_profile_roles_and_golden_media() {
    let pair = ConfigFixture::new();
    stage(&pair, &set(None, |_, _| {}));
    let got = PrivateStage(read(&pair, &fresh).unwrap().unwrap());
    assert_eq!(
        got.storage_profile(),
        ProfileValues {
            binding: [0x71; 32],
            journal: [0x72; 32],
            issuer: [0x73; 16],
            workspace: (41, (7, 3), 4242),
            outer: (40, (0, 51), 256),
            outer_fsid: [0x74; 16],
            metadata_profile: 2,
            ext4_uuid: [0x75; 16],
            workspace_incarnation: [0x76; 16],
            scope: ([0x77; 16], GID + 100, [0x78; 16], 3, 12_288),
            obligated_bytes: 1 << 30,
            metadata_floor: 1 << 28,
        }
    );
    assert_eq!(
        got.storage_roles(),
        ("/srv/outer", "claims", Some("runtime"))
    );
    assert_eq!(
        got.golden_media().map(|pin| pin.sha256),
        [[0xb4; 32], [0xb5; 32]]
    );

    // The runtime directory is optional; its absence is carried, never defaulted.
    stage(
        &pair,
        &set(None, |n, v| {
            if n == "host" {
                v["storage_profile"]["roles"]["runtime"] = Value::Null;
            }
        }),
    );
    let got = PrivateStage(read(&pair, &fresh).unwrap().unwrap());
    assert_eq!(got.storage_roles(), ("/srv/outer", "claims", None));
}

/// `edit` applied to the host record's storage profile.
macro_rules! profile_case {
    ($name:expr, |$p:ident| $body:expr) => {
        ($name, None, {
            fn edit(n: &str, v: &mut Value) {
                if n == "host" {
                    let $p = &mut v["storage_profile"];
                    $body;
                }
            }
            edit as Edit
        })
    };
}

#[test]
fn stage_rejects_incoherent_storage_profiles() {
    reject_all(&[
        profile_case!("zero workspace mount", |p| p["workspace"]["mount"] =
            0.into()),
        profile_case!("zero outer inode", |p| p["outer"]["inode"] = 0.into()),
        profile_case!("outer is the workspace", |p| p["outer"] =
            p["workspace"].clone()),
        profile_case!("zero metadata profile", |p| p["metadata_profile"] =
            0.into()),
        profile_case!("zero metadata floor", |p| p["metadata_floor"] = 0.into()),
        profile_case!("unbounded obligation", |p| p["obligated_bytes"] =
            ((1_u64 << 52) + 1).into()),
        profile_case!("zero claim gid", |p| p["scope"]["gid"] = 0.into()),
        profile_case!("claim gid is the owner group", |p| p["scope"]["gid"] =
            GID.into()),
        profile_case!(
            "baseline objects at quota",
            |p| p["scope"]["baseline_objects"] = 4096.into()
        ),
        profile_case!(
            "baseline and probe over quota",
            |p| p["scope"]["baseline_bytes"] = ((1_u64 << 30) - (1 << 20) + 1).into()
        ),
        profile_case!("relative outer", |p| p["roles"]["outer"] =
            "srv/outer".into()),
        profile_case!("outer traversal", |p| p["roles"]["outer"] =
            "/srv/../outer".into()),
        profile_case!("outer trailing slash", |p| p["roles"]["outer"] =
            "/srv/outer/".into()),
        profile_case!("outer empty component", |p| p["roles"]["outer"] =
            "/srv//outer".into()),
        profile_case!("outer is the root", |p| p["roles"]["outer"] = "/".into()),
        profile_case!("outer is the workspace path", |p| p["roles"]["outer"] =
            "/srv/test".into()),
        profile_case!("anchor with a separator", |p| p["roles"]["anchor"] =
            "a/b".into()),
        profile_case!("anchor parent", |p| p["roles"]["anchor"] = "..".into()),
        profile_case!("empty anchor", |p| p["roles"]["anchor"] = "".into()),
        profile_case!("runtime is the anchor", |p| p["roles"]["runtime"] =
            "claims".into()),
        profile_case!("zero binding", |p| p["binding"] = hx(0, 32).into()),
        profile_case!("short issuer", |p| p["issuer"] = hx(0x73, 15).into()),
        profile_case!("uppercase fsid", |p| p["outer_fsid"] =
            "AB".repeat(16).into()),
        profile_case!("unknown profile field", |p| p["fallback"] = true.into()),
        profile_case!("unknown role field", |p| p["roles"]["shell"] =
            "/bin/sh".into()),
        profile_case!("missing roles", |p| if let Some(o) = p.as_object_mut() {
            o.remove("roles");
        }),
        ("missing profile", None, |n, v| {
            if n == "host"
                && let Some(o) = v.as_object_mut()
            {
                o.remove("storage_profile");
            }
        }),
        ("golden disk is vars", None, |n, v| {
            if n == "host" {
                v["golden"]["vars_sha256"] = v["golden"]["disk_sha256"].clone();
            }
        }),
        ("missing golden vars digest", None, |n, v| {
            if n == "host"
                && let Some(o) = v["golden"].as_object_mut()
            {
                o.remove("vars_sha256");
            }
        }),
    ]);
}
