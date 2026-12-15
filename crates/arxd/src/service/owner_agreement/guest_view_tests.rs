//! Synthetic parser inputs only. No guest qualification or host account reads.
use super::*;

fn mount(id: u64, minor: u32) -> Mount {
    Mount {
        root: Object {
            dev: fs::makedev(252, minor),
            ino: 2,
            mount: id + 1000,
        },
        id,
        device: format!("252:{minor}"),
    }
}

const ROOT: &str = "31 1 252:0 / / ro,relatime shared:8 - ext4 /dev/vda ro,norecovery\n";
const DB: &str = "32 31 252:16 / /etc/userdb ro,nosuid,nodev,noexec - ext4 /dev/vdb ro\n";

#[test]
fn private_namespace_pins_are_local_but_disk_identity_is_shared() {
    let table = format!("{ROOT}{DB}33 31 0:42 / /tmp rw,nosuid - tmpfs tmpfs rw\n");
    let base = mount(31, 0);
    let db = mount(32, 16);
    mounts(&table, &base, &db).unwrap();
    let cloned = table.replace("31 ", "71 ").replace("32 ", "72 ");
    let clone_base = mount(71, 0);
    let clone_db = mount(72, 16);
    mounts(&cloned, &clone_base, &clone_db).unwrap();
    assert!(mounts(&cloned, &base, &db).is_err());
    assert!(base.root.dev == clone_base.root.dev && base != clone_base);
    let recycled = Mount {
        root: clone_db.root,
        ..db
    };
    assert!(recycled != mount(32, 16));
}

#[test]
fn both_mounts_must_be_complete_read_only_unobscured_ext4_roots() {
    let table = format!("{ROOT}{DB}");
    for broken in [
        ROOT.to_owned(),
        DB.to_owned(),
        format!("{table}{DB}"),
        table.replace("ro,relatime", "rw,relatime"),
        table.replace("vda ro,", "vda rw,"),
        table.replace("vdb ro", "vdb rw"),
        table.replace(",noexec", ""),
        table.replace("vdb", "vda"),
        table.replace("252:16", "252:0"),
        table.replace(" / /etc", " /sub /etc"),
        table.replace("ext4", "overlay"),
        format!("{table}41 31 252:0 / /run/alias rw - ext4 /dev/vda rw\n"),
        format!("{table}41 31 0:52 / /usr/lib ro - tmpfs tmpfs ro\n"),
        format!("{table}41 32 0:52 / /etc/userdb/1061.user ro - tmpfs tmpfs ro\n"),
        format!("{table}41 31 0:52 / /etc/group ro - tmpfs tmpfs ro\n"),
    ] {
        assert!(mounts(&broken, &mount(31, 0), &mount(32, 16)).is_err());
    }
}

#[test]
fn control_files_keep_local_primary_and_final_supplementary_member() {
    let mut bytes = fixed_accounts();
    with_local_rows(&bytes.passwd, &bytes.group, |rows| {
        let last = rows.groups.last().unwrap();
        assert_eq!(last.group.gid, 1074);
        assert_eq!(last.members, ["fixture"]);
        let owner = Request::Bind { login: "fixture" }.prepare(rows)?;
        assert_eq!(owner.local_ids(), (1061, 1072));
        Ok(())
    })
    .unwrap();
    bytes.group.extend_from_slice(b"wheel:x:10:\n");
    assert!(bytes != fixed_accounts());
}

#[test]
fn fixed_accounts_match_account_images_byte_for_byte() {
    // tools/ci/paired_nss/account_images.py PASSWD and GROUP, verbatim.
    let system = [
        ("daemon", 1),
        ("messagebus", 100),
        ("systemd-network", 101),
        ("systemd-resolve", 102),
        ("systemd-timesync", 103),
        ("arx-candidate", 980),
        ("arx-observer", 981),
        ("arx-lookup", 982),
    ];
    let mut passwd = String::from(
        "root:x:0:0::/root:/bin/sh\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n",
    );
    for (name, id) in system {
        passwd.push_str(&format!(
            "{name}:x:{id}:{id}::/nonexistent:/usr/sbin/nologin\n"
        ));
    }
    passwd.push_str("fixture:x:1061:1072::/nonexistent:/bin/sh\n");
    let bytes = fixed_accounts();
    assert_eq!(String::from_utf8(bytes.passwd.clone()).unwrap(), passwd);
    let group = String::from_utf8(bytes.group).unwrap();
    assert!(group.contains("\narx-observer:x:981:\narx-lookup:x:982:\nbase:x:1072:\n"));
    assert!(passwd.contains("\narx-lookup:x:982:982::/nonexistent:/usr/sbin/nologin\nfixture:"));
    // The lookup identity has no supplementary group and collides with no ID.
    assert_eq!(group.matches("arx-lookup").count(), 1);
    assert_eq!(group.matches(":982:").count(), 1);
    assert_eq!(passwd.matches(":982:").count(), 1);
    assert_eq!(
        record("arx-lookup", 982, 982, "/usr/sbin/nologin"),
        "{\"gid\":982,\"homeDirectory\":\"/nonexistent\",\"locked\":true,\"shell\":\"/usr/sbin/nologin\",\"uid\":982,\"userName\":\"arx-lookup\"}\n"
    );
    assert!(SYSTEM.contains(&("arx-lookup", 982)));
}

#[test]
fn directory_must_have_every_index_and_no_overrides() {
    let dir = tempfile::tempdir().unwrap();
    let held = File::open(dir.path()).unwrap();
    let expected = || BTreeSet::from([String::from("fixture.user"), String::from("1061.user")]);
    File::create(dir.path().join("fixture.user")).unwrap();
    assert!(names(&held, expected()).is_err());
    File::create(dir.path().join("1061.user")).unwrap();
    names(&held, expected()).unwrap();
    File::create(dir.path().join("fixture.user-privileged")).unwrap();
    assert!(names(&held, expected()).is_err());
}

#[test]
fn boot_is_selected_only_by_both_exact_independent_indexes() {
    let a = b"{\"gid\":1072,\"homeDirectory\":\"/nonexistent\",\"locked\":true,\"shell\":\"/bin/sh\",\"uid\":1061,\"userName\":\"fixture\"}\n";
    let b = record("fixture", 1061, 1073, "/bin/sh");
    assert!(selection(a, a).unwrap() == Boot::Control);
    assert!(selection(b.as_bytes(), b.as_bytes()).unwrap() == Boot::Changed);
    assert!(selection(a, b.as_bytes()).is_err());
    assert!(selection(b.as_bytes(), a).is_err());
    for other in [
        record("fixture", 1061, 1074, "/bin/sh"),
        record("fixture", 1061, 1072, "/bin/bash"),
        record("fixture", 1062, 1072, "/bin/sh"),
        b.replace("\"gid\":1073", "\"gid\":1072,\"gid\":1073"),
        format!("{b}\n"),
    ] {
        assert!(selection(other.as_bytes(), other.as_bytes()).is_err());
    }
}

#[test]
fn unit_pins_include_identity_and_actual_service_and_require_the_staged_drop_in() {
    let a = definition("lookup", b"[Service]\nType=exec\n", DROP_IN).unwrap();
    let b = definition("candidate", b"[Service]\nType=exec\n", DROP_IN).unwrap();
    let changed = definition("lookup", b"[Service]\nType=simple\n", DROP_IN).unwrap();
    assert_eq!(a.id, "arx-lookup.service");
    assert_eq!(
        a.object,
        "/org/freedesktop/systemd1/unit/arx_2dlookup_2eservice"
    );
    assert!(a.definition != b.definition && a.definition != changed.definition);
    assert!(definition("lookup", b"[Service]\n", &DROP_IN[1..]).is_err());
    assert!(definition("lookup", b"[Service]\0", DROP_IN).is_err());
}

#[test]
fn require_exact_boot_uuid_and_refuse_expired_enrollment_before_io() {
    let uuid = "01234567-89ab-4cde-8123-456789abcdef\n";
    assert_eq!(
        hex::encode(boot_id(uuid).unwrap()),
        "0123456789ab4cde8123456789abcdef"
    );
    for bad in [
        uuid.trim_end(),
        "00000000-0000-0000-0000-000000000000\n",
        "01234567_89ab-4cde-8123-456789abcdef\n",
        "01234567-89ab-4cde-8123-456789abcdeg\n",
    ] {
        assert!(boot_id(bad).is_err());
    }
    let gate = Cell::new(Gate::Entry);
    assert!(Enrollment::read(0, &gate).is_err());
    assert_eq!(gate.get(), Gate::BootId);
}

#[test]
fn role_bytes_accepts_measured_roles_and_digest_refuses_above_limit() {
    use std::io::{Seek, Write};
    use std::os::unix::fs::PermissionsExt;

    assert_eq!(ROLE_BYTES, 320 << 20);
    for measured in [110_300_640_u64, 257_857_280, 268_766_696, 272_688_864] {
        assert!(measured <= ROLE_BYTES);
    }

    let dir = tempfile::tempdir().unwrap();
    let payload = b"paired-role-executable";
    let until = Monotonic.now().unwrap() + 10_000_000_000;

    let path = dir.path().join("role");
    {
        let mut f = File::create(&path).unwrap();
        f.write_all(payload).unwrap();
        f.set_permissions(std::fs::Permissions::from_mode(0o555))
            .unwrap();
    }
    let mut ro = File::open(&path).unwrap();
    let expected: Digest = Sha256::digest(payload).into();
    let payload_len = u64::try_from(payload.len()).unwrap();
    assert_eq!(
        digest_file(&mut ro, payload_len, true, until).unwrap(),
        expected
    );
    ro.rewind().unwrap();
    assert_eq!(
        digest_file(&mut ro, ROLE_BYTES, true, until).unwrap(),
        expected
    );
    ro.rewind().unwrap();
    assert!(digest_file(&mut ro, payload_len - 1, true, until).is_err());

    let non_exec = dir.path().join("data");
    std::fs::write(&non_exec, payload).unwrap();
    std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o444)).unwrap();
    let mut non_exec_file = File::open(&non_exec).unwrap();
    assert!(digest_file(&mut non_exec_file, ROLE_BYTES, true, until).is_err());

    // Sparse file one byte above ROLE_BYTES must be rejected before hashing.
    let over = dir.path().join("over-limit");
    {
        let f = File::create(&over).unwrap();
        f.set_len(ROLE_BYTES + 1).unwrap();
        f.set_permissions(std::fs::Permissions::from_mode(0o555))
            .unwrap();
    }
    let mut over_file = File::open(&over).unwrap();
    assert!(digest_file(&mut over_file, ROLE_BYTES, true, until).is_err());
}
