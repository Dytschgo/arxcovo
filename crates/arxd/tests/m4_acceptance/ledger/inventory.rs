use super::*;

#[cfg(test)]
mod inventory_fixtures {
    use super::*;
    use arxd::vm::{Clock, ClockReading, VmController, VmPolicy};
    use std::process::Stdio;

    const UBUNTU_RECIPE: &str = "ubuntu-test-v1";
    const WINDOWS_RECIPE: &str = "3c2fe2069942ce6c6cebe5c3e700e758";

    struct FixedClock;

    impl Clock for FixedClock {
        fn now(&self) -> ClockReading {
            ClockReading {
                utc_ms: 1_800_000_000_000,
                monotonic: std::time::Instant::now(),
            }
        }
    }

    pub(super) struct SeededGolden {
        pub template: Id,
        pub generation: Id,
        pub recipe_digest: Hash,
        pub charge: i64,
        pub dir: PathBuf,
        pub lease: PathBuf,
    }

    pub(super) fn qcow2_unbacked(tag: u8) -> Vec<u8> {
        let mut cluster = vec![0u8; 65_536];
        cluster[0..4].copy_from_slice(b"QFI\xfb");
        cluster[4..8].copy_from_slice(&3u32.to_be_bytes());
        cluster[20..24].copy_from_slice(&16u32.to_be_bytes());
        cluster[24..32].copy_from_slice(&(64 * 1024 * 1024u64).to_be_bytes());
        cluster[96..100].copy_from_slice(&4u32.to_be_bytes());
        cluster[100..104].copy_from_slice(&104u32.to_be_bytes());
        cluster[4096] = tag;
        cluster
    }

    fn sha256(bytes: &[u8]) -> Hash {
        Sha256::digest(bytes).into()
    }

    pub(super) fn open_v16_store() -> (tempfile::TempDir, PathBuf) {
        let dir = private_fixture::private_dir();
        let state = fixture_drive_path(dir.path()).join("state");
        std::fs::create_dir(&state).unwrap();
        fixture_set_owner(&[dir.path(), &state]);
        let controller = VmController::open(&state, VmPolicy::default(), FixedClock).unwrap();
        drop(controller);
        (dir, state)
    }

    struct SeededDiskRows<'a> {
        recipe_id: &'a str,
        guest: i64,
        template: Id,
        generation: Id,
        disk_key: Id,
        vars_key: Id,
        recipe_digest: Hash,
        disk_digest: Hash,
        vars_digest: Hash,
        disk_len: usize,
        vars_len: usize,
        charge: i64,
        root_id: Identity,
        dir_id: Identity,
        disk_id: Identity,
        vars_id: Identity,
        lease_id: Option<Identity>,
    }

    fn insert_seeded_golden_rows(state: &Path, r: &SeededDiskRows<'_>) {
        let db = Connection::open(state.join("activity.sqlite3")).unwrap();
        db.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
        db.execute(
            "INSERT INTO vm_templates(id,guest,recipe_digest,disk_digest,vars_digest,bytes)
             VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                r.template,
                r.guest,
                r.recipe_digest,
                r.disk_digest,
                r.vars_digest,
                r.charge
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO vm_build_intents(id,operation_id,recipe_id,recipe_digest,staging_bytes,template_id,health_verified,state)
             VALUES(?1,NULL,?2,?3,0,?1,1,'sealed')",
            params![r.template, r.recipe_id, r.recipe_digest],
        )
        .unwrap();
        // Insert generation with active=0 first so vm_native_origin trigger
        // accepts native custody, then activate it as the sealed golden.
        db.execute(
            "INSERT INTO vm_generations(id,build_id,vm_id,static_id,generation,active)
             VALUES(?1,?2,NULL,NULL,1,0)",
            params![r.generation, r.template],
        )
        .unwrap();
        db.execute(
            "INSERT INTO vm_artifacts(generation_id,role,object_key,state,volume_id,directory_id,file_id,content_digest,bytes)
             VALUES(?1,'disk',?2,'planned',NULL,NULL,NULL,NULL,NULL),
                   (?1,'vars',?3,'planned',NULL,NULL,NULL,NULL,NULL)",
            params![r.generation, r.disk_key, r.vars_key],
        )
        .unwrap();
        if let Some(lease_id) = &r.lease_id {
            db.execute(
                "INSERT INTO vm_native_generations(generation,host,origin,protocol,volume,production,state,directory,lease,disposal)
                 SELECT ?1,id,'build',1,?2,?3,'bound',?4,?5,NULL FROM vm_state_host WHERE singleton=1",
                params![
                    r.generation,
                    r.root_id.volume,
                    r.root_id.file,
                    r.dir_id.file,
                    lease_id.file
                ],
            )
            .unwrap();
            db.execute(
                "INSERT INTO vm_native_slots(generation,role,object_key,state,file,bytes,content_digest,disposal)
                 VALUES(?1,'disk',?2,'verified',?3,?4,?5,NULL),
                       (?1,'vars',?6,'verified',?7,?8,?9,NULL)",
                params![
                    r.generation,
                    r.disk_key,
                    r.disk_id.file,
                    i64::try_from(r.disk_len).expect("length fits in i64"),
                    r.disk_digest,
                    r.vars_key,
                    r.vars_id.file,
                    i64::try_from(r.vars_len).expect("length fits in i64"),
                    r.vars_digest,
                ],
            )
            .unwrap();
        }
        for (role, key, id, digest, len) in [
            ("disk", r.disk_key, &r.disk_id, r.disk_digest, r.disk_len),
            ("vars", r.vars_key, &r.vars_id, r.vars_digest, r.vars_len),
        ] {
            db.execute(
                "UPDATE vm_artifacts SET state='sealed',volume_id=?3,directory_id=?4,file_id=?5,content_digest=?6,bytes=?7
                 WHERE generation_id=?1 AND role=?8 AND object_key=?2",
                params![
                    r.generation,
                    key,
                    id.volume,
                    r.dir_id.file,
                    id.file,
                    digest,
                    i64::try_from(len).expect("length fits in i64"),
                    role,
                ],
            )
            .unwrap();
        }
        db.execute(
            "UPDATE vm_generations SET active=1 WHERE id=?1",
            [r.generation],
        )
        .unwrap();
    }

    pub(super) fn seed_golden(state: &Path, guest: i64, tag: u8, native: bool) -> SeededGolden {
        let recipe_id = if guest == 1 {
            UBUNTU_RECIPE
        } else {
            WINDOWS_RECIPE
        };
        let template: Id = [tag; 16];
        let generation: Id = [tag.wrapping_add(0x10); 16];
        let disk_key: Id = [tag.wrapping_add(0x20); 16];
        let vars_key: Id = [tag.wrapping_add(0x30); 16];
        let recipe_digest: Hash = [tag.wrapping_add(0x40); 32];

        let gen_dir = state.join(hex::encode(generation));
        std::fs::create_dir(&gen_dir).unwrap();
        fixture_set_owner(&[&gen_dir]);

        let disk_bytes = qcow2_unbacked(tag);
        let vars_bytes = vec![tag; 4096];
        let disk_digest = sha256(&disk_bytes);
        let vars_digest = sha256(&vars_bytes);
        let disk_path = gen_dir.join(format!("disk-{}", hex::encode(disk_key)));
        let vars_path = gen_dir.join(format!("vars-{}", hex::encode(vars_key)));
        std::fs::write(&disk_path, &disk_bytes).unwrap();
        std::fs::write(&vars_path, &vars_bytes).unwrap();
        fixture_set_owner(&[&disk_path, &vars_path]);

        let root_file = open(state, true, FILE_SHARE_READ | FILE_SHARE_WRITE).unwrap();
        let root_id = identity(root_file.as_raw_handle(), true).unwrap();
        let dir_file = open(&gen_dir, true, FILE_SHARE_READ | FILE_SHARE_WRITE).unwrap();
        let dir_id = identity(dir_file.as_raw_handle(), true).unwrap();
        let disk_file = open(&disk_path, false, FILE_SHARE_READ).unwrap();
        let disk_id = identity(disk_file.as_raw_handle(), false).unwrap();
        let vars_file = open(&vars_path, false, FILE_SHARE_READ).unwrap();
        let vars_id = identity(vars_file.as_raw_handle(), false).unwrap();
        drop((root_file, dir_file, disk_file, vars_file));

        let lease_path = gen_dir.join(GENERATION_LEASE);
        let lease_id = if native {
            std::fs::write(&lease_path, b"").unwrap();
            fixture_set_owner(&[&lease_path]);
            let lease_file = open(&lease_path, false, FILE_SHARE_READ).unwrap();
            let id = identity(lease_file.as_raw_handle(), false).unwrap();
            drop(lease_file);
            Some(id)
        } else {
            None
        };

        let charge = i64::try_from(disk_bytes.len() + vars_bytes.len()).unwrap();
        insert_seeded_golden_rows(
            state,
            &SeededDiskRows {
                recipe_id,
                guest,
                template,
                generation,
                disk_key,
                vars_key,
                recipe_digest,
                disk_digest,
                vars_digest,
                disk_len: disk_bytes.len(),
                vars_len: vars_bytes.len(),
                charge,
                root_id,
                dir_id,
                disk_id,
                vars_id,
                lease_id,
            },
        );

        SeededGolden {
            template,
            generation,
            recipe_digest,
            charge,
            dir: gen_dir,
            lease: lease_path,
        }
    }

    pub(super) fn recipes_for(ubuntu: &SeededGolden, windows: &SeededGolden) -> (String, String) {
        (
            hex::encode(ubuntu.recipe_digest),
            hex::encode(windows.recipe_digest),
        )
    }

    pub(super) fn run_icacls(args: &[&std::ffi::OsStr]) {
        let status = std::process::Command::new("icacls")
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "icacls failed");
    }

    pub(super) fn restore_private_acl(path: &Path) {
        run_icacls(&[path.as_os_str(), std::ffi::OsStr::new("/reset")]);
        fixture_set_owner(&[path]);
    }
}

#[test]
fn native_two_golden_inventory_accepts_exact_layout_and_counts_leases_separately() {
    use inventory_fixtures::*;

    let (_root, state) = open_v16_store();
    let ubuntu = seed_golden(&state, 1, 0x11, true);
    let windows = seed_golden(&state, 2, 0x22, true);
    let (u_pin, w_pin) = recipes_for(&ubuntu, &windows);
    let recipes = [
        ("ubuntu-test-v1", u_pin.as_str()),
        ("3c2fe2069942ce6c6cebe5c3e700e758", w_pin.as_str()),
    ];

    assert_eq!(Ledger::preflight(&state, recipes), Ok(()));

    let expected = fixture_expected_store(&state);
    let live = LiveLedger::open(&state, &expected).unwrap();
    let summary = live
        .read(|ledger| {
            let (u_pair, u_charge) =
                ledger.golden(ubuntu.template, recipes[0].0, recipes[0].1, 1)?;
            let (w_pair, w_charge) =
                ledger.golden(windows.template, recipes[1].0, recipes[1].1, 2)?;
            assert_eq!(u_charge, ubuntu.charge);
            assert_eq!(w_charge, windows.charge);
            Ledger::distinct(&u_pair, &w_pair)?;
            ledger.inspect(&u_pair, None, true)?;
            ledger.inspect(&w_pair, None, true)?;
            ledger.quiet()?;
            let summary = ledger.inventory(&[&u_pair, &w_pair])?;
            assert_eq!(ledger.aggregate()?, u_charge + w_charge);
            Ok(summary)
        })
        .unwrap();
    assert_eq!(
        summary,
        InventorySummary {
            generations: 2,
            artifacts: 4,
            leases: 2,
        }
    );
    drop(live);

    // Populated two-golden store must still reject old, zero, and newer schema
    // versions without mutating the database bytes.
    let db_path = state.join("activity.sqlite3");
    let current = built_vm_schema_version().unwrap();
    for unsupported in [0, current - 1, current + 1] {
        let db = Connection::open(&db_path).unwrap();
        db.pragma_update(None, "user_version", unsupported).unwrap();
        drop(db);
        let bytes = std::fs::read(&db_path).unwrap();
        assert_eq!(
            Ledger::preflight(&state, recipes),
            Err(Failure::Check("ledger_version"))
        );
        assert_eq!(std::fs::read(&db_path).unwrap(), bytes);
    }
    let db = Connection::open(&db_path).unwrap();
    db.pragma_update(None, "user_version", current).unwrap();
    drop(db);
    assert_eq!(Ledger::preflight(&state, recipes), Ok(()));
}

fn create_retired_pair_residue(state: &Path) -> (Id, PathBuf, PathBuf, PathBuf, PathBuf, Pair) {
    let retired_gen: Id = [0x99; 16];
    let retired_disk_key: Id = [0x9a; 16];
    let retired_vars_key: Id = [0x9b; 16];
    let retired_dir = state.join(hex::encode(retired_gen));
    std::fs::create_dir(&retired_dir).unwrap();
    fixture_set_owner(&[&retired_dir]);
    let retired_lease = retired_dir.join(GENERATION_LEASE);
    let retired_disk = retired_dir.join(format!("disk-{}", hex::encode(retired_disk_key)));
    let retired_vars = retired_dir.join(format!("vars-{}", hex::encode(retired_vars_key)));
    std::fs::write(&retired_lease, b"").unwrap();
    std::fs::write(&retired_disk, b"retired-disk").unwrap();
    std::fs::write(&retired_vars, b"retired-vars").unwrap();
    fixture_set_owner(&[&retired_lease, &retired_disk, &retired_vars]);
    let rdir_id = identity(
        open(&retired_dir, true, FILE_SHARE_READ | FILE_SHARE_WRITE)
            .unwrap()
            .as_raw_handle(),
        true,
    )
    .unwrap();
    let rdisk_id = identity(
        open(&retired_disk, false, FILE_SHARE_READ)
            .unwrap()
            .as_raw_handle(),
        false,
    )
    .unwrap();
    let rvars_id = identity(
        open(&retired_vars, false, FILE_SHARE_READ)
            .unwrap()
            .as_raw_handle(),
        false,
    )
    .unwrap();
    let retired_pair: Pair = [
        Leaf {
            generation: retired_gen,
            role: "disk",
            key: retired_disk_key,
            volume: rdisk_id.volume,
            directory: rdir_id.file,
            file: rdisk_id.file,
            digest: None,
            bytes: None,
        },
        Leaf {
            generation: retired_gen,
            role: "vars",
            key: retired_vars_key,
            volume: rvars_id.volume,
            directory: rdir_id.file,
            file: rvars_id.file,
            digest: None,
            bytes: None,
        },
    ];
    (
        retired_gen,
        retired_dir,
        retired_lease,
        retired_disk,
        retired_vars,
        retired_pair,
    )
}

fn assert_retired_generation_residue_refused(
    state: &Path,
    ubuntu_template: Id,
    recipes: [(&str, &str); 2],
    load_pairs: &impl Fn(&Ledger) -> (Pair, Pair),
) {
    let (retired_gen, retired_dir, retired_lease, retired_disk, retired_vars, retired_pair) =
        create_retired_pair_residue(state);

    // While vm_generations still holds the row, gone() reports false (pending sweep).
    let db = Connection::open(state.join("activity.sqlite3")).unwrap();
    db.execute(
        "INSERT INTO vm_generations(id,build_id,vm_id,static_id,generation,active)
         VALUES(?1,?2,NULL,NULL,2,0)",
        params![retired_gen, ubuntu_template],
    )
    .unwrap();
    drop(db);
    let ledger = Ledger::open(state).unwrap();
    assert_eq!(ledger.gone(&retired_pair), Ok(false));
    let (u, w) = load_pairs(&ledger);
    assert_eq!(
        ledger.inventory(&[&u, &w]),
        Err(Failure::Check("generation_inventory"))
    );
    drop(ledger);

    // Once the ledger row is retired, remaining lease, media, or empty dir MUST fail.
    let db = Connection::open(state.join("activity.sqlite3")).unwrap();
    db.execute("DELETE FROM vm_generations WHERE id=?1", [retired_gen])
        .unwrap();
    drop(db);
    let ledger = Ledger::open(state).unwrap();
    assert_eq!(
        ledger.gone(&retired_pair),
        Err(Failure::Check("retired_lease_still_present"))
    );
    let (u, w) = load_pairs(&ledger);
    assert_eq!(
        ledger.inventory(&[&u, &w]),
        Err(Failure::Check("unattributed_media"))
    );
    std::fs::remove_file(&retired_lease).unwrap();
    assert_eq!(
        ledger.gone(&retired_pair),
        Err(Failure::Check("retired_media_still_present"))
    );
    std::fs::remove_file(&retired_disk).unwrap();
    std::fs::remove_file(&retired_vars).unwrap();
    assert_eq!(
        ledger.gone(&retired_pair),
        Err(Failure::Check("retired_directory_still_present"))
    );
    assert_eq!(
        ledger.inventory(&[&u, &w]),
        Err(Failure::Check("unattributed_media"))
    );
    std::fs::remove_dir(&retired_dir).unwrap();
    assert_eq!(ledger.gone(&retired_pair), Ok(true));
    assert_eq!(
        ledger.inventory(&[&u, &w]),
        Ok(InventorySummary {
            generations: 2,
            artifacts: 4,
            leases: 2,
        })
    );
    drop(ledger);
    assert_eq!(Ledger::preflight(state, recipes), Ok(()));
}

#[test]
fn native_inventory_refuses_extras_empty_dirs_lease_only_dirs_and_retired_residue() {
    use inventory_fixtures::*;

    let (_root, state) = open_v16_store();
    let ubuntu = seed_golden(&state, 1, 0x31, true);
    let windows = seed_golden(&state, 2, 0x42, true);
    let (u_pin, w_pin) = recipes_for(&ubuntu, &windows);
    let recipes = [
        ("ubuntu-test-v1", u_pin.as_str()),
        ("3c2fe2069942ce6c6cebe5c3e700e758", w_pin.as_str()),
    ];
    let load_pairs = |ledger: &Ledger| {
        let (u, _) = ledger
            .golden(ubuntu.template, recipes[0].0, recipes[0].1, 1)
            .unwrap();
        let (w, _) = ledger
            .golden(windows.template, recipes[1].0, recipes[1].1, 2)
            .unwrap();
        (u, w)
    };
    assert_eq!(Ledger::preflight(&state, recipes), Ok(()));

    // 1. Extra root file.
    let stray = state.join("stray.tmp");
    std::fs::write(&stray, b"extra").unwrap();
    assert_eq!(
        Ledger::preflight(&state, recipes),
        Err(Failure::Check("unattributed_media"))
    );
    std::fs::remove_file(&stray).unwrap();

    // 2. Activity sidecars refused by both startup preflight and inventory.
    for suffix in ["-journal", "-wal", "-shm"] {
        let ledger = Ledger::open(&state).unwrap();
        let (u, w) = load_pairs(&ledger);
        let sidecar = state.join(format!("activity.sqlite3{suffix}"));
        std::fs::write(&sidecar, b"sidecar").unwrap();
        assert_eq!(
            Ledger::preflight(&state, recipes),
            Err(Failure::Check("unsettled_startup_ledger"))
        );
        assert_eq!(
            ledger.inventory(&[&u, &w]),
            Err(Failure::Check("unsettled_ledger_sidecar"))
        );
        drop(ledger);
        std::fs::remove_file(&sidecar).unwrap();
    }

    // 3. Empty extra 32-hex directory and lease-only 32-hex directory: never waived.
    let extra_dir = state.join("bb".repeat(16));
    std::fs::create_dir(&extra_dir).unwrap();
    fixture_set_owner(&[&extra_dir]);
    assert_eq!(
        Ledger::preflight(&state, recipes),
        Err(Failure::Check("unattributed_media"))
    );
    let extra_lease = extra_dir.join(GENERATION_LEASE);
    std::fs::write(&extra_lease, b"").unwrap();
    fixture_set_owner(&[&extra_lease]);
    assert_eq!(
        Ledger::preflight(&state, recipes),
        Err(Failure::Check("unattributed_media"))
    );
    std::fs::remove_file(&extra_lease).unwrap();
    std::fs::remove_dir(&extra_dir).unwrap();

    // 4. Extra sibling inside a golden generation directory.
    let extra_seed = ubuntu.dir.join(format!("seed-{}", "cc".repeat(16)));
    std::fs::write(&extra_seed, b"transient").unwrap();
    assert_eq!(
        Ledger::preflight(&state, recipes),
        Err(Failure::Check("unattributed_media"))
    );
    std::fs::remove_file(&extra_seed).unwrap();

    // 5. Retired generation lifecycle: directory, lease, and media residue all refused.
    assert_retired_generation_residue_refused(&state, ubuntu.template, recipes, &load_pairs);
}

fn assert_lease_handle_and_acl_refusals(
    state: &Path,
    ubuntu: &inventory_fixtures::SeededGolden,
    recipes: [(&str, &str); 2],
) {
    use inventory_fixtures::*;
    let expected_ok = || assert_eq!(Ledger::preflight(state, recipes), Ok(()));

    // 1. Locked lease (exact runtime ProductionWorkspace lock mode).
    {
        let held = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&ubuntu.lease)
            .unwrap();
        held.try_lock().unwrap();
        assert_eq!(
            Ledger::preflight(state, recipes),
            Err(Failure::Check("native_lease_busy"))
        );
        held.unlock().unwrap();
    }
    expected_ok();

    // 2. Open (unlocked) reader handle on the lease.
    {
        let reader = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&ubuntu.lease)
            .unwrap();
        assert_eq!(
            Ledger::preflight(state, recipes),
            Err(Failure::Check("native_lease_busy"))
        );
        drop(reader);
    }
    expected_ok();

    // 3. Open (unlocked) writer handle on the lease.
    {
        let writer = OpenOptions::new()
            .write(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&ubuntu.lease)
            .unwrap();
        assert_eq!(
            Ledger::preflight(state, recipes),
            Err(Failure::Check("native_lease_busy"))
        );
        drop(writer);
    }
    expected_ok();

    // 4. Nonprivate ACL (Everyone read, then world-writable).
    run_icacls(&[
        ubuntu.lease.as_os_str(),
        std::ffi::OsStr::new("/grant"),
        std::ffi::OsStr::new("*S-1-1-0:(R)"),
    ]);
    assert_eq!(
        Ledger::preflight(state, recipes),
        Err(Failure::Check("native_lease_acl"))
    );
    run_icacls(&[
        ubuntu.lease.as_os_str(),
        std::ffi::OsStr::new("/grant"),
        std::ffi::OsStr::new("*S-1-1-0:(M)"),
    ]);
    assert_eq!(
        Ledger::preflight(state, recipes),
        Err(Failure::Check("native_lease_acl"))
    );
    restore_private_acl(&ubuntu.lease);
    expected_ok();

    // 4b. Nonprivate ACL on the generation directory itself (non-inheriting
    // grant so ubuntu.lease stays private and only generation_directory_acl trips).
    run_icacls(&[
        ubuntu.dir.as_os_str(),
        std::ffi::OsStr::new("/grant"),
        std::ffi::OsStr::new("*S-1-1-0:(R)"),
    ]);
    assert_eq!(
        Ledger::preflight(state, recipes),
        Err(Failure::Check("generation_directory_acl"))
    );
    restore_private_acl(&ubuntu.dir);
    expected_ok();
}

fn assert_lease_reparse_and_identity_refusals(
    outer: &Path,
    state: &Path,
    ubuntu: &inventory_fixtures::SeededGolden,
    recipes: [(&str, &str); 2],
) {
    let expected_ok = || assert_eq!(Ledger::preflight(state, recipes), Ok(()));

    // 8. Missing lease, then reparse point lease, then wrong-identity recreated lease.
    let saved_lease = fixture_drive_path(outer).join("saved-ubuntu-lease");
    std::fs::rename(&ubuntu.lease, &saved_lease).unwrap();
    assert_eq!(
        Ledger::preflight(state, recipes),
        Err(Failure::Check("native_lease_missing"))
    );

    let junction_target = fixture_drive_path(outer).join("junction-target");
    std::fs::create_dir(&junction_target).unwrap();
    assert!(
        std::process::Command::new("cmd")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(&ubuntu.lease)
            .arg(&junction_target)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(
        Ledger::preflight(state, recipes),
        Err(Failure::Check("native_lease_reparse"))
    );
    std::fs::remove_dir(&ubuntu.lease).unwrap();
    std::fs::remove_dir(&junction_target).unwrap();

    // Fresh empty private lease with a different NTFS file ID.
    std::fs::write(&ubuntu.lease, b"").unwrap();
    fixture_set_owner(&[&ubuntu.lease]);
    assert_eq!(
        Ledger::preflight(state, recipes),
        Err(Failure::Check("native_lease_identity"))
    );
    std::fs::remove_file(&ubuntu.lease).unwrap();

    // Restore original lease handle/file ID by moving back.
    std::fs::rename(&saved_lease, &ubuntu.lease).unwrap();
    expected_ok();

    // 9. Reparse point on the generation directory itself.
    let moved_gen = fixture_drive_path(outer).join("moved-gen");
    std::fs::rename(&ubuntu.dir, &moved_gen).unwrap();
    assert!(
        std::process::Command::new("cmd")
            .args(["/D", "/C", "mklink", "/J"])
            .arg(&ubuntu.dir)
            .arg(&moved_gen)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    assert!(Ledger::preflight(state, recipes).is_err());
    std::fs::remove_dir(&ubuntu.dir).unwrap();
    std::fs::rename(&moved_gen, &ubuntu.dir).unwrap();
    expected_ok();
}

fn assert_native_custody_scope_refusals(
    state: &Path,
    ubuntu: &inventory_fixtures::SeededGolden,
    windows: &inventory_fixtures::SeededGolden,
    recipes: [(&str, &str); 2],
) {
    use inventory_fixtures::*;
    // 10. Wrong volume / production / directory / lease binding in vm_native_generations
    // and unsettled disposal checkpoint.
    let db_path = state.join("activity.sqlite3");
    let db = Connection::open(&db_path).unwrap();
    // Simulate a native generation whose disposal checkpoint is unsettled.
    db.execute(
        "UPDATE vm_native_slots SET disposal='absent' WHERE generation=?1",
        [ubuntu.generation],
    )
    .unwrap();
    db.execute(
        "UPDATE vm_native_generations SET disposal='lease' WHERE generation=?1",
        [ubuntu.generation],
    )
    .unwrap();
    drop(db);
    assert_eq!(
        Ledger::preflight(state, recipes),
        Err(Failure::Check("ledger_not_isolated"))
    );
    let ledger = Ledger::open(state).unwrap();
    let (u_pair, _) = ledger
        .golden(ubuntu.template, recipes[0].0, recipes[0].1, 1)
        .unwrap();
    let (w_pair, _) = ledger
        .golden(windows.template, recipes[1].0, recipes[1].1, 2)
        .unwrap();
    assert_eq!(
        ledger.inventory(&[&u_pair, &w_pair]),
        Err(Failure::Check("native_custody_scope"))
    );
    drop(ledger);
    let db = Connection::open(&db_path).unwrap();
    db.execute(
        "UPDATE vm_native_generations SET disposal=NULL WHERE generation=?1",
        [ubuntu.generation],
    )
    .unwrap();
    db.execute(
        "UPDATE vm_native_slots SET disposal=NULL WHERE generation=?1",
        [ubuntu.generation],
    )
    .unwrap();
    drop(db);
    assert_eq!(Ledger::preflight(state, recipes), Ok(()));

    // Wrong production root binding in a separate native store.
    let (outer2, bad_scope_state) = open_v16_store();
    let bad_u = seed_golden(&bad_scope_state, 1, 0xb1, true);
    let bad_w = seed_golden(&bad_scope_state, 2, 0xb2, true);
    let (bad_ubuntu_pin, bad_win_pin) = recipes_for(&bad_u, &bad_w);
    let bad_recipes = [
        ("ubuntu-test-v1", bad_ubuntu_pin.as_str()),
        ("3c2fe2069942ce6c6cebe5c3e700e758", bad_win_pin.as_str()),
    ];
    assert_eq!(Ledger::preflight(&bad_scope_state, bad_recipes), Ok(()));
    let moved_state = fixture_drive_path(outer2.path()).join("state-relocated");
    // Copying the store into a new directory changes the production root file ID,
    // which vm_native_generations.production pins.
    std::fs::create_dir(&moved_state).unwrap();
    fixture_set_owner(&[&moved_state]);
    std::fs::copy(
        bad_scope_state.join("activity.sqlite3"),
        moved_state.join("activity.sqlite3"),
    )
    .unwrap();
    std::fs::rename(&bad_u.dir, moved_state.join(hex::encode(bad_u.generation))).unwrap();
    std::fs::rename(&bad_w.dir, moved_state.join(hex::encode(bad_w.generation))).unwrap();
    assert_eq!(
        Ledger::preflight(&moved_state, bad_recipes),
        Err(Failure::Check("native_custody_scope"))
    );
}

#[test]
fn native_inventory_refuses_every_invalid_or_busy_lease_substitution() {
    use inventory_fixtures::*;

    let (outer, state) = open_v16_store();
    let ubuntu = seed_golden(&state, 1, 0x51, true);
    let windows = seed_golden(&state, 2, 0x62, true);
    let (u_pin, w_pin) = recipes_for(&ubuntu, &windows);
    let recipes = [
        ("ubuntu-test-v1", u_pin.as_str()),
        ("3c2fe2069942ce6c6cebe5c3e700e758", w_pin.as_str()),
    ];
    let expected_ok = || assert_eq!(Ledger::preflight(&state, recipes), Ok(()));
    expected_ok();
    assert_lease_handle_and_acl_refusals(&state, &ubuntu, recipes);

    // 5. Populated (non-zero length) lease keeping the exact same file ID and ACL.
    {
        let mut f = OpenOptions::new().write(true).open(&ubuntu.lease).unwrap();
        std::io::Write::write_all(&mut f, b"x").unwrap();
        f.sync_all().unwrap();
    }
    assert_eq!(
        Ledger::preflight(&state, recipes),
        Err(Failure::Check("native_lease_length"))
    );
    {
        let f = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&ubuntu.lease)
            .unwrap();
        f.sync_all().unwrap();
    }
    expected_ok();

    // 6. Hard-linked lease (NumberOfLinks == 2, same file ID, zero length, private ACL).
    let sibling_link = fixture_drive_path(outer.path()).join("lease-hardlink");
    std::fs::hard_link(&ubuntu.lease, &sibling_link).unwrap();
    assert_eq!(
        Ledger::preflight(&state, recipes),
        Err(Failure::Check("native_lease_links"))
    );
    std::fs::remove_file(&sibling_link).unwrap();
    expected_ok();

    // 7. Case-changed lease (in-place rename preserves file ID, zero length, ACL, 1 link).
    let wrong_case = ubuntu.dir.join("Generation.Lease");
    std::fs::rename(&ubuntu.lease, &wrong_case).unwrap();
    {
        let f = open(&wrong_case, false, FILE_SHARE_READ).unwrap();
        assert!(has_exact_leaf(&f, "Generation.Lease"));
    }
    assert_eq!(
        Ledger::preflight(&state, recipes),
        Err(Failure::Check("native_lease_case"))
    );
    std::fs::rename(&wrong_case, &ubuntu.lease).unwrap();
    expected_ok();

    assert_lease_reparse_and_identity_refusals(outer.path(), &state, &ubuntu, recipes);
    assert_native_custody_scope_refusals(&state, &ubuntu, &windows, recipes);
}

#[test]
fn historic_goldens_are_separated_from_native_custody_and_never_bound_silently() {
    use inventory_fixtures::*;

    let (_root, state) = open_v16_store();
    let ubuntu = seed_golden(&state, 1, 0x71, false);
    let windows = seed_golden(&state, 2, 0x82, false);
    let (u_pin, w_pin) = recipes_for(&ubuntu, &windows);
    let recipes = [
        ("ubuntu-test-v1", u_pin.as_str()),
        ("3c2fe2069942ce6c6cebe5c3e700e758", w_pin.as_str()),
    ];
    let db_path = state.join("activity.sqlite3");
    let before_bytes = std::fs::read(&db_path).unwrap();

    // Historic layout MUST fail native preflight and native inventory without
    // modifying the database (never silently binds).
    assert_eq!(
        Ledger::preflight(&state, recipes),
        Err(Failure::Check("historic_golden_not_native"))
    );
    let ledger = Ledger::open(&state).unwrap();
    let (u_pair, _) = ledger
        .golden(ubuntu.template, recipes[0].0, recipes[0].1, 1)
        .unwrap();
    let (w_pair, _) = ledger
        .golden(windows.template, recipes[1].0, recipes[1].1, 2)
        .unwrap();
    assert_eq!(
        ledger.inventory(&[&u_pair, &w_pair]),
        Err(Failure::Check("historic_golden_not_native"))
    );
    drop(ledger);
    assert_eq!(std::fs::read(&db_path).unwrap(), before_bytes);

    // Explicit historic observation contract accepts the old layout with 0 leases.
    assert_eq!(
        Ledger::observe_historic_preflight(&state, recipes),
        Ok(InventorySummary {
            generations: 2,
            artifacts: 4,
            leases: 0,
        })
    );

    // Historic observation still enforces exact directory set and forbids leases.
    let stray_dir = state.join("dd".repeat(16));
    std::fs::create_dir(&stray_dir).unwrap();
    assert_eq!(
        Ledger::observe_historic_preflight(&state, recipes),
        Err(Failure::Check("unattributed_media"))
    );
    std::fs::remove_dir(&stray_dir).unwrap();

    std::fs::write(&ubuntu.lease, b"").unwrap();
    assert_eq!(
        Ledger::observe_historic_preflight(&state, recipes),
        Err(Failure::Check("unattributed_media"))
    );
    std::fs::remove_file(&ubuntu.lease).unwrap();
    assert!(Ledger::observe_historic_preflight(&state, recipes).is_ok());

    // Mixed store (one native golden + one historic golden) is refused under
    // BOTH native and historic contracts.
    let (_root2, mixed) = open_v16_store();
    let u_native = seed_golden(&mixed, 1, 0x91, true);
    let w_historic = seed_golden(&mixed, 2, 0xa2, false);
    let (mixed_ubuntu_pin, mixed_win_pin) = recipes_for(&u_native, &w_historic);
    let mixed_recipes = [
        ("ubuntu-test-v1", mixed_ubuntu_pin.as_str()),
        ("3c2fe2069942ce6c6cebe5c3e700e758", mixed_win_pin.as_str()),
    ];
    assert_eq!(
        Ledger::preflight(&mixed, mixed_recipes),
        Err(Failure::Check("historic_golden_not_native"))
    );
    assert_eq!(
        Ledger::observe_historic_preflight(&mixed, mixed_recipes),
        Err(Failure::Check("native_golden_in_historic_scan"))
    );
}
