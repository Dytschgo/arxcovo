use super::*;

#[tokio::test]
async fn helper_release_retains_writer_exclusion_and_rejects_dropped_custody() {
    let temp = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let (_production, ws, _, _) = held_test_workspace(temp.path(), [1; 16]);
    let slot = pair(ws.binding().generation).disk;
    let path = slot_path(&ws.root.path, slot);
    std::fs::write(path.as_str(), b"helper result").unwrap();
    let pin = PathPin::open(&path, false, true).unwrap();
    let observed = || StopEvidence {
        process_exited: true,
        job_empty: true,
        workers_joined: true,
        guest_shutdown: true,
        clean_process_exit: true,
        ..StopEvidence::default()
    };
    let custody = WorkspaceCustody::production(&ws.root, &ws.lease).unwrap();
    let inputs = [(ArtifactRole::Staging, pin.identity)];
    let targets = ReleaseTargets::Helper {
        kind: PlanKind::Mutate,
        inputs: inputs.to_vec(),
    };
    let pins: std::sync::Arc<[PathPin]> = vec![pin].into();
    assert!(
        ReleasedGeneration::checked(
            ws.binding(),
            targets.clone(),
            custody,
            (pins.clone(), vec![]),
        )
        .is_none()
    );
    let other_path = ws.root.path.join("unrelated").unwrap();
    std::fs::write(other_path.as_str(), b"another object").unwrap();
    let other = PathPin::open(&other_path, false, false).unwrap();
    assert!(
        ReleasedGeneration::checked(
            ws.binding(),
            targets.clone(),
            custody,
            (pins.clone(), vec![other.leaf]),
        )
        .is_none()
    );

    let writers = || std::fs::OpenOptions::new().write(true).open(path.as_str());
    let open_writer = writers().unwrap();
    let take_custody = || {
        let pins = pins.clone();
        move || Ok((pins.clone(), vec![pins[0].reopen_without_writer()?]))
    };
    let deadline = || tokio::time::Instant::now() + Duration::from_secs(5);
    let (disposition, held) =
        finish_release_held(observed(), deadline(), take_custody(), || true).await;
    assert_eq!(disposition, StopDisposition::ChargedQuarantine);
    assert!(held.is_none());
    drop(open_writer);
    let (disposition, held) =
        finish_release_held(observed(), deadline(), take_custody(), || true).await;
    assert_eq!(disposition, StopDisposition::CleanRelease);
    let proof = ReleasedGeneration::checked(ws.binding(), targets, custody, held.unwrap()).unwrap();
    assert!(proof.matches_helper(ws.binding(), PlanKind::Mutate, &inputs));
    let mut different = ws.binding();
    different.generation = [2; 16];
    assert!(!proof.matches_helper(different, PlanKind::Mutate, &inputs));
    assert!(!proof.matches_helper(ws.binding(), PlanKind::InspectWritable, &inputs));
    assert!(writers().is_err());
    drop(proof);
    assert!(writers().is_ok());
}

#[test]
fn hold_workspace_enforces_exact_names_ids_acls_and_exclusive_lease() {
    let temp = tempfile::tempdir().unwrap();
    let (production, held, owner_data, owner) = held_test_workspace(temp.path(), [0xab; 16]);
    let expected = held.binding();
    let acquire = |binding| hold_workspace_under(&production, sid_ptr(&owner_data), binding);
    assert!(acquire(expected).is_err(), "second lock must be refused");
    let directory = held.root.path.clone();
    let lease = directory.join(GENERATION_LEASE).unwrap();
    drop(held);
    assert_eq!(acquire(expected).unwrap().binding(), expected);
    let different_file = |mut id: FileIdentity| {
        id.file[0] ^= 1;
        id
    };
    for wrong in [
        WorkspaceBinding {
            generation: [0; 16],
            ..expected
        },
        WorkspaceBinding {
            generation: [0xef; 16],
            ..expected
        },
        WorkspaceBinding {
            production: identity(7),
            ..expected
        },
        WorkspaceBinding {
            workspace: different_file(expected.workspace),
            ..expected
        },
        WorkspaceBinding {
            lease: different_file(expected.lease),
            ..expected
        },
    ] {
        assert!(acquire(wrong).is_err(), "{wrong:?}");
    }

    std::fs::write(lease.as_str(), [1]).unwrap();
    assert!(acquire(expected).is_err(), "populated lease");
    std::fs::write(lease.as_str(), []).unwrap();
    let other_name = directory.join("Generation.LEASE").unwrap();
    let intermediate = directory.join("temporary").unwrap();
    std::fs::rename(lease.as_str(), intermediate.as_str()).unwrap();
    assert!(acquire(expected).is_err(), "missing lease");
    std::fs::rename(intermediate.as_str(), other_name.as_str()).unwrap();
    assert!(acquire(expected).is_err(), "case-changed lease");
    std::fs::rename(other_name.as_str(), intermediate.as_str()).unwrap();
    let new_lease = create_file_sddl(
        &directory,
        GENERATION_LEASE,
        &format!("O:{owner}D:P(A;;FA;;;{owner})"),
    );
    assert!(acquire(expected).is_err(), "substituted lease");
    let new_binding = fixture_binding(&production, expected.generation, &directory, &new_lease);
    let alias = directory.join("lease-link").unwrap();
    std::fs::hard_link(new_lease.as_str(), alias.as_str()).unwrap();
    assert!(acquire(new_binding).is_err(), "hard-linked lease");
    std::fs::remove_file(alias.as_str()).unwrap();
    assert_eq!(acquire(new_binding).unwrap().binding(), new_binding);

    // Seed the next controls before pinning their parent. Windows refuses
    // a directory rename while its parent is pinned without delete sharing.
    let production_path = production.path.clone();
    drop(production);
    let parent = Path::new(production_path.as_str());
    let uppercase_generation = [0xac; 16];
    let uppercase = create_dir_sddl(
        parent,
        &hex::encode_upper(uppercase_generation),
        &format!("O:{owner}D:P(A;OICI;FA;;;{owner})"),
    );
    let uppercase_lease = create_file_sddl(
        &uppercase,
        GENERATION_LEASE,
        &format!("O:{owner}D:P(A;;FA;;;{owner})"),
    );
    let shared_generation = [0xad; 16];
    let shared = create_dir_sddl(
        parent,
        &hex::encode(shared_generation),
        &format!("O:{owner}D:P(A;OICI;FA;;;{owner})(A;OICI;FR;;;WD)"),
    );
    let shared_lease = create_file_sddl(
        &shared,
        GENERATION_LEASE,
        &format!("O:{owner}D:P(A;;FA;;;{owner})"),
    );
    let production = PathPin::open(&production_path, true, false).unwrap();
    let acquire = |binding| hold_workspace_under(&production, sid_ptr(&owner_data), binding);
    let uppercase_binding = fixture_binding(
        &production,
        uppercase_generation,
        &uppercase,
        &uppercase_lease,
    );
    assert!(
        acquire(uppercase_binding).is_err(),
        "case-changed directory"
    );
    let shared_binding = fixture_binding(&production, shared_generation, &shared, &shared_lease);
    assert!(acquire(shared_binding).is_err(), "non-private directory");
}

#[test]
fn hold_workspace_refuses_a_non_private_lease_in_a_private_directory() {
    let temp = tempfile::tempdir().unwrap();
    let (production, held, owner_data, owner) = held_test_workspace(temp.path(), [0xcd; 16]);
    let generation = held.binding().generation;
    let directory = held.root.path.clone();
    drop(held);
    std::fs::remove_file(directory.join(GENERATION_LEASE).unwrap().as_str()).unwrap();
    let path = create_file_sddl(
        &directory,
        GENERATION_LEASE,
        &format!("O:{owner}D:P(A;;FA;;;{owner})(A;;FR;;;WD)"),
    );
    let expected = fixture_binding(&production, generation, &directory, &path);
    assert!(hold_workspace_under(&production, sid_ptr(&owner_data), expected).is_err());
}

#[test]
fn both_reserved_slots_must_match_the_workspace_generation() {
    let workspace = workspace();
    assert_eq!(check_pair(workspace, pair(workspace.generation)), Ok(()));
    let mut overlay = pair(workspace.generation);
    overlay.disk.role = "verification_overlay";
    assert_eq!(check_pair(workspace, overlay), Ok(()));
    assert_eq!(
        check_pair(workspace, pair([4; 16])),
        Err(NativeRefusal::PathCustodyUnverified)
    );
    let mut mixed = pair(workspace.generation);
    mixed.vars.generation = [4; 16];
    assert_eq!(
        check_pair(workspace, mixed),
        Err(NativeRefusal::PathCustodyUnverified)
    );
    let mut bad_disk_role = pair(workspace.generation);
    bad_disk_role.disk.role = "seed";
    assert_eq!(
        check_pair(workspace, bad_disk_role),
        Err(NativeRefusal::PathCustodyUnverified)
    );
    let mut bad_vars_role = pair(workspace.generation);
    bad_vars_role.vars.role = "disk";
    assert_eq!(
        check_pair(workspace, bad_vars_role),
        Err(NativeRefusal::PathCustodyUnverified)
    );
    let mut same_key = pair(workspace.generation);
    same_key.vars.key = same_key.disk.key;
    assert_eq!(
        check_pair(workspace, same_key),
        Err(NativeRefusal::PathCustodyUnverified)
    );
}

#[test]
fn pair_ids_maps_boot_and_installer_roles_and_rejects_mismatches() {
    let temp = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let root = local(temp.path().to_str().unwrap()).unwrap();
    let header = unbacked_qcow2_header(1 << 30);
    let serial = SerialName::generate().unwrap();
    let slots = pair([1; 16]);
    let qemu = synthetic_artifact(ArtifactRole::Qemu, root.join("qemu.exe").unwrap(), 10);
    let data = synthetic_artifact(ArtifactRole::Data, root.join("share").unwrap(), 11);
    let firmware = synthetic_artifact(
        ArtifactRole::FirmwareCode,
        root.join("OVMF_CODE.fd").unwrap(),
        12,
    );

    // 1. Installed Boot -> GuestDisk + Vars.
    let boot_disk = synthetic_artifact(ArtifactRole::GuestDisk, slot_path(&root, slots.disk), 21);
    let boot_vars = synthetic_artifact(ArtifactRole::Vars, slot_path(&root, slots.vars), 22);
    let boot_recipe = BootRecipe {
        image: &qemu,
        data: &data,
        firmware: &firmware,
        vars: &boot_vars,
        disk: &boot_disk,
        disk_header: &header,
        backing: None,
        backing_header: None,
        serial: &serial,
        boot: BootPurpose::Installed,
        ram_mib: 1024,
        vcpus: 2,
    };
    let boot_plan = boot_recipe.plan().unwrap();
    assert_eq!(
        pair_ids(&boot_plan, &root, slots),
        Ok([identity(21), identity(22)])
    );

    // Wrong slot path (different key) is refused.
    let mut wrong_disk = slots;
    wrong_disk.disk.key = [9; 16];
    assert_eq!(
        pair_ids(&boot_plan, &root, wrong_disk),
        Err(NativeRefusal::PathCustodyUnverified)
    );
    let mut wrong_vars = slots;
    wrong_vars.vars.key = [9; 16];
    assert_eq!(
        pair_ids(&boot_plan, &root, wrong_vars),
        Err(NativeRefusal::PathCustodyUnverified)
    );
    // Wrong workspace root is refused.
    let other_root = root.join("other").unwrap();
    assert_eq!(
        pair_ids(&boot_plan, &other_root, slots),
        Err(NativeRefusal::PathCustodyUnverified)
    );

    // Missing artifact identity is refused.
    let unpinned_disk =
        Artifact::new(ArtifactRole::GuestDisk, slot_path(&root, slots.disk)).unwrap();
    let unpinned_recipe = BootRecipe {
        image: &qemu,
        data: &data,
        firmware: &firmware,
        vars: &boot_vars,
        disk: &unpinned_disk,
        disk_header: &header,
        backing: None,
        backing_header: None,
        serial: &serial,
        boot: BootPurpose::Installed,
        ram_mib: 1024,
        vcpus: 2,
    };
    let unpinned_plan = unpinned_recipe.plan().unwrap();
    assert_eq!(
        pair_ids(&unpinned_plan, &root, slots),
        Err(NativeRefusal::PathCustodyUnverified)
    );

    // 2. WindowsSetup -> TestInstallDisk + WindowsSetupVars.
    let install_disk = synthetic_artifact(
        ArtifactRole::TestInstallDisk,
        slot_path(&root, slots.disk),
        31,
    );
    let setup_vars = synthetic_artifact(
        ArtifactRole::WindowsSetupVars,
        slot_path(&root, slots.vars),
        32,
    );
    let win_iso = synthetic_artifact(
        ArtifactRole::WindowsInstallIso,
        root.join("win.iso").unwrap(),
        33,
    );
    let win_answer = synthetic_artifact(
        ArtifactRole::WindowsAnswerSeed,
        root.join("answer.iso").unwrap(),
        34,
    );
    let win_drivers = synthetic_artifact(
        ArtifactRole::WindowsDriverMedium,
        root.join("drivers.iso").unwrap(),
        35,
    );
    let setup_recipe = BootRecipe {
        image: &qemu,
        data: &data,
        firmware: &firmware,
        vars: &setup_vars,
        disk: &install_disk,
        disk_header: &header,
        backing: None,
        backing_header: None,
        serial: &serial,
        boot: BootPurpose::WindowsSetup {
            iso: &win_iso,
            answer: &win_answer,
            drivers: &win_drivers,
        },
        ram_mib: 2048,
        vcpus: 2,
    };
    let setup_plan = setup_recipe.plan().unwrap();
    assert_eq!(
        pair_ids(&setup_plan, &root, slots),
        Ok([identity(31), identity(32)])
    );

    // 3. UbuntuInstall and WindowsFinalize -> TestInstallDisk + Vars.
    let install_vars = synthetic_artifact(ArtifactRole::Vars, slot_path(&root, slots.vars), 42);
    let ub_iso = synthetic_artifact(
        ArtifactRole::UbuntuInstallIso,
        root.join("ubuntu.iso").unwrap(),
        43,
    );
    let ub_cidata = synthetic_artifact(
        ArtifactRole::UbuntuCidata,
        root.join("cidata.iso").unwrap(),
        44,
    );
    let ub_kernel = synthetic_artifact(
        ArtifactRole::UbuntuKernel,
        root.join("vmlinuz").unwrap(),
        45,
    );
    let ub_initrd =
        synthetic_artifact(ArtifactRole::UbuntuInitrd, root.join("initrd").unwrap(), 46);
    let ubuntu_recipe = BootRecipe {
        image: &qemu,
        data: &data,
        firmware: &firmware,
        vars: &install_vars,
        disk: &install_disk,
        disk_header: &header,
        backing: None,
        backing_header: None,
        serial: &serial,
        boot: BootPurpose::UbuntuInstall {
            iso: &ub_iso,
            cidata: &ub_cidata,
            kernel: &ub_kernel,
            initrd: &ub_initrd,
        },
        ram_mib: 2048,
        vcpus: 2,
    };
    let ubuntu_plan = ubuntu_recipe.plan().unwrap();
    assert_eq!(
        pair_ids(&ubuntu_plan, &root, slots),
        Ok([identity(31), identity(42)])
    );

    let finalize_recipe = BootRecipe {
        image: &qemu,
        data: &data,
        firmware: &firmware,
        vars: &install_vars,
        disk: &install_disk,
        disk_header: &header,
        backing: None,
        backing_header: None,
        serial: &serial,
        boot: BootPurpose::WindowsFinalize,
        ram_mib: 2048,
        vcpus: 2,
    };
    let finalize_plan = finalize_recipe.plan().unwrap();
    assert_eq!(
        pair_ids(&finalize_plan, &root, slots),
        Ok([identity(31), identity(42)])
    );

    // Non-boot plans (e.g. Inspect) are refused by pair_ids.
    let qimg = synthetic_artifact(
        ArtifactRole::QemuImg,
        root.join("qemu-img.exe").unwrap(),
        50,
    );
    let golden = synthetic_artifact(ArtifactRole::Golden, root.join("golden.qcow2").unwrap(), 51);
    let inspect_plan = golden_info(&qimg, &golden, &header).unwrap();
    assert_eq!(
        pair_ids(&inspect_plan, &root, slots),
        Err(NativeRefusal::PathCustodyUnverified)
    );
}

#[test]
fn hold_plan_inputs_pins_files_and_enforces_read_only_content_digests() {
    let temp = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let root = local(temp.path().to_str().unwrap()).unwrap();
    let header = unbacked_qcow2_header(1 << 30);
    let serial = SerialName::generate().unwrap();

    let qemu_path = root.join("qemu.exe").unwrap();
    let data_path = root.join("share").unwrap();
    let fw_path = root.join("OVMF_CODE.fd").unwrap();
    let vars_path = root.join("vars.fd").unwrap();
    let disk_path = root.join("disk.qcow2").unwrap();
    std::fs::write(qemu_path.as_str(), b"qemu-bin").unwrap();
    std::fs::create_dir(data_path.as_str()).unwrap();
    let fw_bytes = b"synthetic-ovmf-code";
    std::fs::write(fw_path.as_str(), fw_bytes).unwrap();
    std::fs::write(vars_path.as_str(), b"vars").unwrap();
    std::fs::write(disk_path.as_str(), &header).unwrap();

    let qemu = Artifact::new(ArtifactRole::Qemu, qemu_path).unwrap();
    let data = Artifact::new(ArtifactRole::Data, data_path).unwrap();
    let fw_pin = pin_for(fw_bytes);
    let firmware = Artifact::new(ArtifactRole::FirmwareCode, fw_path.clone())
        .unwrap()
        .with_pin(fw_pin);
    let vars = Artifact::new(ArtifactRole::Vars, vars_path).unwrap();
    let disk = Artifact::new(ArtifactRole::GuestDisk, disk_path).unwrap();

    let plan_recipe = BootRecipe {
        image: &qemu,
        data: &data,
        firmware: &firmware,
        vars: &vars,
        disk: &disk,
        disk_header: &header,
        backing: None,
        backing_header: None,
        serial: &serial,
        boot: BootPurpose::Installed,
        ram_mib: 1024,
        vcpus: 2,
    };
    let plan = plan_recipe.plan().unwrap();

    let pins = hold_plan_inputs(&plan, Instant::now() + Duration::from_secs(5), &|| false).unwrap();
    assert_eq!(pins.len(), 5);
    assert_eq!(pins[0].verified_content, None); // Qemu binary verified via bundle identity
    assert_eq!(pins[1].verified_content, None); // Data directory
    assert_eq!(pins[2].verified_content, Some(fw_pin)); // FirmwareCode content-pinned
    assert!(pins[3].mutable); // Vars writable
    assert!(pins[4].mutable); // GuestDisk writable

    // Missing content pin on read-only FirmwareCode is refused.
    let unpinned_fw = Artifact::new(ArtifactRole::FirmwareCode, fw_path.clone()).unwrap();
    let unpinned_recipe = BootRecipe {
        image: &qemu,
        data: &data,
        firmware: &unpinned_fw,
        vars: &vars,
        disk: &disk,
        disk_header: &header,
        backing: None,
        backing_header: None,
        serial: &serial,
        boot: BootPurpose::Installed,
        ram_mib: 1024,
        vcpus: 2,
    };
    let unpinned_plan = unpinned_recipe.plan().unwrap();
    assert_eq!(
        hold_plan_inputs(
            &unpinned_plan,
            Instant::now() + Duration::from_secs(5),
            &|| false
        )
        .err(),
        Some(NativeRefusal::PathCustodyUnverified)
    );

    // Mismatched content digest on read-only FirmwareCode is refused.
    let bad_fw = Artifact::new(ArtifactRole::FirmwareCode, fw_path)
        .unwrap()
        .with_pin(pin_for(b"wrong-ovmf-code!!!!"));
    let bad_fw_recipe = BootRecipe {
        image: &qemu,
        data: &data,
        firmware: &bad_fw,
        vars: &vars,
        disk: &disk,
        disk_header: &header,
        backing: None,
        backing_header: None,
        serial: &serial,
        boot: BootPurpose::Installed,
        ram_mib: 1024,
        vcpus: 2,
    };
    let bad_fw_plan = bad_fw_recipe.plan().unwrap();
    assert_eq!(
        hold_plan_inputs(
            &bad_fw_plan,
            Instant::now() + Duration::from_secs(5),
            &|| false
        )
        .err(),
        Some(NativeRefusal::PathCustodyUnverified)
    );

    // Data role pointing to a regular file instead of a directory is refused.
    let file_as_data_path = root.join("not-a-dir").unwrap();
    std::fs::write(file_as_data_path.as_str(), b"x").unwrap();
    let file_as_data = Artifact::new(ArtifactRole::Data, file_as_data_path).unwrap();
    let bad_data_recipe = BootRecipe {
        image: &qemu,
        data: &file_as_data,
        firmware: &firmware,
        vars: &vars,
        disk: &disk,
        disk_header: &header,
        backing: None,
        backing_header: None,
        serial: &serial,
        boot: BootPurpose::Installed,
        ram_mib: 1024,
        vcpus: 2,
    };
    let bad_data_plan = bad_data_recipe.plan().unwrap();
    assert_eq!(
        hold_plan_inputs(
            &bad_data_plan,
            Instant::now() + Duration::from_secs(5),
            &|| false
        )
        .err(),
        Some(NativeRefusal::PathCustodyUnverified)
    );
}

#[tokio::test]
async fn released_proof_binds_generation_and_keeps_the_writer_exclusion() {
    let temp = tempfile::tempdir().unwrap();
    let root = local(temp.path().to_str().unwrap()).unwrap();
    let workspace = workspace();
    let slots = pair(workspace.generation);
    let paths = [slots.disk, slots.vars].map(|slot| {
        root.join(&format!("{}-{}", slot.role, hex::encode(slot.key)))
            .unwrap()
    });
    for path in &paths {
        std::fs::write(path.as_str(), b"synthetic").unwrap();
    }
    let pins = paths
        .each_ref()
        .map(|path| PathPin::open(path, false, true).unwrap());
    let ids = pins.each_ref().map(|pin| pin.identity);
    let root = PathPin::open(&root, true, false).unwrap();
    let lease = std::fs::File::open(paths[0].as_str()).unwrap();
    let workspace_custody = WorkspaceCustody::production(&root, &lease).unwrap();
    let (disposition, held) = finish_release_held(
        StopEvidence {
            process_exited: true,
            job_empty: true,
            workers_joined: true,
            ..StopEvidence::default()
        },
        tokio::time::Instant::now() + Duration::from_secs(2),
        move || {
            let guards = pins
                .iter()
                .map(PathPin::reopen_without_writer)
                .collect::<io::Result<Vec<_>>>()?;
            Ok((std::sync::Arc::from(pins), guards))
        },
        || true,
    )
    .await;
    assert_eq!(disposition, StopDisposition::DirtyRelease);
    let proof = ReleasedGeneration {
        binding: workspace,
        targets: ReleaseTargets::Pair { pair: slots, ids },
        stop_disposition: None,
        _workspace: workspace_custody,
        _held: held.unwrap(),
    };
    assert!(proof.matches(workspace, slots, ids));
    assert!(!proof.matches(
        WorkspaceBinding {
            generation: [4; 16],
            ..workspace
        },
        slots,
        ids
    ));
    assert!(!proof.matches(workspace, pair([4; 16]), ids));
    assert!(!proof.matches(workspace, slots, [ids[1], ids[0]]));
    for path in &paths {
        assert!(
            std::fs::OpenOptions::new()
                .write(true)
                .open(path.as_str())
                .is_err()
        );
    }
    drop(proof);
    for path in &paths {
        assert!(
            std::fs::OpenOptions::new()
                .write(true)
                .open(path.as_str())
                .is_ok()
        );
    }
}

#[test]
fn bounded_hash_checks_stop_between_chunks_and_before_accepting_eof() {
    use std::cell::Cell;
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("image");
    let bytes = vec![42; 3 * (256 << 10)];
    std::fs::write(&file, &bytes).unwrap();
    let file = File::open(file).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    assert!(launch::hash_held(&file, bytes.len() as u64, deadline, &|| false).is_ok());
    for stop_at in [3, 5, 6] {
        let checks = Cell::new(0);
        let stop = || {
            checks.set(checks.get() + 1);
            checks.get() >= stop_at
        };
        assert!(launch::hash_held(&file, bytes.len() as u64, deadline, &stop).is_err());
        assert_eq!(checks.get(), stop_at);
    }
}
