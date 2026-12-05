use super::*;

#[test]
fn consumed_permit_requires_the_exact_seal_generation_workspace_and_kind() {
    let workspace = workspace();
    let permit = LaunchPermitBinding {
        workspace,
        seal_sha256: [7; 32],
        kind: PlanKind::Boot,
        writer_epoch: [5; 16],
        pair: None,
        helper: None,
        plan_sha256: [6; 32],
    };
    assert_eq!(check_permit(&permit, &permit), Ok(()));
    let slot = ArtifactSlot {
        generation: workspace.generation,
        role: "disk",
        key: [8; 16],
    };
    for changed in [
        LaunchPermitBinding {
            writer_epoch: [9; 16],
            ..permit
        },
        LaunchPermitBinding {
            pair: Some(PairSlots {
                disk: slot,
                vars: ArtifactSlot {
                    role: "vars",
                    key: [9; 16],
                    ..slot
                },
            }),
            ..permit
        },
        LaunchPermitBinding {
            helper: Some(slot),
            ..permit
        },
        LaunchPermitBinding {
            plan_sha256: [9; 32],
            ..permit
        },
    ] {
        assert_eq!(
            check_permit(&permit, &changed),
            Err(NativeRefusal::QualificationMissing)
        );
    }
    for changed in [
        WorkspaceBinding {
            generation: [4; 16],
            ..workspace
        },
        WorkspaceBinding {
            workspace: identity(4),
            ..workspace
        },
        WorkspaceBinding {
            production: identity(4),
            ..workspace
        },
        WorkspaceBinding {
            lease: identity(4),
            ..workspace
        },
    ] {
        assert_eq!(
            check_permit(
                &permit,
                &LaunchPermitBinding {
                    workspace: changed,
                    ..permit
                },
            ),
            Err(NativeRefusal::QualificationMissing)
        );
    }
    assert_eq!(
        check_permit(
            &permit,
            &LaunchPermitBinding {
                seal_sha256: [8; 32],
                ..permit
            },
        ),
        Err(NativeRefusal::QualificationMissing)
    );
    consumed_permit_requires_the_exact_seal_generation_workspace_and_kind_checks(&permit);
}
fn consumed_permit_requires_the_exact_seal_generation_workspace_and_kind_checks(
    permit: &LaunchPermitBinding,
) {
    for other_kind in [
        PlanKind::Inspect,
        PlanKind::InspectWritable,
        PlanKind::Mutate,
        PlanKind::InstallerBoot(InstallerPhase::UbuntuInstall),
        PlanKind::InstallerBoot(InstallerPhase::WindowsSetup),
        PlanKind::InstallerBoot(InstallerPhase::WindowsFinalize),
        PlanKind::StaticComposeInstaller,
        PlanKind::StaticComposeDetached,
    ] {
        assert_eq!(
            check_permit(
                permit,
                &LaunchPermitBinding {
                    kind: other_kind,
                    ..*permit
                },
            ),
            Err(NativeRefusal::QualificationMissing)
        );
    }
    let setup = LaunchPermitBinding {
        kind: PlanKind::InstallerBoot(InstallerPhase::WindowsSetup),
        ..*permit
    };
    let finalize = LaunchPermitBinding {
        kind: PlanKind::InstallerBoot(InstallerPhase::WindowsFinalize),
        ..*permit
    };
    let ubuntu = LaunchPermitBinding {
        kind: PlanKind::InstallerBoot(InstallerPhase::UbuntuInstall),
        ..*permit
    };
    assert_eq!(check_permit(&setup, &setup), Ok(()));
    assert_eq!(
        check_permit(&setup, &finalize),
        Err(NativeRefusal::QualificationMissing)
    );
    assert_eq!(
        check_permit(&setup, &ubuntu),
        Err(NativeRefusal::QualificationMissing)
    );
    assert_eq!(
        check_permit(&finalize, &ubuntu),
        Err(NativeRefusal::QualificationMissing)
    );
}

#[test]
fn launch_permit_fence_requires_issuer_minted_authority_and_non_echoed_target() {
    struct RefusingPermit;

    impl LaunchPermit for RefusingPermit {
        fn consume(
            self,
            _target: LaunchTarget<'_, '_>,
        ) -> Result<crate::vm::runtime::LaunchAuthority, NativeRefusal> {
            Err(NativeRefusal::QualificationMissing)
        }
    }

    // Type-level fence assertions: these fail to compile if LaunchPermit::consume
    // drops LaunchAuthority or if NativeLaunch drops its `authority` field.
    fn assert_consume_returns_authority<P: LaunchPermit>(
        permit: P,
        target: LaunchTarget<'_, '_>,
    ) -> Result<crate::vm::runtime::LaunchAuthority, NativeRefusal> {
        permit.consume(target)
    }
    fn assert_launch_retains_authority(
        launch: NativeLaunch<'_>,
    ) -> crate::vm::runtime::LaunchAuthority {
        launch.authority
    }
    let _ = assert_launch_retains_authority;

    // Only the TEST issuer's private `Minted` token constructs the authority,
    // which carries its own binding, and only a fixture installation opens
    // that issuer before 7c 16.
    let _: fn(&crate::vm::runtime::LaunchAuthority) -> LaunchPermitBinding =
        crate::vm::runtime::LaunchAuthority::binding;
    assert!(matches!(
        crate::vm::runtime::CandidateRuntime::new(None).capability(),
        crate::vm::runtime::NativeCapability::Unavailable(NativeRefusal::Disabled)
    ));

    // Explicitly construct LaunchTarget without `..` so reintroducing an
    // echoed `binding` field fails compilation.
    let temp = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let root = local(temp.path().to_str().unwrap()).unwrap();
    let image = synthetic_artifact(
        ArtifactRole::QemuImg,
        root.join("qemu-img.exe").unwrap(),
        10,
    );
    let golden = synthetic_artifact(ArtifactRole::Golden, root.join("golden.qcow2").unwrap(), 11);
    let header = unbacked_qcow2_header(1 << 30);
    let plan = golden_info(&image, &golden, &header).unwrap();
    let target = LaunchTarget {
        plan: &plan,
        writer_epoch: [5; 16],
        cwd: &root,
        pair: None,
        installer: None,
        recipe: None,
        helper: None,
        memory: 256 << 20,
        cpu_rate: 1000,
    };
    assert_eq!(
        assert_consume_returns_authority(RefusingPermit, target).err(),
        Some(NativeRefusal::QualificationMissing)
    );
}

fn assert_refused_bounds_and_root(
    production: FileIdentity,
    ws: &ProductionWorkspace,
    valid_boot: &CommandPlan<'_>,
    slots: PairSlots,
) {
    // Wrong production root identity is refused.
    let mut wrong_prod = production;
    wrong_prod.file[0] ^= 1;
    assert_eq!(
        validate_launch_request(
            wrong_prod,
            ws,
            valid_boot,
            Some(slots),
            2 * usize::try_from(GIB).expect("GiB fits in usize"),
            JOB_CPU_RATE
        )
        .err(),
        Some(NativeRefusal::QualificationMissing)
    );

    // Memory bounds (0 and > 6 GiB) are refused.
    for bad_memory in [0, 6 * usize::try_from(GIB).expect("GiB fits in usize") + 1] {
        assert_eq!(
            validate_launch_request(
                production,
                ws,
                valid_boot,
                Some(slots),
                bad_memory,
                JOB_CPU_RATE
            )
            .err(),
            Some(NativeRefusal::QualificationMissing),
            "memory={bad_memory}"
        );
    }

    // CPU rate bounds (0 and > JOB_CPU_RATE) are refused.
    for bad_cpu in [0, JOB_CPU_RATE + 1] {
        assert_eq!(
            validate_launch_request(
                production,
                ws,
                valid_boot,
                Some(slots),
                2 * usize::try_from(GIB).expect("GiB fits in usize"),
                bad_cpu
            )
            .err(),
            Some(NativeRefusal::QualificationMissing),
            "cpu_rate={bad_cpu}"
        );
    }
}

fn assert_refused_static_and_egress_plans(
    production: FileIdentity,
    ws: &ProductionWorkspace,
    slots: PairSlots,
    shared: (&Artifact, &Artifact, &Artifact),
    serial: &SerialName,
    header: &[u8],
) {
    let (qemu, data, firmware) = shared;
    let ws_root = &ws.root.path;
    // StaticWebBoot is refused.
    let port_lease = OriginPortLease::acquire().unwrap();
    let static_disk =
        synthetic_artifact(ArtifactRole::StaticDisk, slot_path(ws_root, slots.disk), 41);
    let static_vars =
        synthetic_artifact(ArtifactRole::StaticVars, slot_path(ws_root, slots.vars), 42);
    let static_recipe = BootRecipe {
        image: qemu,
        data,
        firmware,
        vars: &static_vars,
        disk: &static_disk,
        disk_header: header,
        backing: None,
        backing_header: None,
        serial,
        boot: BootPurpose::InstalledStaticWeb(&port_lease, StaticNetwork::RestrictedOrigin),
        ram_mib: 1024,
        vcpus: 2,
    };
    let static_plan = static_recipe.plan().unwrap();
    assert_eq!(static_plan.kind(), PlanKind::StaticWebBoot);
    for pair_arg in [None, Some(slots)] {
        assert_eq!(
            validate_launch_request(
                production,
                ws,
                &static_plan,
                pair_arg,
                2 * usize::try_from(GIB).expect("GiB fits in usize"),
                JOB_CPU_RATE
            )
            .err(),
            Some(NativeRefusal::QualificationMissing)
        );
    }

    // PublicEgressBoot is refused.
    let egress_qemu = synthetic_artifact(
        ArtifactRole::PublicEgressQemu,
        ws_root.join("qemu-egress.exe").unwrap(),
        43,
    );
    let egress_policy = synthetic_artifact(
        ArtifactRole::PublicEgressPolicy,
        ws_root.join("egress-policy.json").unwrap(),
        44,
    );
    let public_egress_header = unbacked_qcow2_header(32 << 30);
    let public_egress_recipe = BootRecipe {
        image: &egress_qemu,
        data,
        firmware,
        vars: &static_vars,
        disk: &static_disk,
        disk_header: &public_egress_header,
        backing: None,
        backing_header: None,
        serial,
        boot: BootPurpose::InstalledStaticWeb(
            &port_lease,
            StaticNetwork::PublicEgress(&egress_policy),
        ),
        ram_mib: 4096,
        vcpus: 2,
    };
    let public_egress_plan = public_egress_recipe.plan().unwrap();
    assert_eq!(public_egress_plan.kind(), PlanKind::PublicEgressBoot);
    for pair_arg in [None, Some(slots)] {
        assert_eq!(
            validate_launch_request(
                production,
                ws,
                &public_egress_plan,
                pair_arg,
                2 * usize::try_from(GIB).expect("GiB fits in usize"),
                JOB_CPU_RATE
            )
            .err(),
            Some(NativeRefusal::QualificationMissing)
        );
    }
}

fn assert_refused_qualifier_and_pair_mismatches(
    production: FileIdentity,
    ws: &ProductionWorkspace,
    slots: PairSlots,
    qimg: &Artifact,
    plans: (&CommandPlan<'_>, &CommandPlan<'_>, &CommandPlan<'_>),
) {
    let (valid_boot, finalize_plan, inspect_plan) = plans;
    // QualifierCreate is refused.
    let staging = synthetic_artifact(
        ArtifactRole::Staging,
        ws.root.path.join("staging.qcow2").unwrap(),
        45,
    );
    let qualifier_plan = qualifier_create(qimg, &staging, None, 1 << 30, 2 * (1 << 30)).unwrap();
    assert_eq!(qualifier_plan.kind(), PlanKind::QualifierCreate);
    for pair_arg in [None, Some(slots)] {
        assert_eq!(
            validate_launch_request(
                production,
                ws,
                &qualifier_plan,
                pair_arg,
                2 * usize::try_from(GIB).expect("GiB fits in usize"),
                JOB_CPU_RATE
            )
            .err(),
            Some(NativeRefusal::QualificationMissing)
        );
    }

    // Boot and InstallerBoot without pair are refused; Inspect with pair is refused.
    for (plan, pair_arg) in [
        (valid_boot, None),
        (finalize_plan, None),
        (inspect_plan, Some(slots)),
    ] {
        assert_eq!(
            validate_launch_request(
                production,
                ws,
                plan,
                pair_arg,
                2 * usize::try_from(GIB).expect("GiB fits in usize"),
                JOB_CPU_RATE
            )
            .err(),
            Some(NativeRefusal::QualificationMissing)
        );
    }
}

fn assert_valid_boot_and_inspect_controls(
    production: FileIdentity,
    ws: &ProductionWorkspace,
    slots: PairSlots,
    valid_boot: &CommandPlan<'_>,
    inspect_plan: &CommandPlan<'_>,
    finalize_plan: &CommandPlan<'_>,
) {
    let validated = validate_launch_request(
        production,
        ws,
        valid_boot,
        Some(slots),
        6 * usize::try_from(GIB).expect("GiB fits in usize"),
        JOB_CPU_RATE,
    )
    .unwrap();
    assert_eq!(validated.kind, PlanKind::Boot);
    assert_eq!(
        validated.bound_pair,
        Some((slots, [identity(21), identity(22)]))
    );
    assert_eq!(validated.finalization_slots, None);

    let validated_inspect =
        validate_launch_request(production, ws, inspect_plan, None, 1, 1).unwrap();
    assert_eq!(validated_inspect.kind, PlanKind::Inspect);
    assert_eq!(validated_inspect.bound_pair, None);

    let validated_finalize = validate_launch_request(
        production,
        ws,
        finalize_plan,
        Some(slots),
        2 * usize::try_from(GIB).expect("GiB fits in usize"),
        JOB_CPU_RATE,
    )
    .unwrap();
    assert_eq!(
        validated_finalize.kind,
        PlanKind::InstallerBoot(InstallerPhase::WindowsFinalize)
    );
    assert_eq!(validated_finalize.finalization_slots, Some(slots));
}

#[test]
fn native_launch_pre_spawn_validation_refuses_invalid_bounds_roots_and_plan_kinds() {
    let temp = tempfile::tempdir_in(std::env::temp_dir()).unwrap();
    let generation = [0x33; 16];
    let (production, ws, _, _) = held_test_workspace(temp.path(), generation);
    let ws_root = ws.root.path.clone();
    let header = unbacked_qcow2_header(1 << 30);
    let serial = SerialName::generate().unwrap();
    let slots = pair(generation);

    let qemu = synthetic_artifact(ArtifactRole::Qemu, ws_root.join("qemu.exe").unwrap(), 10);
    let qimg = synthetic_artifact(
        ArtifactRole::QemuImg,
        ws_root.join("qemu-img.exe").unwrap(),
        11,
    );
    let data = synthetic_artifact(ArtifactRole::Data, ws_root.join("share").unwrap(), 12);
    let firmware = synthetic_artifact(
        ArtifactRole::FirmwareCode,
        ws_root.join("OVMF_CODE.fd").unwrap(),
        13,
    );
    let boot_disk =
        synthetic_artifact(ArtifactRole::GuestDisk, slot_path(&ws_root, slots.disk), 21);
    let boot_vars = synthetic_artifact(ArtifactRole::Vars, slot_path(&ws_root, slots.vars), 22);
    let golden = synthetic_artifact(
        ArtifactRole::Golden,
        ws_root.join("golden.qcow2").unwrap(),
        23,
    );
    let install_disk = synthetic_artifact(
        ArtifactRole::TestInstallDisk,
        slot_path(&ws_root, slots.disk),
        31,
    );

    let make_recipe = |disk, boot, ram_mib| BootRecipe {
        image: &qemu,
        data: &data,
        firmware: &firmware,
        vars: &boot_vars,
        disk,
        disk_header: &header,
        backing: None,
        backing_header: None,
        serial: &serial,
        boot,
        ram_mib,
        vcpus: 2,
    };
    let valid_boot_recipe = make_recipe(&boot_disk, BootPurpose::Installed, 1024);
    let valid_boot = valid_boot_recipe.plan().unwrap();
    let inspect_plan = golden_info(&qimg, &golden, &header).unwrap();
    let finalize_recipe = make_recipe(&install_disk, BootPurpose::WindowsFinalize, 2048);
    let finalize_plan = finalize_recipe.plan().unwrap();

    assert_valid_boot_and_inspect_controls(
        production.identity,
        &ws,
        slots,
        &valid_boot,
        &inspect_plan,
        &finalize_plan,
    );
    assert_refused_bounds_and_root(production.identity, &ws, &valid_boot, slots);
    assert_refused_static_and_egress_plans(
        production.identity,
        &ws,
        slots,
        (&qemu, &data, &firmware),
        &serial,
        &header,
    );
    assert_refused_qualifier_and_pair_mismatches(
        production.identity,
        &ws,
        slots,
        &qimg,
        (&valid_boot, &finalize_plan, &inspect_plan),
    );
}

#[test]
fn plan_gate_enforces_pair_and_offline_lease_matrix_for_every_plan_kind() {
    let all_kinds = [
        PlanKind::Boot,
        PlanKind::StaticWebBoot,
        PlanKind::PublicEgressBoot,
        PlanKind::StaticComposeInstaller,
        PlanKind::StaticComposeDetached,
        PlanKind::InstallerBoot(InstallerPhase::UbuntuInstall),
        PlanKind::InstallerBoot(InstallerPhase::WindowsSetup),
        PlanKind::InstallerBoot(InstallerPhase::WindowsFinalize),
        PlanKind::Inspect,
        PlanKind::InspectWritable,
        PlanKind::QualifierCreate,
        PlanKind::Mutate,
    ];
    for kind in all_kinds {
        for has_pair in [false, true] {
            for has_offline_lease in [false, true] {
                let expected = matches!(
                    (kind, has_pair, has_offline_lease),
                    (PlanKind::Boot | PlanKind::InstallerBoot(_), true, false)
                        | (PlanKind::Inspect, false, false)
                        | (PlanKind::InspectWritable | PlanKind::Mutate, false, true)
                );
                assert_eq!(
                    check_plan_gate(kind, has_pair, has_offline_lease).is_ok(),
                    expected,
                    "kind={kind:?}, has_pair={has_pair}, has_offline_lease={has_offline_lease}"
                );
            }
        }
    }
}

#[test]
fn launch_live_reserve_check_includes_whpx_overhead() {
    let memory = 6 * usize::try_from(GIB).expect("GiB fits in usize");
    let exact = RAM_RESERVE + memory as u64 + WHPX_RAM_OVERHEAD;
    assert_eq!(exact, RAM_RESERVE + 7 * GIB);
    assert!(launch_reserves_sufficient(2, exact, memory));
    assert!(!launch_reserves_sufficient(2, exact - 1, memory));
    assert!(!launch_reserves_sufficient(
        2,
        RAM_RESERVE + memory as u64,
        memory
    ));
    assert!(!launch_reserves_sufficient(1, exact, memory));
    assert!(!launch_reserves_sufficient(8, u64::MAX, usize::MAX));
}

#[test]
fn production_start_admission_stays_closed_with_an_enabled_profile() {
    use crate::vm::runtime::{CandidateRuntime, NativeMutation};
    let profile = crate::config::VmRuntimeProfile::parse(
        br#"{
        "enabled":true,"owner_sid":"S-1-5-21-1-2-3-1001","supervisor_sid":"S-1-5-21-1-2-3-1002",
        "bundle":"E:/pinned bundle","volume":"D:/","state":"D:/test_vms/state",
        "disk_ceiling_bytes":10737418240,"manifest":"qemu-11.1.3-windows-x64"
    }"#,
    )
    .unwrap();
    assert_eq!(
        CandidateRuntime::new(Some(&profile)).dispatch::<()>(NativeMutation::Boot, |_| {
            panic!("production start reached its launch effect")
        }),
        Err(NativeRefusal::QualificationMissing)
    );
}
