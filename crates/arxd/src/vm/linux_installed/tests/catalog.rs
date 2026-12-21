//! Sealed golden readback: absent, empty, mismatched or aliased rows refuse; nothing is seeded.
//! Publication charges storage and binds only an identical read-back row.
#![forbid(unsafe_code)]

use super::*;
use crate::vm::{
    Action, ArtifactSlot, DiskClaim, HostObservation, InstalledRunRequest,
    installed_linux_tests::Setup,
    paths::{ArtifactPin, FileIdentity},
};
use std::cell::Cell;

struct Rows {
    recipe: Option<String>,
    sealed: Option<(PairSlots, [ArtifactEvidence; 2])>,
}

impl GoldenCatalog for Rows {
    fn template(&self, _: &InstalledScope) -> Result<Option<String>> {
        Ok(self.recipe.clone())
    }
    fn sealed(&self, _: &InstalledScope) -> Result<Option<(PairSlots, [ArtifactEvidence; 2])>> {
        Ok(self.sealed)
    }
}

fn scope() -> InstalledScope {
    InstalledScope {
        enrollment_id: [1; 16],
        owner_id: [2; 16],
        credential_incarnation: 1,
        principal: "owner".to_owned(),
        uid: 1_000,
        gid: 1_000,
        template_id: [3; 16],
        golden_generation: [4; 16],
    }
}

fn artifact(file: u8, sha: u8) -> ArtifactEvidence {
    ArtifactEvidence {
        identity: FileIdentity {
            volume: 9,
            file: [file; 16],
        },
        directory: [5; 16],
        pin: ArtifactPin {
            size: 4_096,
            sha256: [sha; 32],
        },
    }
}

fn rows() -> Rows {
    let slot = |role| ArtifactSlot {
        generation: [4; 16],
        role,
        key: [6; 16],
    };
    Rows {
        recipe: Some("ubuntu-web".to_owned()),
        sealed: Some((
            PairSlots {
                disk: slot("disk"),
                vars: slot("vars"),
            },
            [artifact(7, 8), artifact(10, 11)],
        )),
    }
}

#[test]
fn sealed_golden_binds_pins_not_paths() {
    let binding = CatalogBinding::read_back(&rows(), &scope(), "ubuntu-web").unwrap();
    assert_eq!(binding.pins().golden_generation, [4; 16]);
    assert_eq!(
        binding,
        CatalogBinding::read_back(&rows(), &scope(), "ubuntu-web").unwrap()
    );
    let mut repinned = rows();
    repinned.sealed.as_mut().unwrap().1[0].pin.sha256 = [12; 32];
    let other = CatalogBinding::read_back(&repinned, &scope(), "ubuntu-web").unwrap();
    assert_ne!(binding.digest(), other.digest());
}

#[test]
fn absent_empty_or_mismatched_catalog_rows_refuse() {
    let s = scope();
    assert!(
        CatalogBinding::read_back(
            &Rows {
                recipe: None,
                ..rows()
            },
            &s,
            "ubuntu-web"
        )
        .is_err()
    );
    assert!(
        CatalogBinding::read_back(
            &Rows {
                sealed: None,
                ..rows()
            },
            &s,
            "ubuntu-web"
        )
        .is_err()
    );
    assert!(
        CatalogBinding::read_back(&rows(), &s, "ubuntu-compose").is_err(),
        "other recipe"
    );
    assert!(
        CatalogBinding::read_back(&rows(), &s, "").is_err(),
        "empty recipe"
    );
    let mut empty = rows();
    empty.sealed.as_mut().unwrap().1[1].pin.size = 0;
    assert!(
        CatalogBinding::read_back(&empty, &s, "ubuntu-web").is_err(),
        "empty artifact"
    );
    let mut alias = rows();
    alias.sealed.as_mut().unwrap().1[1] = artifact(7, 8);
    assert!(
        CatalogBinding::read_back(&alias, &s, "ubuntu-web").is_err(),
        "aliased artifacts"
    );
    let mut stale = rows();
    stale.sealed.as_mut().unwrap().0.vars.generation = [13; 16];
    assert!(
        CatalogBinding::read_back(&stale, &s, "ubuntu-web").is_err(),
        "another generation"
    );
    let unscoped = InstalledScope {
        golden_generation: [0; 16],
        ..scope()
    };
    assert!(CatalogBinding::read_back(&rows(), &unscoped, "ubuntu-web").is_err());
}

/// A controller stand-in: counts publication calls, answers each with `answer`, and reads
/// back `rows` afterwards.
struct Publisher {
    rows: Rows,
    answer: std::result::Result<(), Refusal>,
    seals: Cell<u32>,
    /// What the comparison of the whole record answers.
    recorded: bool,
}

impl GoldenCatalog for Publisher {
    fn template(&self, scope: &InstalledScope) -> Result<Option<String>> {
        self.rows.template(scope)
    }
    fn sealed(&self, scope: &InstalledScope) -> Result<Option<(PairSlots, [ArtifactEvidence; 2])>> {
        self.rows.sealed(scope)
    }
}

impl GoldenPublisher for Publisher {
    fn seal(&self, _: &GoldenPublication) -> Result<std::result::Result<(), Refusal>> {
        self.seals.set(self.seals.get() + 1);
        Ok(self.answer)
    }
    fn records(&self, _: &GoldenPublication) -> Result<bool> {
        Ok(self.recorded)
    }
}

fn publisher(answer: std::result::Result<(), Refusal>) -> Publisher {
    Publisher {
        rows: rows(),
        answer,
        seals: Cell::new(0),
        recorded: true,
    }
}

/// The enrolled Ubuntu golden whose slots, evidence and digests are exactly the sealed rows.
fn golden() -> GoldenPublication {
    let (slots, evidence) = rows().sealed.unwrap();
    GoldenPublication {
        template: SealedTemplate {
            id: [3; 16],
            guest: Guest::UbuntuX86_64,
            recipe_digest: [1; 32],
            disk_digest: [8; 32],
            vars_digest: [11; 32],
            disk: DiskClaim::default(),
        },
        generation: [4; 16],
        media_generation: 1,
        recipe_id: "ubuntu-web".to_owned(),
        slots,
        evidence,
        capacity: Capacity {
            free_bytes: 170 << 30,
            managed_bytes: 20 << 30,
        },
    }
}

#[test]
fn publication_seals_once_and_binds_the_identical_read_back_row() {
    let p = publisher(Ok(()));
    let bound = CatalogBinding::publish(&p, &scope(), "ubuntu-web", &golden()).unwrap();
    assert_eq!(p.seals.get(), 1);
    assert_eq!(
        bound,
        CatalogBinding::read_back(&rows(), &scope(), "ubuntu-web").unwrap()
    );
    // An identical row already sealed answers `Busy`, which is accepted on the same read-back.
    let busy = publisher(Err(Refusal::Busy));
    let again = CatalogBinding::publish(&busy, &scope(), "ubuntu-web", &golden()).unwrap();
    assert_eq!((busy.seals.get(), again), (1, bound));
    // The same artifacts in a record that differs elsewhere are not this golden.
    for answer in [Ok(()), Err(Refusal::Busy)] {
        let other = Publisher {
            recorded: false,
            ..publisher(answer)
        };
        assert!(CatalogBinding::publish(&other, &scope(), "ubuntu-web", &golden()).is_err());
    }
}

#[test]
fn pre_route_golden_uses_held_disk_capacity_even_on_a_single_cpu_host() -> Result<()> {
    let setup = Setup::open()?;
    let (controller, scope) = (&setup.ctrl, &setup.scope);
    let request = setup.request([0x61; 16], 1);
    let small = HostObservation {
        logical_cpus: Some(1),
        available_ram: Some(8 << 30),
        ..request.host
    };
    let mut publication = GoldenPublication {
        template: SealedTemplate {
            id: scope.template_id,
            guest: Guest::UbuntuX86_64,
            recipe_digest: [0x33; 32],
            disk_digest: request.golden.1[0].pin.sha256,
            vars_digest: request.golden.1[1].pin.sha256,
            disk: DiskClaim {
                images: 4096,
                ..DiskClaim::default()
            },
        },
        generation: scope.golden_generation,
        media_generation: 1,
        recipe_id: "ubuntu-test".to_owned(),
        slots: request.golden.0,
        evidence: request.golden.1,
        capacity: small.capacity.unwrap(),
    };
    // The general template API still requires full host admission.
    assert_eq!(
        controller.seal_template(&publication.template, small, request.resources)?,
        Err(Refusal::Cpu)
    );
    let publish = |golden: &GoldenPublication| {
        CatalogBinding::publish(controller, scope, "ubuntu-test", golden)
    };
    let binding = publish(&publication)?;
    assert_eq!(binding.pins().golden_generation, scope.golden_generation);
    assert_eq!(publish(&publication)?, binding);
    publication.capacity.free_bytes = 50 << 30;
    assert_eq!(controller.seal(&publication)?, Err(Refusal::Disk));
    assert!(publish(&publication).is_err());
    Ok(())
}

#[test]
fn installed_create_and_start_each_require_live_capacity_and_fresh_idle() -> Result<()> {
    use std::sync::atomic::Ordering;

    let setup = Setup::open()?;
    let (controller, scope) = (&setup.ctrl, &setup.scope);
    let vm = [0x61; 16];
    setup.create_and_publish(vm, [0x71; 16], 1)?;
    let (mut create, storage) = setup.new_req([0x62; 16], [0x72; 16], 2, 2002);
    let [idle, stale, active, missing] = crate::service::guest_bus::pre_boot_readings();
    let resources = create.resources;
    let ram = (16_u64 << 30) + resources.guest_ram + resources.overhead_ram;
    let cpus = 2 * resources.vcpus;
    let host = |owner_idle, logical, bytes| HostObservation {
        owner_idle,
        logical_cpus: Some(logical),
        available_ram: Some(bytes),
        capacity: Some(Capacity {
            free_bytes: 170 << 30,
            managed_bytes: 20 << 30,
        }),
    };
    let mut start = InstalledRunRequest {
        action: Action::Start,
        vm_id: vm,
        request_id: setup.request(vm, 3).request_id,
        host: host(idle, cpus, ram),
        resources,
    };
    for (observation, reason) in [
        (host(idle, 1, 8 << 30), Refusal::Cpu),
        (host(idle, cpus - 1, ram), Refusal::Cpu),
        (host(idle, cpus, ram - 1), Refusal::Ram),
        (host(active, cpus, ram), Refusal::OwnerActive),
        (host(stale, cpus, ram), Refusal::UnknownHost),
        (host(missing, cpus, ram), Refusal::UnknownHost),
    ] {
        create.host = observation;
        start.host = observation;
        assert_eq!(
            controller
                .installed_create_preflight(scope, &create, |_| Ok(()))?
                .err(),
            Some(reason)
        );
        assert_eq!(
            controller
                .installed_admit_create(scope, &create, &storage, |_| Ok(()))?
                .err(),
            Some(reason)
        );
        assert_eq!(
            controller
                .installed_admit_start_stop(scope, &start, |_| Ok(()))?
                .err(),
            Some(reason)
        );
    }
    assert_eq!(storage.reserves.load(Ordering::SeqCst), 0);
    create.host = host(idle, cpus, ram);
    start.host = create.host;
    assert!(matches!(
        controller.installed_create_preflight(scope, &create, |_| Ok(()))?,
        Ok(None)
    ));
    assert!(
        controller
            .installed_admit_start_stop(scope, &start, |_| Ok(()))?
            .is_ok()
    );
    Ok(())
}

#[test]
fn another_template_or_guest_refuses_before_any_seal() {
    let mut other_id = golden();
    other_id.template.id = [13; 16];
    let mut windows = golden();
    windows.template.guest = Guest::WindowsX86_64;
    let mut generation = golden();
    generation.generation = [13; 16];
    let mut recipe = golden();
    recipe.recipe_id = "ubuntu-compose".to_owned();
    for g in [other_id, windows, generation, recipe] {
        let p = publisher(Ok(()));
        assert!(CatalogBinding::publish(&p, &scope(), "ubuntu-web", &g).is_err());
        assert_eq!(p.seals.get(), 0, "nothing was sealed");
    }
}

#[test]
fn refused_publication_or_a_differing_read_back_binds_nothing() {
    for refusal in [Refusal::Invalid, Refusal::Disk, Refusal::OwnerActive] {
        let p = publisher(Err(refusal));
        assert!(CatalogBinding::publish(&p, &scope(), "ubuntu-web", &golden()).is_err());
        assert_eq!(p.seals.get(), 1);
    }
    let mut disk = golden();
    disk.template.disk_digest = [12; 32];
    let mut vars = golden();
    vars.template.vars_digest = [12; 32];
    for g in [disk, vars] {
        let p = publisher(Ok(()));
        assert!(
            CatalogBinding::publish(&p, &scope(), "ubuntu-web", &g).is_err(),
            "read-back digests differ from the published template"
        );
        assert_eq!(p.seals.get(), 1);
    }
    let missing = Publisher {
        rows: Rows {
            sealed: None,
            ..rows()
        },
        ..publisher(Ok(()))
    };
    assert!(CatalogBinding::publish(&missing, &scope(), "ubuntu-web", &golden()).is_err());
    let busy_other = Publisher {
        rows: Rows {
            recipe: Some("ubuntu-compose".to_owned()),
            ..rows()
        },
        ..publisher(Err(Refusal::Busy))
    };
    assert!(
        CatalogBinding::publish(&busy_other, &scope(), "ubuntu-web", &golden()).is_err(),
        "a busy row with another recipe is not the published golden"
    );
    // A busy row with the same digests but other identities, sizes or keys is not this golden.
    let alterations: [fn(&mut GoldenPublication); 5] = [
        |g| g.evidence[0].identity.file[0] ^= 1,
        |g| g.evidence[1].identity.volume += 1,
        |g| g.evidence[0].directory[0] ^= 1,
        |g| g.evidence[1].pin.size += 1,
        |g| g.slots.vars.key[0] ^= 1,
    ];
    for alter in alterations {
        let mut g = golden();
        alter(&mut g);
        let busy = publisher(Err(Refusal::Busy));
        assert!(CatalogBinding::publish(&busy, &scope(), "ubuntu-web", &g).is_err());
        assert_eq!(busy.seals.get(), 1);
    }
}

/// The real Ubuntu golden on a brand-new store, exactly as the route publishes it.
fn fresh(scope: &InstalledScope) -> GoldenPublication {
    let evidence = |file: u8, sha: u8| ArtifactEvidence {
        identity: FileIdentity {
            volume: 7,
            file: [file; 16],
        },
        directory: [2; 16],
        pin: ArtifactPin {
            size: 2048,
            sha256: [sha; 32],
        },
    };
    let slot = |role, key| ArtifactSlot {
        generation: scope.golden_generation,
        role,
        key,
    };
    GoldenPublication {
        template: SealedTemplate {
            id: scope.template_id,
            guest: Guest::UbuntuX86_64,
            recipe_digest: [0x33; 32],
            disk_digest: [0x11; 32],
            vars_digest: [0x22; 32],
            disk: DiskClaim {
                images: 4096,
                ..DiskClaim::default()
            },
        },
        generation: scope.golden_generation,
        media_generation: 3,
        recipe_id: "ubuntu-test".to_owned(),
        slots: PairSlots {
            disk: slot("disk", [0x5a; 16]),
            vars: slot("vars", [0x5b; 16]),
        },
        evidence: [evidence(3, 0x11), evidence(4, 0x22)],
        capacity: Capacity {
            free_bytes: 170 << 30,
            managed_bytes: 20 << 30,
        },
    }
}

#[test]
fn a_fresh_unseeded_store_records_and_binds_the_whole_sealed_golden() -> Result<()> {
    let mut first = None;
    let setup = crate::vm::installed_linux_tests::Setup::open_published(|ctrl, scope| {
        let golden = fresh(scope);
        // Low disk refuses before anything is written.
        let mut low = fresh(scope);
        low.capacity.free_bytes = 50 << 30;
        assert_eq!(ctrl.seal(&low)?, Err(Refusal::Disk));
        assert!(CatalogBinding::publish(ctrl, scope, "ubuntu-test", &low).is_err());
        assert!(ctrl.installed_catalog_template(scope)?.is_none());
        assert!(ctrl.installed_sealed_golden(scope)?.is_none());
        // The first publication records all four tables and binds on read-back.
        let binding = CatalogBinding::publish(ctrl, scope, "ubuntu-test", &golden)?;
        // The second is `Busy`, writes nothing and binds the identical row.
        assert_eq!(ctrl.seal(&golden)?, Err(Refusal::Busy));
        assert_eq!(
            CatalogBinding::publish(ctrl, scope, "ubuntu-test", &golden)?,
            binding
        );
        first = Some(binding);
        Ok(())
    })?;
    let (ctrl, scope) = (&setup.ctrl, &setup.scope);
    let golden = fresh(scope);
    assert_eq!(
        ctrl.installed_catalog_template(scope)?.as_deref(),
        Some("ubuntu-test")
    );
    assert_eq!(
        ctrl.installed_sealed_golden(scope)?,
        Some((golden.slots, golden.evidence))
    );
    let binding = first.expect("bound");
    assert_eq!(
        (binding.pins().disk, binding.pins().vars),
        (golden.evidence[0], golden.evidence[1])
    );
    assert_eq!(
        CatalogBinding::read_back(ctrl, scope, "ubuntu-test")?,
        binding
    );
    // Any other golden for the same template refuses and changes nothing.
    assert!(ctrl.records(&golden)?);
    let alterations: [fn(&mut GoldenPublication); 18] = [
        |g| g.media_generation = 4,
        |g| g.template.recipe_digest[0] ^= 1,
        |g| g.template.disk.images += 1,
        |g| g.template.disk.metadata += 1,
        |g| g.evidence[0].identity.file[0] ^= 1,
        |g| g.evidence[1].identity.file[0] ^= 1,
        |g| g.evidence[0].identity.volume += 1,
        |g| g.evidence[1].identity.volume += 1,
        |g| g.evidence[0].directory[0] ^= 1,
        |g| g.evidence[1].directory[0] ^= 1,
        |g| g.evidence[0].pin.size += 1,
        |g| g.evidence[1].pin.size += 1,
        |g| g.slots.disk.key[0] ^= 1,
        |g| g.slots.vars.key[0] ^= 1,
        |g| {
            g.template.disk_digest[0] ^= 1;
            g.evidence[0].pin.sha256[0] ^= 1;
        },
        |g| {
            g.template.vars_digest[0] ^= 1;
            g.evidence[1].pin.sha256[0] ^= 1;
        },
        |g| g.recipe_id = "ubuntu-other".to_owned(),
        |g| {
            g.generation[0] ^= 1;
            g.slots.disk.generation = g.generation;
            g.slots.vars.generation = g.generation;
        },
    ];
    for (index, alter) in alterations.into_iter().enumerate() {
        let mut g = fresh(scope);
        alter(&mut g);
        // Each one is well formed and meets the existing template, not a validity check.
        assert_eq!(ctrl.seal(&g)?, Err(Refusal::Busy), "alteration {index}");
        assert!(!ctrl.records(&g)?, "alteration {index}");
        assert!(
            CatalogBinding::publish(ctrl, scope, "ubuntu-test", &g).is_err(),
            "alteration {index}"
        );
    }
    assert_eq!(
        ctrl.installed_sealed_golden(scope)?,
        Some((golden.slots, golden.evidence))
    );
    // The clone route admits and publishes a clone of the recorded golden.
    setup.create_and_publish([0x61; 16], [0x71; 16], 1)?;
    Ok(())
}

#[test]
fn an_inconsistent_golden_is_invalid_and_writes_nothing() -> Result<()> {
    let alterations: [fn(&mut GoldenPublication); 12] = [
        |g| g.template.guest = Guest::WindowsX86_64,
        |g| g.template.disk.images = 0,
        |g| g.template.disk.staging = 1,
        |g| g.media_generation = 0,
        |g| g.media_generation = u64::MAX,
        |g| g.recipe_id = "Ubuntu_Test".to_owned(),
        |g| g.slots.vars.key = g.slots.disk.key,
        |g| g.slots.disk.role = "vars",
        |g| g.slots.vars.generation = [0x77; 16],
        |g| g.template.vars_digest = [0x23; 32],
        |g| g.evidence[1].identity = g.evidence[0].identity,
        |g| g.evidence[0].pin.size = 0,
    ];
    let setup = crate::vm::installed_linux_tests::Setup::open_published(|ctrl, scope| {
        for alter in alterations {
            let mut g = fresh(scope);
            alter(&mut g);
            assert_eq!(ctrl.seal(&g)?, Err(Refusal::Invalid));
            assert!(ctrl.installed_catalog_template(scope)?.is_none());
        }
        CatalogBinding::publish(ctrl, scope, "ubuntu-test", &fresh(scope)).map(|_| ())
    })?;
    assert!(setup.ctrl.installed_sealed_golden(&setup.scope)?.is_some());
    Ok(())
}
