//! Sealed golden readback: absent, empty, mismatched or aliased rows refuse; nothing is seeded.
//! Publication goes through `seal_template` and binds only an identical read-back row.
#![forbid(unsafe_code)]

use super::*;
use crate::vm::{
    ArtifactSlot, DiskClaim,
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

/// A controller stand-in: counts `seal_template` calls, answers each with `answer`, and reads
/// back `rows` afterwards.
struct Publisher {
    rows: Rows,
    answer: std::result::Result<(), Refusal>,
    seals: Cell<u32>,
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
    fn seal(
        &self,
        _: &SealedTemplate,
        _: HostObservation,
        _: Resources,
    ) -> Result<std::result::Result<(), Refusal>> {
        self.seals.set(self.seals.get() + 1);
        Ok(self.answer)
    }
}

fn publisher(answer: std::result::Result<(), Refusal>) -> Publisher {
    Publisher {
        rows: rows(),
        answer,
        seals: Cell::new(0),
    }
}

/// The enrolled Ubuntu template whose digests are exactly the sealed rows' pins.
fn golden() -> GoldenPublication {
    GoldenPublication {
        template: SealedTemplate {
            id: [3; 16],
            guest: Guest::UbuntuX86_64,
            recipe_digest: [1; 32],
            disk_digest: [8; 32],
            vars_digest: [11; 32],
            disk: DiskClaim::default(),
        },
        host: HostObservation {
            owner_idle: Some(true),
            logical_cpus: Some(8),
            available_ram: Some(16 << 30),
            capacity: None,
        },
        resources: Resources {
            vcpus: 2,
            guest_ram: 2 << 30,
            overhead_ram: 256 << 20,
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
}

#[test]
fn another_template_or_guest_refuses_before_any_seal() {
    let mut other_id = golden();
    other_id.template.id = [13; 16];
    let mut windows = golden();
    windows.template.guest = Guest::WindowsX86_64;
    for g in [other_id, windows] {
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
}
