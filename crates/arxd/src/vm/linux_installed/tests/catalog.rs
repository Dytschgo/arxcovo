//! Sealed golden readback: absent, empty, mismatched or aliased rows refuse; nothing is seeded.
#![forbid(unsafe_code)]

use super::*;
use crate::vm::{
    ArtifactSlot,
    paths::{ArtifactPin, FileIdentity},
};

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
