//! LH-04 sealed golden catalog binding (alignment §4.10). The installed TEST route only ever
//! reads the real sealed Ubuntu golden through `installed_catalog_template` and
//! `installed_sealed_golden`: an absent, empty, unsealed or differently pinned row refuses.
//! Nothing here seeds, publishes or fabricates a row, and the binding digest is computed over
//! the sealed pins and identities only, never over a path. Publication goes only through the
//! controller's storage transaction ([`GoldenPublisher`]) and is accepted only when every
//! immutable column of the sealed record reads back exactly as published.
#![forbid(unsafe_code)]

use crate::{
    store::vm::installed_linux::InstalledScope,
    vm::{
        ArtifactEvidence, Capacity, Clock, Guest, Id, PairSlots, Refusal, SealedTemplate,
        VmController,
    },
};
use anyhow::{Result, bail, ensure};
use sha2::{Digest, Sha256};

const DOMAIN: &[u8] = b"arxcovo/lh04-golden-binding/v1\0";
const RECIPE_MAX: usize = 128;

/// Read-only access to the sealed catalog rows; the controller is the only production source.
pub(crate) trait GoldenCatalog {
    fn template(&self, scope: &InstalledScope) -> Result<Option<String>>;
    fn sealed(&self, scope: &InstalledScope) -> Result<Option<(PairSlots, [ArtifactEvidence; 2])>>;
}

impl<C: Clock> GoldenCatalog for VmController<C> {
    fn template(&self, scope: &InstalledScope) -> Result<Option<String>> {
        self.installed_catalog_template(scope)
    }
    fn sealed(&self, scope: &InstalledScope) -> Result<Option<(PairSlots, [ArtifactEvidence; 2])>> {
        self.installed_sealed_golden(scope)
    }
}

/// Recording the staged golden allocates no live VM resources.
pub(crate) trait GoldenPublisher: GoldenCatalog {
    fn seal(&self, golden: &GoldenPublication) -> Result<std::result::Result<(), Refusal>>;
    /// Whether the sealed record holds exactly every published value of `golden`, including
    /// the number of its media generation.
    fn records(&self, golden: &GoldenPublication) -> Result<bool>;
}

impl<C: Clock> GoldenPublisher for VmController<C> {
    fn seal(&self, golden: &GoldenPublication) -> Result<std::result::Result<(), Refusal>> {
        self.record_installed_sealed_golden(golden)
    }
    fn records(&self, golden: &GoldenPublication) -> Result<bool> {
        self.installed_golden_is_recorded(golden)
    }
}

/// One verified golden: its sealed template, the golden generation and its
/// held artifacts, and the capacity observed through its held storage. The
/// controller records all of it in one transaction.
pub(crate) struct GoldenPublication {
    pub(crate) template: SealedTemplate,
    pub(crate) generation: Id,
    pub(crate) media_generation: u64,
    pub(crate) recipe_id: String,
    pub(crate) slots: PairSlots,
    pub(crate) evidence: [ArtifactEvidence; 2],
    pub(crate) capacity: Capacity,
}

/// The sealed golden's pins as read back from the catalog.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct GoldenPins {
    pub(crate) template_id: Id,
    pub(crate) golden_generation: Id,
    pub(crate) recipe_id: String,
    pub(crate) disk: ArtifactEvidence,
    pub(crate) vars: ArtifactEvidence,
}

/// The enrolled scope's binding to exactly one sealed golden generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CatalogBinding {
    pins: GoldenPins,
    digest: [u8; 32],
}

impl CatalogBinding {
    /// Reads the sealed golden for `scope` and binds it. `recipe` is the enrolled distribution
    /// recipe; another recipe, a missing template or golden row, a zero identity or an empty
    /// artifact pin refuses.
    pub(crate) fn read_back(
        catalog: &dyn GoldenCatalog,
        scope: &InstalledScope,
        recipe: &str,
    ) -> Result<Self> {
        ensure!(
            scope.template_id != [0; 16] && scope.golden_generation != [0; 16],
            "catalog scope has no golden"
        );
        ensure!(
            !recipe.is_empty() && recipe.len() <= RECIPE_MAX,
            "catalog recipe"
        );
        let Some(recipe_id) = catalog.template(scope)? else {
            bail!("no sealed golden template for the enrolled scope");
        };
        ensure!(recipe_id == recipe, "sealed golden recipe differs");
        let Some((slots, [disk, vars])) = catalog.sealed(scope)? else {
            bail!("no sealed golden artifacts for the enrolled scope");
        };
        ensure!(
            slots.disk.generation == scope.golden_generation
                && slots.vars.generation == scope.golden_generation
                && slots.disk.role == "disk"
                && slots.vars.role == "vars",
            "sealed golden slots differ from the enrolled generation"
        );
        for a in [&disk, &vars] {
            ensure!(
                a.pin.size > 0
                    && a.pin.sha256 != [0; 32]
                    && a.identity.file != [0; 16]
                    && a.directory != [0; 16],
                "empty sealed golden artifact"
            );
        }
        ensure!(
            disk.identity != vars.identity,
            "sealed golden artifacts alias"
        );
        let pins = GoldenPins {
            template_id: scope.template_id,
            golden_generation: scope.golden_generation,
            recipe_id,
            disk,
            vars,
        };
        let digest = digest(&pins);
        Ok(Self { pins, digest })
    }

    /// Publishes the verified Ubuntu golden for `scope` through the controller (an existing
    /// identical row is `Busy` and accepted), then binds it only if the read-back row carries
    /// exactly the published values.
    pub(crate) fn publish(
        publisher: &dyn GoldenPublisher,
        scope: &InstalledScope,
        recipe: &str,
        golden: &GoldenPublication,
    ) -> Result<Self> {
        let t = &golden.template;
        ensure!(
            t.id == scope.template_id && t.guest == Guest::UbuntuX86_64,
            "published golden is not the enrolled Ubuntu template"
        );
        ensure!(
            golden.generation == scope.golden_generation && golden.recipe_id == recipe,
            "published golden is not the enrolled generation and recipe"
        );
        match publisher.seal(golden)? {
            Ok(()) | Err(Refusal::Busy) => {}
            Err(refusal) => bail!("golden publication refused: {refusal:?}"),
        }
        let bound = Self::read_back(publisher, scope, recipe)?;
        ensure!(
            bound.pins.disk.pin.sha256 == t.disk_digest
                && bound.pins.vars.pin.sha256 == t.vars_digest,
            "sealed golden differs from the published template"
        );
        // An existing (`Busy`) row must be exactly this golden: the same
        // object keys, file identities, directories and sizes.
        let slots = publisher.sealed(scope)?.map(|(slots, _)| slots);
        ensure!(
            [bound.pins.disk, bound.pins.vars] == golden.evidence && slots == Some(golden.slots),
            "sealed golden differs from the published artifacts"
        );
        // The binding covers neither the media generation nor the recipe digest or
        // charge, so compare the whole record too.
        ensure!(
            publisher.records(golden)?,
            "sealed golden differs from the published record"
        );
        Ok(bound)
    }

    pub(crate) fn pins(&self) -> &GoldenPins {
        &self.pins
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

fn digest(p: &GoldenPins) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(p.template_id);
    h.update(p.golden_generation);
    h.update(
        u32::try_from(p.recipe_id.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    h.update(p.recipe_id.as_bytes());
    for a in [&p.disk, &p.vars] {
        h.update(a.identity.volume.to_le_bytes());
        h.update(a.identity.file);
        h.update(a.directory);
        h.update(a.pin.size.to_le_bytes());
        h.update(a.pin.sha256);
    }
    h.finalize().into()
}

#[cfg(test)]
#[path = "tests/catalog.rs"]
mod tests;
