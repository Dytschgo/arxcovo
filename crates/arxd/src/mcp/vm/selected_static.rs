//! Static Compose selection is separate from TEST recipe and launch authority.

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
use super::compose;
#[cfg(all(windows, target_arch = "x86_64"))]
use super::selected_test::SelectedTest;
#[cfg(all(windows, target_arch = "x86_64"))]
use super::{Arc, TestVms, compose_backup, native_reason};
#[cfg(test)]
use super::{AtomicBool, Ordering};
use super::{NativeRefusal, Supervisor, Value, json};
#[cfg(any(test, all(windows, target_arch = "x86_64")))]
use crate::vm::public_egress::{
    BoundEgress, EgressMode, EgressRefusal, EgressSelection, RecipeNetwork,
};
use crate::vm::qualification_record::{Hash, RecipeIdentity, VerifiedDockerEvidence};

#[cfg(all(windows, target_arch = "x86_64"))]
mod native;
#[cfg(all(windows, target_arch = "x86_64"))]
pub(super) use native::Run;

pub(super) struct SelectedStatic(Source);

enum Source {
    #[cfg(all(windows, target_arch = "x86_64"))]
    Native(Arc<[crate::vm::qualification::StaticDossier]>),
    #[cfg(test)]
    Fixture(Box<FixtureStaticQualification>),
}

impl SelectedStatic {
    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(super) fn open(
        custody: &crate::config::VmCustody,
        m4: &SelectedTest,
    ) -> Result<Self, NativeRefusal> {
        let mut dossiers = custody.select_static_dossier(Some(m4.native_source()))?;
        let [first, rest @ ..] = dossiers.as_slice() else {
            return Err(NativeRefusal::QualificationMissing);
        };
        if rest.iter().any(|lane| {
            lane.mode() == first.mode() || lane.evidence.recipe() != first.evidence.recipe()
        }) {
            return Err(NativeRefusal::QualificationMissing);
        }
        Self::hold_registry(custody, &mut dossiers);
        Ok(Self(Source::Native(dossiers.into())))
    }

    /// ADR 0087 PR 4a: when a held policy enrolls a host port, hold arxd's
    /// registry on that port from the enrolled content store for as long as
    /// this selection lives, which outlasts every boot on it. Each host-port
    /// lane gets the same registry, whose check compares the lane's port.
    /// Without a configured store, or when the store or the exclusive bind
    /// is refused, no registry is held and every host-port boot is refused
    /// (`HostPortUnheld`). Lanes without a host port are unaffected.
    #[cfg(all(windows, target_arch = "x86_64"))]
    fn hold_registry(
        custody: &crate::config::VmCustody,
        dossiers: &mut [crate::vm::qualification::StaticDossier],
    ) {
        use crate::vm::host_registry::{HeldImages, HostRegistry};
        use crate::vm::qualification::StaticDossier;
        let Some(port) = dossiers.iter().find_map(StaticDossier::host_port) else {
            return;
        };
        let Ok(Some(store)) = custody.static_registry_store() else {
            return;
        };
        let Some(registry) = HeldImages::hold(&store)
            .ok()
            .and_then(|images| HostRegistry::bind(port, images).ok())
        else {
            return;
        };
        let registry = Arc::new(registry);
        for lane in dossiers.iter_mut() {
            lane.hold_registry(registry.clone());
        }
    }

    pub(super) fn refusal(&self, supervisor: &Supervisor) -> Option<NativeRefusal> {
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        let _ = supervisor;
        match self.0 {
            #[cfg(all(windows, target_arch = "x86_64"))]
            Source::Native(ref dossiers) => {
                let mut refusal = NativeRefusal::QualificationMissing;
                for lane in dossiers.iter() {
                    match Self::runtime_current(lane, supervisor) {
                        Ok(()) => return None,
                        Err(reason) => refusal = reason,
                    }
                }
                Some(refusal)
            }
            #[cfg(test)]
            Source::Fixture(ref fixture) => (!fixture.network_live.load(Ordering::Acquire))
                .then_some(NativeRefusal::NetworkFenceUnverified),
        }
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    pub(super) fn enroll_runtime(
        &self,
        store: &crate::store::vm::VmStore,
        backup_host: &mut compose_backup::BackupHost,
        egress: &EgressSelection,
        profile: &mut TestVms,
        custody: &Arc<crate::config::VmCustody>,
    ) -> anyhow::Result<()> {
        #[cfg(not(test))]
        let Source::Native(dossiers) = &self.0;
        #[cfg(test)]
        let Source::Native(dossiers) = &self.0 else {
            unreachable!("native foreground selection required")
        };
        // A retired selection still reports its refusal through the catalog.
        let any_current = || dossiers.iter().any(|lane| lane.require_current().is_ok());
        if !any_current() {
            return Ok(());
        }
        let mut release_modes = std::collections::HashSet::new();
        let mut releases = Vec::new();
        for release in std::mem::take(&mut profile.compose_releases) {
            let policies = dossiers.iter().map(|lane| (lane.mode(), lane.host_port()));
            let (enrolled, mode) = enroll_release(release, egress, policies)?;
            release_modes.insert(mode);
            releases.push(enrolled);
        }
        let current = || {
            if release_modes.is_empty() {
                anyhow::ensure!(any_current(), "selected static network retired");
            }
            for lane in dossiers
                .iter()
                .filter(|lane| release_modes.contains(&lane.mode()))
            {
                lane.require_current()
                    .map_err(|reason| anyhow::anyhow!(native_reason(reason)))?;
            }
            custody.verify()
        };
        let targets = profile.take_static_backup_targets();
        anyhow::ensure!(
            releases.iter().all(|release| release.secrets.is_empty()) || custody.has_compose_root(),
            "Compose secret custody required"
        );
        let backup = custody.open_static_backup()?;
        if backup.is_some() {
            custody.static_backup_capacity()?;
        }
        if !releases.is_empty() || !targets.is_empty() {
            crate::store::vm::compose::enroll_selected(
                store,
                &releases,
                &targets,
                self.recipe(),
                current,
            )?;
        }
        if let Some(backup) = backup {
            let custody = custody.clone();
            let dossiers = dossiers.clone();
            backup_host.install_native(store, Arc::new(backup), move || {
                if !dossiers.iter().any(|lane| lane.require_current().is_ok()) {
                    return None;
                }
                custody.static_backup_capacity().ok()
            })?;
        }
        Ok(())
    }

    fn evidence(&self) -> (&VerifiedDockerEvidence, Hash) {
        // In production on other platforms the source is uninhabited.
        match self.0 {
            #[cfg(all(windows, target_arch = "x86_64"))]
            Source::Native(ref dossiers) => (&dossiers[0].evidence, dossiers[0].seal_sha256),
            #[cfg(test)]
            Source::Fixture(ref fixture) => (&fixture.evidence, fixture.seal_sha256),
        }
    }

    pub(super) fn recipe(&self) -> RecipeIdentity {
        self.evidence().0.recipe().identity
    }

    pub(super) fn catalog(&self) -> Value {
        let (evidence, digest) = self.evidence();
        let recipe = evidence.recipe().identity;
        let catalog = json!({
            "sha256":hex::encode(digest),
            "compose_recipe":{
                "recipe_id":hex::encode(recipe.recipe_id),
                "recipe_sha256":hex::encode(recipe.recipe_sha256),
            },
            "live_available":true,
        });
        #[cfg(all(windows, target_arch = "x86_64"))]
        return self.network_catalog(catalog);
        #[cfg(not(all(windows, target_arch = "x86_64")))]
        catalog
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    fn network_catalog(&self, mut catalog: Value) -> Value {
        match &self.0 {
            Source::Native(dossiers) => {
                catalog["public_egress"] = dossiers[0].network_catalog();
                catalog["egress_modes"] = dossiers
                    .iter()
                    .map(|lane| {
                        (
                            lane.mode().as_str().to_owned(),
                            json!({
                                "sha256": hex::encode(lane.seal_sha256),
                                "public_egress": lane.network_catalog(),
                            }),
                        )
                    })
                    .collect::<serde_json::Map<_, _>>()
                    .into();
            }
            #[cfg(test)]
            Source::Fixture(_) => {}
        }
        catalog
    }

    #[cfg(test)]
    pub(super) fn retire_fixture_network(&self) {
        match &self.0 {
            #[cfg(all(windows, target_arch = "x86_64"))]
            Source::Native(_) => panic!("expected fixture selection"),
            Source::Fixture(fixture) => fixture.network_live.store(false, Ordering::Release),
        }
    }

    #[cfg(test)]
    pub(super) fn revive_fixture_network(&self) {
        match &self.0 {
            #[cfg(all(windows, target_arch = "x86_64"))]
            Source::Native(_) => panic!("expected fixture selection"),
            Source::Fixture(fixture) => fixture.network_live.store(true, Ordering::Release),
        }
    }

    #[cfg(test)]
    pub(super) fn fixture_evidence(&self) -> Option<&VerifiedDockerEvidence> {
        match &self.0 {
            #[cfg(all(windows, target_arch = "x86_64"))]
            Source::Native(_) => None,
            Source::Fixture(fixture) => Some(&fixture.evidence),
        }
    }
}

#[cfg(any(test, all(windows, target_arch = "x86_64")))]
fn enroll_release(
    release: compose::ReleaseInput,
    egress: &EgressSelection,
    policies: impl IntoIterator<Item = (EgressMode, Option<u16>)>,
) -> anyhow::Result<(compose::Enrollment, EgressMode)> {
    let refuse = |reason| anyhow::anyhow!("static Compose egress refused: {reason:?}");
    let BoundEgress::Policy(mode) = egress
        .bind(release.vm_id()?, RecipeNetwork::Policy)
        .map_err(refuse)?
    else {
        return Err(refuse(EgressRefusal::RecipeEgress));
    };
    let (_, host_port) = policies
        .into_iter()
        .find(|(candidate, _)| *candidate == mode)
        .ok_or_else(|| refuse(EgressRefusal::ModeUnqualified))?;
    Ok((release.enroll_for(host_port)?, mode))
}

#[cfg(test)]
pub(super) struct FixtureStaticQualification {
    network_live: AtomicBool,
    seal_sha256: Hash,
    evidence: VerifiedDockerEvidence,
}

#[cfg(test)]
impl FixtureStaticQualification {
    pub(super) fn select() -> SelectedStatic {
        use crate::vm::qualification_record::DockerRecipe;

        let closure = [0x71; 32];
        SelectedStatic(Source::Fixture(Box::new(Self {
            network_live: AtomicBool::new(true),
            seal_sha256: [0x70; 32],
            evidence: VerifiedDockerEvidence::recipe_fixture(DockerRecipe {
                identity: DockerRecipe::identity(closure),
                web: [0x72; 32],
                closure,
                medium: [0x73; 32],
            }),
        })))
    }
}

#[cfg(test)]
#[test]
fn selected_release_uses_the_vm_modes_qualified_registry_port() {
    use crate::vm::public_egress::{PublicEgressPolicy, production_policy};
    use crate::vm::qualification_record::digest;

    let bound: EgressSelection = serde_json::from_value(json!([
        {"vm_id": "22".repeat(16), "mode": "public_only"}
    ]))
    .unwrap();
    let policy = |body: &str| {
        PublicEgressPolicy::parse(
            format!(
                "{body}fingerprint={}\n",
                hex::encode(digest(body.as_bytes()))
            )
            .as_bytes(),
        )
        .unwrap()
    };
    let open = policy(concat!(
        "version=2\nmode=open\ninterface_index=7\ninterface_luid=8\n",
        "source=10.8.0.4\ngateway=10.8.0.1\nhost_port=5000\ndeny=10.8.0.4/32\n",
    ));
    let public_only = policy(concat!(
        "version=1\ninterface_index=7\ninterface_luid=8\n",
        "source=10.8.0.4\ngateway=10.8.0.1\ndeny=10.8.0.4/32\n",
    ));
    let policies = [&public_only, &open].map(|policy| (policy.mode(), policy.host_port()));
    let release = |vm: &str, registry: &str| {
        serde_json::from_value(json!({
            "vm_id": vm.repeat(16), "release_id": "33".repeat(16),
            "manifest": {
                "schema": arx_guest::compose::MANIFEST_SCHEMA,
                "project_id": "fixture", "volumes": [], "secrets": [],
                "services": [{
                    "name": "api",
                    "image": format!("{registry}/app@sha256:{}", "ab".repeat(32)),
                    "platform": arx_guest::compose::PLATFORM,
                    "uid": 10001, "gid": 10001, "read_only_rootfs": true,
                    "environment": [], "mounts": [], "secrets": [],
                    "limits": {"cpu_millis": 500, "memory_mib": 512, "pids": 32}
                }]
            }
        }))
        .unwrap()
    };

    let (opened, mode) = enroll_release(release("11", "10.0.2.2:5000"), &bound, policies).unwrap();
    assert_eq!(opened.target.vm, [0x11; 16]);
    assert_eq!(mode, EgressMode::Open);
    assert!(matches!(
        enroll_release(release("22", "10.0.2.2:5000"), &bound, policies),
        Err(error) if error.to_string().contains("HostPort")
    ));
    assert!(matches!(
        enroll_release(release("11", "10.0.2.2:5001"), &bound, policies),
        Err(error) if error.to_string().contains("HostPort")
    ));
    assert!(matches!(
        enroll_release(release("11", "10.0.2.2:5000"), &bound, [policies[0]]),
        Err(error) if error.to_string().contains("ModeUnqualified")
    ));
    assert_eq!(
        production_policy(mode, &open, None),
        Err(EgressRefusal::HostPortUnheld)
    );
}
