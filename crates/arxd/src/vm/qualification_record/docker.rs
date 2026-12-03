//! Static Compose evidence. This reader has no launch or trial authority.

use super::{
    AggregateBackingCap, Class, Deserialize, FileKind, Hash, HostDependency, Instant2, Observation,
    Origin, Read, RecipeIdentity, RunError, Seal, Serialize, Stage, StageResult, bundle_rows,
    digest, read_bounded, release_for, selected_native_seal,
};
#[cfg(test)]
use super::{Binding, BootAnchor};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DockerOpenNetworkObservation {
    pub policy: Hash,
    pub topology: Hash,
    pub receiver_witness: Hash,
    /// Zero means the policy has no enrolled host port.
    pub host_port: u16,
    pub routed_broadcasts: u16,
}

impl DockerOpenNetworkObservation {
    pub(super) fn validates(&self) -> bool {
        [self.policy, self.topology, self.receiver_witness]
            .into_iter()
            .all(|hash| hash != [0; 32])
            && (self.host_port == 0
                || crate::vm::public_egress::host_port_enrollable(self.host_port))
            && self.routed_broadcasts <= 32
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DockerRecipe {
    pub identity: RecipeIdentity,
    pub web: Hash,
    pub closure: Hash,
    pub medium: Hash,
}

impl DockerRecipe {
    #[must_use]
    pub fn identity(recipe_sha256: Hash) -> RecipeIdentity {
        let key = digest(
            &serde_json::to_vec(&(
                crate::vm::template::ubuntu_compose::RECIPE_ID,
                recipe_sha256,
            ))
            .expect("fixed recipe identity"),
        );
        RecipeIdentity {
            recipe_id: key[..16].try_into().expect("fixed recipe ID"),
            recipe_sha256,
        }
    }

    pub(super) fn valid(self) -> bool {
        recipe_id_valid(self.identity)
            && self.identity.recipe_sha256 == self.closure
            && [self.web, self.closure, self.medium]
                .iter()
                .all(|hash| *hash != [0; 32])
    }
}

pub(super) fn recipe_id_valid(identity: RecipeIdentity) -> bool {
    identity.recipe_sha256 != [0; 32]
        && identity == DockerRecipe::identity(identity.recipe_sha256)
        && identity.recipe_id != identity.recipe_sha256[..16]
        && identity.recipe_id != crate::vm::template::windows_recipe_id()
}

/// All hashes are computed from independently held and measured inputs. The
/// key is distinct from TEST even where individual measurements are shared.
#[derive(Clone, Serialize)]
pub struct DockerDependencies {
    #[serde(skip_serializing_if = "AggregateBackingCap::is_default")]
    pub aggregate_backing_cap_bytes: AggregateBackingCap,
    pub test_seal: Hash,
    pub supervisor_image: Hash,
    pub qualifier_image: Hash,
    pub host: HostDependency,
    pub owner_logon: Hash,
    pub production_store: Hash,
    pub disposable_store: Hash,
    pub profile: Hash,
    pub installer: Hash,
    pub guest: Hash,
    pub firmware: Hash,
    pub stock_inventory: Hash,
    pub network_fixture: Hash,
    pub signed_inputs: Hash,
    pub recipe: DockerRecipe,
    pub compose_protocol: u32,
    pub origin_profile: Hash,
    pub manifest: Hash,
    pub executable: Hash,
    pub receipt: Hash,
    pub loaded_artifacts: Hash,
    pub policy: Hash,
    pub topology: Hash,
}

impl DockerDependencies {
    #[must_use]
    pub fn key(&self, scope: Hash) -> Option<Hash> {
        use crate::vm::public_egress::REVIEWED_EGRESS_BUILDS;
        let complete = self.host.windows_build >= 22_000
            && self.host.machine != [0; 16]
            && self.recipe.valid()
            && self.production_store != self.disposable_store
            && self.compose_protocol == arx_guest::compose::COMPOSE_PROTOCOL_VERSION
            && REVIEWED_EGRESS_BUILDS.iter().any(|build| {
                build.manifest.sha256 == self.manifest
                    && build.qemu.sha256 == self.executable
                    && build.receipt.sha256 == self.receipt
                    && build.dependency_inventory() == self.loaded_artifacts
            })
            && [
                scope,
                self.test_seal,
                self.supervisor_image,
                self.qualifier_image,
                self.owner_logon,
                self.production_store,
                self.disposable_store,
                self.profile,
                self.installer,
                self.guest,
                self.firmware,
                self.stock_inventory,
                self.network_fixture,
                self.signed_inputs,
                self.origin_profile,
                self.manifest,
                self.loaded_artifacts,
                self.policy,
                self.topology,
            ]
            .iter()
            .all(|hash| *hash != [0; 32]);
        complete.then(|| {
            digest(
                &serde_json::to_vec(&(
                    "arx-vm-docker-v1",
                    release_for(self.aggregate_backing_cap_bytes),
                    scope,
                    self,
                ))
                .expect("fixed Docker dependency projection"),
            )
        })
    }
}

#[derive(Clone, Copy)]
pub struct DockerSelection {
    pub seal_sha256: Hash,
    pub scope: Hash,
}

pub struct DockerFresh<'a> {
    pub now: Instant2,
    pub boot_marker: Hash,
    pub dependencies: &'a DockerDependencies,
}

/// An opaque verified read projection. Only an independent dispatcher can
/// bind it to a durable operation, live reserves, and a checked launch.
pub struct VerifiedDockerEvidence {
    seal: Seal,
    recipe: DockerRecipe,
    open_network: Option<OpenNetworkEvidence>,
}

#[derive(Clone, Copy)]
pub struct OpenNetworkEvidence {
    pub witness: Hash,
    pub host_port: u16,
    pub routed_broadcasts: u16,
    pub seal_profile: Option<crate::vm::public_egress::qualification::SealProfile>,
}

impl VerifiedDockerEvidence {
    #[must_use]
    pub fn seal(&self) -> &Seal {
        &self.seal
    }

    #[must_use]
    pub fn recipe(&self) -> DockerRecipe {
        self.recipe
    }

    #[must_use]
    pub fn open_network(&self) -> Option<OpenNetworkEvidence> {
        self.open_network
    }

    /// The seal is unread by adapters that only call [`Self::recipe`].
    #[cfg(test)]
    pub(crate) fn recipe_fixture(recipe: DockerRecipe) -> Self {
        Self {
            seal: Seal {
                contract: 0,
                collector: 0,
                origin: Origin::Fixture,
                binding: Binding {
                    aggregate_backing_cap_bytes: AggregateBackingCap::M4,
                    class: Class::Docker,
                    scope: [1; 32],
                    release: [2; 32],
                    run: [3; 16],
                    dependencies: [4; 32],
                    boot: BootAnchor {
                        marker: [5; 32],
                        origin_mono_ms: 1,
                    },
                    issued_mono_ms: 1,
                    issued_utc: 1,
                    expires_utc: 2,
                },
                finished_utc: 1,
                manifest: Vec::new(),
            },
            recipe,
            open_network: None,
        }
    }
}

pub fn read_native_docker<R: Read>(
    seal_file: impl Read,
    seal_length: u64,
    mut open_row: impl FnMut(FileKind) -> Result<R, RunError>,
    selection: &DockerSelection,
    fresh: &DockerFresh<'_>,
) -> Result<VerifiedDockerEvidence, RunError> {
    let bytes = read_bounded(seal_file, seal_length)?;
    let dependencies = fresh.dependencies;
    let seal = selected_native_seal(
        &bytes,
        selection.seal_sha256,
        selection.scope,
        Class::Docker,
        fresh.now,
        fresh.boot_marker,
        dependencies.key(selection.scope),
    )?;
    if seal.binding.aggregate_backing_cap_bytes != dependencies.aggregate_backing_cap_bytes {
        return Err(RunError::Untrusted);
    }
    let mut files = Vec::with_capacity(seal.manifest.len());
    for entry in &seal.manifest {
        files.push((
            entry.file,
            read_bounded(open_row(entry.file)?, entry.length)?,
        ));
    }
    let rows = bundle_rows(&seal, &files, Origin::Native)?;
    let finished = seal
        .binding
        .boot
        .origin_mono_ms
        .checked_add(rows.last_finished_ms)
        .ok_or(RunError::Untrusted)?;
    if fresh.now.mono_ms <= finished
        || rows.docker.test_seal != Some(dependencies.test_seal)
        || rows.docker.host_build != Some(dependencies.host.windows_build)
        || rows.docker.distribution
            != Some([
                dependencies.manifest,
                dependencies.executable,
                dependencies.receipt,
                dependencies.loaded_artifacts,
            ])
        || rows.docker.recipe != Some(dependencies.recipe)
        || rows.docker.network != Some((dependencies.policy, dependencies.topology))
        || rows.docker.endpoint
            != Some((dependencies.recipe.identity, dependencies.compose_protocol))
    {
        return Err(RunError::Untrusted);
    }
    Ok(VerifiedDockerEvidence {
        seal,
        recipe: dependencies.recipe,
        open_network: rows.docker.open_network,
    })
}

#[derive(Default)]
pub(super) struct Rows {
    test_seal: Option<Hash>,
    host_build: Option<u32>,
    distribution: Option<[Hash; 4]>,
    recipe: Option<DockerRecipe>,
    network: Option<(Hash, Hash)>,
    open_network: Option<OpenNetworkEvidence>,
    endpoint: Option<(RecipeIdentity, u32)>,
}

impl Rows {
    pub(super) fn observe(
        &mut self,
        class: Class,
        stage: Stage,
        result: &StageResult,
    ) -> Result<(), RunError> {
        use Observation as O;
        if class == Class::Docker && stage.docker_inherits_test() {
            let StageResult::Passed(O::DockerTestBaseline { test_seal }) = result else {
                return Err(RunError::Untrusted);
            };
            if self
                .test_seal
                .is_some_and(|previous| previous != *test_seal)
            {
                return Err(RunError::Untrusted);
            }
            self.test_seal = Some(*test_seal);
            return Ok(());
        }
        match result {
            StageResult::Passed(O::Host { windows_build, .. }) if class == Class::Docker => {
                self.host_build = Some(*windows_build);
            }
            StageResult::Passed(O::DockerDistribution {
                manifest,
                executable,
                receipt,
                loaded_artifacts,
            }) if class == Class::Docker => {
                self.distribution = Some([*manifest, *executable, *receipt, *loaded_artifacts]);
            }
            StageResult::Passed(O::DockerRecipeVerified { recipe, .. })
                if class == Class::Docker =>
            {
                self.recipe = Some(*recipe);
            }
            StageResult::Passed(O::DockerPublicIpv4 {
                policy, topology, ..
            }) if class == Class::Docker => {
                self.network = Some((*policy, *topology));
            }
            StageResult::Passed(O::DockerOpenIpv4(network) | O::DockerOpenMinimalIpv4(network))
                if class == Class::Docker =>
            {
                self.network = Some((network.policy, network.topology));
                self.open_network = Some(OpenNetworkEvidence {
                    witness: network.receiver_witness,
                    host_port: network.host_port,
                    routed_broadcasts: network.routed_broadcasts,
                    seal_profile: matches!(
                        result,
                        StageResult::Passed(O::DockerOpenMinimalIpv4(_))
                    )
                    .then_some(crate::vm::public_egress::qualification::SealProfile::OpenMinimal),
                });
            }
            StageResult::Passed(O::DockerInstalledEndpoint {
                recipe,
                compose_protocol,
                ..
            }) if class == Class::Docker => {
                self.endpoint = Some((*recipe, *compose_protocol));
            }
            StageResult::Passed(O::Distribution { .. }) if class != Class::Docker => {}
            StageResult::Passed(
                O::DockerTestBaseline { .. }
                | O::DockerDistribution { .. }
                | O::DockerRecipeVerified { .. }
                | O::DockerPublicIpv4 { .. }
                | O::DockerOpenIpv4(_)
                | O::DockerOpenMinimalIpv4(_)
                | O::DockerInstalledEndpoint { .. }
                | O::Distribution { .. },
            ) => {
                return Err(RunError::Untrusted);
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::{canonical, decode};
    use super::*;
    use crate::vm::public_egress::{E1A_EGRESS_BUILD, MODES_EGRESS_BUILD, ReviewedEgressBuild};

    #[test]
    fn docker_open_observations_preserve_flat_wire_shape() {
        let network = DockerOpenNetworkObservation {
            policy: [1; 32],
            topology: [2; 32],
            receiver_witness: [3; 32],
            host_port: 0,
            routed_broadcasts: 1,
        };
        let fields = serde_json::to_string(&network).unwrap();
        for (kind, row) in [
            (
                "docker_open_ipv4",
                Observation::DockerOpenIpv4(network.clone()),
            ),
            (
                "docker_open_minimal_ipv4",
                Observation::DockerOpenMinimalIpv4(network.clone()),
            ),
        ] {
            let expected = format!(r#"{{"kind":"{kind}",{}"#, &fields[1..]);
            assert_eq!(canonical(&row).unwrap(), expected.as_bytes());
            assert_eq!(decode::<Observation>(expected.as_bytes()).unwrap(), row);
        }
    }

    fn dependencies(build: ReviewedEgressBuild) -> DockerDependencies {
        DockerDependencies {
            aggregate_backing_cap_bytes: AggregateBackingCap::M4,
            test_seal: [1; 32],
            supervisor_image: [2; 32],
            qualifier_image: [3; 32],
            host: HostDependency {
                windows_build: 26_100,
                windows_revision: 1,
                machine: [4; 16],
            },
            owner_logon: [5; 32],
            production_store: [6; 32],
            disposable_store: [7; 32],
            profile: [8; 32],
            installer: [9; 32],
            guest: [10; 32],
            firmware: [11; 32],
            stock_inventory: [12; 32],
            network_fixture: [13; 32],
            signed_inputs: [14; 32],
            recipe: DockerRecipe {
                identity: DockerRecipe::identity([15; 32]),
                web: [16; 32],
                closure: [15; 32],
                medium: [17; 32],
            },
            compose_protocol: arx_guest::compose::COMPOSE_PROTOCOL_VERSION,
            origin_profile: [18; 32],
            manifest: build.manifest.sha256,
            executable: build.qemu.sha256,
            receipt: build.receipt.sha256,
            loaded_artifacts: build.dependency_inventory(),
            policy: [19; 32],
            topology: [20; 32],
        }
    }

    /// Each reviewed egress build keys its own Docker evidence, and a
    /// distribution that mixes members of two reviewed builds keys nothing.
    #[test]
    fn docker_key_needs_every_distribution_pin_from_one_reviewed_build() {
        let scope = [21; 32];
        let (e1a, modes) = (
            dependencies(E1A_EGRESS_BUILD),
            dependencies(MODES_EGRESS_BUILD),
        );
        let (old, new) = (e1a.key(scope).unwrap(), modes.key(scope).unwrap());
        assert_ne!(old, new);
        let swaps: [fn(&mut DockerDependencies, &DockerDependencies); 4] = [
            |to, from| to.manifest = from.manifest,
            |to, from| to.executable = from.executable,
            |to, from| to.receipt = from.receipt,
            |to, from| to.loaded_artifacts = from.loaded_artifacts,
        ];
        for swap in swaps {
            for (base, other) in [(&e1a, &modes), (&modes, &e1a)] {
                let mut mixed = base.clone();
                swap(&mut mixed, other);
                assert_eq!(mixed.key(scope), None);
            }
        }
    }
}
